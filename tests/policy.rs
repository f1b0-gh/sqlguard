#![cfg(feature = "policy-compiler")]
use lo_pdp::compiler::{FixedRequest, Input, compile};
use serde_json::json;
use sqlguard::{ColumnAccess, Engine, Scope, policy};
use std::collections::BTreeMap;

fn program(source: &str) -> lo_pdp::compiler::Program {
    program_with_field_requirement(source, false)
}
fn program_with_field_requirement(source: &str, required: bool) -> lo_pdp::compiler::Program {
    compile(&Input {
        source: source.into(),
        schema: json!({"N":{"entityTypes":{"Person":{},"Row":{"shape":{"type":"Record","attributes":{"owner":{"type":"String","required":required},"source_ip":{"type":"String","required":required}}}}},"actions":{"Read":{"appliesTo":{"principalTypes":["Person"],"resourceTypes":["Row"],"context":{"type":"Record","attributes":{}}}}}}}),
        request: FixedRequest {principal:"N::Person::\"p\"".into(),principal_attributes:json!({}),action:"N::Action::\"Read\"".into(),resource_type:"N::Row".into()},
        external_requirements:vec![],
    }).unwrap()
}
fn access() -> ColumnAccess {
    let available = [
        "ts",
        "event_id",
        "host_group",
        "tier",
        "owner",
        "src_ip",
        "message",
    ]
    .map(String::from)
    .to_vec();
    ColumnAccess {
        allowed: available.clone(),
        available,
    }
}
fn mapping() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("owner".into(), "owner".into()),
        ("source_ip".into(), "src_ip".into()),
    ])
}
fn scopes() -> Vec<Scope> {
    vec![Scope {
        host_group: "dmz".into(),
        tier: "hot".into(),
    }]
}
const SOURCE: &str = r#"permit(principal,action,resource) when {resource has owner && resource.owner=="alice"}; permit(principal,action,resource) when {resource has owner && resource.owner=="bob"}; forbid(principal,action,resource) when {resource has source_ip && resource.source_ip=="blocked"};"#;

#[test]
fn every_source_is_guarded_while_policy_dependencies_stay_private() {
    let p = program(SOURCE);
    for engine in [Engine::Postgres, Engine::ClickHouse] {
        let plan=policy::compile("WITH x AS (SELECT event_id FROM logs) SELECT a.event_id FROM x a JOIN logs b ON a.event_id=b.event_id",&scopes(),engine,&access(),&["owner".into(),"src_ip".into()],&p,&mapping()).unwrap();
        assert_eq!(plan.query.sources, 2);
        assert_eq!(plan.query.sql.matches("logs.events_ice_v").count(), 2);
        // Hand-inspect the AST's private base projections: only analyst dependencies
        // may be projected out of the scoped relation, never private policy fields.
        assert!(!plan.query.sql.contains("SELECT \"owner\""));
        assert!(!plan.query.sql.contains("SELECT \"src_ip\""));
        assert!(
            plan.policy
                .runtime_obligations
                .contains(&"reject_query_on_record_error")
        );
    }
}
#[test]
fn forbidden_dependencies_and_unreadable_policy_fields_refuse() {
    let p = program(SOURCE);
    for query in [
        "SELECT owner FROM logs",
        "SELECT count(*) FROM logs WHERE src_ip='blocked'",
        "SELECT message FROM logs ORDER BY owner",
        "SELECT * FROM logs WHERE EXISTS(SELECT 1 FROM logs x WHERE x.owner='alice')",
    ] {
        assert!(
            policy::compile(
                query,
                &scopes(),
                Engine::Postgres,
                &access(),
                &["owner".into(), "src_ip".into()],
                &p,
                &mapping()
            )
            .is_err()
        );
    }
    let mut native = access();
    native.allowed.retain(|v| v != "owner");
    assert!(
        policy::compile(
            "SELECT event_id FROM logs",
            &scopes(),
            Engine::Postgres,
            &native,
            &[],
            &p,
            &mapping()
        )
        .is_err()
    );
}
#[test]
fn error_probe_precedes_analyst_filters_aggregates_and_limits() {
    let p = program(SOURCE);
    let plan = policy::compile(
        "SELECT count(*) AS n FROM logs WHERE event_id=999 LIMIT 0",
        &scopes(),
        Engine::Postgres,
        &access(),
        &[],
        &p,
        &mapping(),
    )
    .unwrap();
    assert!(!plan.error_probe_sql.contains("999"));
    assert!(!plan.error_probe_sql.contains("count"));
    assert!(plan.error_probe_sql.contains("LIMIT 1"));
    assert!(plan.error_probe_sql.contains("ts >= $1"));
    assert!(plan.error_probe_sql.contains("ts < $2"));
    assert!(!plan.error_probe_sql.contains("alice"));
    assert!(!plan.error_probe_sql.contains("bob"));
}

fn remote(filter: &str) -> String {
    format!(
        "SELECT event_id FROM logs.events_ice_v WHERE host_group='dmz' AND tier='hot' AND ts >= cast('2026-11-01 00:00:00' as DateTime64(6, 'UTC')) AND ts < cast('2026-11-11 00:00:00' as DateTime64(6, 'UTC')) AND ({filter}) LIMIT 201"
    )
}
#[test]
fn removed_null_checks_require_explicit_native_schema_evidence() {
    let p = program("permit(principal,action,resource) when {resource has owner};");
    let prove = |p: &lo_pdp::compiler::Program, names: &[&str]| {
        sqlguard::validate_remote_with_policy_under_schema(
            &remote("true"),
            &scopes(),
            "2026-11-01 00:00:00",
            "2026-11-11 00:00:00",
            p,
            &mapping(),
            &names.iter().map(|s| s.to_string()).collect(),
        )
    };
    assert!(prove(&p, &[]).is_err());
    assert!(prove(&p, &["owner"]).is_ok());
    assert!(prove(&p, &["src_ip"]).is_err());
    assert!(prove(&p, &["unmapped"]).is_err());
    let restricted = program(
        "permit(principal,action,resource) when {resource has owner && resource.owner==\"alice\"};",
    );
    assert!(prove(&restricted, &["owner"]).is_err());
    assert!(
        sqlguard::validate_remote_with_policy(
            &remote("true"),
            &scopes(),
            "2026-11-01 00:00:00",
            "2026-11-11 00:00:00",
            &p,
            &mapping()
        )
        .is_err()
    );
}
#[test]
fn remote_admission_proves_composed_policy_not_just_scope() {
    let p = program(SOURCE);
    for (filter, accepted) in [
        (
            "owner IN ('alice','bob') AND src_ip IS NOT NULL AND src_ip <> 'blocked'",
            true,
        ),
        ("owner='alice' AND src_ip='safe'", true),
        ("owner IN ('alice','bob')", false),
        ("src_ip <> 'blocked'", false),
        ("owner IN ('alice','bob') OR src_ip <> 'blocked'", false),
        ("true", false),
        ("false", true),
    ] {
        let result = sqlguard::validate_remote_with_policy(
            &remote(filter),
            &scopes(),
            "2026-11-01 00:00:00",
            "2026-11-11 00:00:00",
            &p,
            &mapping(),
        );
        assert_eq!(result.is_ok(), accepted, "{filter}: {result:?}");
    }
}
#[test]
fn remote_admission_distinguishes_equal_and_distinct_unmentioned_values() {
    let p = program(
        "permit(principal,action,resource) when {resource has owner && resource has source_ip && resource.owner==resource.source_ip};",
    );
    for (filter, accepted) in [
        ("owner=src_ip", true),
        ("owner <> src_ip", false),
        ("owner IS NOT NULL AND src_ip IS NOT NULL", false),
        // A single OTHER representative would wrongly accept this: exclude
        // every named scalar class and require two independent unknown values.
        (
            "owner IS NOT NULL AND src_ip IS NOT NULL AND owner NOT IN ('dmz','hot','2026-11-01 00:00:00','2026-11-11 00:00:00') AND src_ip NOT IN ('dmz','hot','2026-11-01 00:00:00','2026-11-11 00:00:00')",
            false,
        ),
    ] {
        let result = sqlguard::validate_remote_with_policy(
            &remote(filter),
            &scopes(),
            "2026-11-01 00:00:00",
            "2026-11-11 00:00:00",
            &p,
            &mapping(),
        );
        assert_eq!(result.is_ok(), accepted, "{filter}: {result:?}");
    }
}

#[test]
fn remote_proof_refuses_combinatorial_expansion_before_enumerating() {
    let fields: serde_json::Map<String, serde_json::Value> = (0..8)
        .map(|i| (format!("field{i}"), json!({"type":"String"})))
        .collect();
    let source = format!(
        "permit(principal,action,resource) when {{ {} }};",
        (0..8)
            .map(|i| format!("resource.field{i}==\"x\""))
            .collect::<Vec<_>>()
            .join(" && ")
    );
    let p=compile(&Input{
        source,
        schema:json!({"N":{"entityTypes":{"Person":{},"Row":{"shape":{"type":"Record","attributes":fields}}},"actions":{"Read":{"appliesTo":{"principalTypes":["Person"],"resourceTypes":["Row"],"context":{"type":"Record","attributes":{}}}}}}}),
        request:FixedRequest{principal:"N::Person::\"p\"".into(),principal_attributes:json!({}),action:"N::Action::\"Read\"".into(),resource_type:"N::Row".into()},external_requirements:vec![]
    }).unwrap();
    let map = (0..8)
        .map(|i| (format!("field{i}"), format!("field{i}")))
        .collect();
    let error = sqlguard::validate_remote_with_policy(
        &remote("true"),
        &scopes(),
        "2026-11-01 00:00:00",
        "2026-11-11 00:00:00",
        &p,
        &map,
    )
    .unwrap_err();
    assert!(
        matches!(error, sqlguard::Error::BudgetExceeded(_)),
        "{error}"
    );
}

#[test]
fn protected_text_values_survive_query_and_error_probe_rendering() {
    use sqlparser::{
        ast::{Expr, Value, visit_expressions},
        dialect::{ClickHouseDialect, Dialect, PostgreSqlDialect},
        parser::Parser,
    };
    use std::ops::ControlFlow;
    let protected = r"policy\''owner\\end'";
    let p = program_with_field_requirement(
        &format!(
            "permit(principal,action,resource) when {{resource.owner == {} && resource.source_ip == \"blocked\"}};",
            serde_json::to_string(protected).unwrap()
        ),
        true,
    );
    for (engine, dialect) in [
        (Engine::Postgres, &PostgreSqlDialect {} as &dyn Dialect),
        (Engine::ClickHouse, &ClickHouseDialect {}),
    ] {
        let compiled = policy::compile(
            "SELECT event_id FROM logs",
            &scopes(),
            engine,
            &access(),
            &[],
            &p,
            &mapping(),
        )
        .unwrap();
        for sql in [compiled.query.sql, compiled.error_probe_sql] {
            let parsed = Parser::parse_sql(dialect, &sql).unwrap();
            assert!(visit_expressions(&parsed, |expr| match expr {
                Expr::Value(v) if matches!(&v.value,
                    Value::SingleQuotedString(s) | Value::EscapedStringLiteral(s) if s == protected
                ) => ControlFlow::Break(()),
                _ => ControlFlow::Continue(()),
            }).is_break(), "{sql}");
        }
    }
}

#[test]
fn policy_errors_preserve_the_lowering_reason() {
    use sqlguard_policy::LowerError;
    use std::error::Error as _;
    let err = policy::compile(
        "SELECT event_id FROM logs",
        &scopes(),
        Engine::Postgres,
        &access(),
        &[],
        &program(SOURCE),
        &BTreeMap::new(),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        sqlguard::Error::Unsupported(sqlguard::Unsupported::Policy {
            source: LowerError::IncompleteMapping
        })
    ));
    assert_eq!(
        err.source().unwrap().downcast_ref::<LowerError>(),
        Some(&LowerError::IncompleteMapping)
    );
    let err = sqlguard::Error::from(LowerError::BudgetExceeded);
    assert!(matches!(
        err,
        sqlguard::Error::BudgetExceeded(sqlguard::Budget::PolicySql {
            source: LowerError::BudgetExceeded
        })
    ));
}
