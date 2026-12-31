use lo_pdp::compiler::{FixedRequest, Input, compile};
use serde_json::json;
use sqlguard_policy::{Dialect, LowerError, lower};
use std::collections::BTreeMap;
fn source(literal: &str) -> Input {
    Input {
        source: format!(
            "permit(principal,action,resource) when {{resource has owner && resource.owner=={}}};",
            serde_json::to_string(literal).unwrap()
        ),
        schema: json!({"N":{"entityTypes":{"Person":{},"Row":{"shape":{"type":"Record","attributes":{"owner":{"type":"String","required":false}}}}},"actions":{"Read":{"appliesTo":{"principalTypes":["Person"],"resourceTypes":["Row"],"context":{"type":"Record","attributes":{}}}}}}}),
        request: FixedRequest {
            principal: "N::Person::\"p\"".into(),
            principal_attributes: json!({}),
            action: "N::Action::\"Read\"".into(),
            resource_type: "N::Row".into(),
        },
        external_requirements: vec![],
    }
}
#[test]
fn quote_both_dialects_and_keep_error_and_schema_obligations() {
    let p = compile(&source("a'b\\c")).unwrap();
    let map = BTreeMap::from([("owner".into(), "owner".into())]);
    let pg = lower(&p, &map, Dialect::Postgres).expect("PostgreSQL lowering");
    let ch = lower(&p, &map, Dialect::ClickHouse).expect("ClickHouse lowering");
    assert!(pg.allow_sql.contains("E'a''b\\\\c'"));
    assert!(ch.allow_sql.contains("'a\\'b\\\\c'"));
    assert!(!pg.error_sql.is_empty());
    assert_eq!(pg.required_fields[0].column, "owner");
    assert!(
        pg.runtime_obligations
            .contains(&"reject_query_on_record_error")
    );
    assert!(
        pg.runtime_obligations
            .contains(&"native_string_schema_and_deterministic_comparison")
    );
}
#[test]
fn missing_or_extra_or_unsafe_mapping_refuses() {
    let p = compile(&source("alice")).unwrap();
    for map in [
        BTreeMap::new(),
        BTreeMap::from([("owner".into(), "owner; SELECT 1".into())]),
        BTreeMap::from([
            ("owner".into(), "owner".into()),
            ("extra".into(), "x".into()),
        ]),
    ] {
        let expected = if map.len() == 1 {
            LowerError::InvalidMapping
        } else {
            LowerError::IncompleteMapping
        };
        assert_eq!(lower(&p, &map, Dialect::Postgres).unwrap_err(), expected);
    }
}

#[test]
fn expanded_fixed_bindings_cannot_exhaust_sql_output_budget() {
    let mut input = source("alice");
    input.schema["N"]["entityTypes"]["Person"] =
        json!({"shape":{"type":"Record","attributes":{"group":{"type":"String"}}}});
    input.request.principal_attributes = json!({"group":"x".repeat(4096)});
    input.source = format!(
        "permit(principal,action,resource) when {{ {} }};",
        vec!["(resource has owner && resource.owner==principal.group)"; 16].join(" || ")
    );
    let program = compile(&input).unwrap();
    let mapping = BTreeMap::from([("owner".into(), "owner".into())]);
    for dialect in [Dialect::Postgres, Dialect::ClickHouse] {
        assert!(matches!(
            lower(&program, &mapping, dialect),
            Err(LowerError::BudgetExceeded)
        ));
    }
}
