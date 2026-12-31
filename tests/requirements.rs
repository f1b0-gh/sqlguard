use serde_json::json;
use sqlguard::{ColumnAccess, Engine, Requirements, Scope, compile_with_requirements};

#[test]
fn remote_statement_must_imply_every_required_row_condition() {
    let scopes = [Scope {
        host_group: "dmz".into(),
        tier: "hot".into(),
    }];
    let base = "SELECT event_id FROM logs.events_ice_v WHERE host_group='dmz' AND tier='hot' AND ts >= cast('2026-11-01' AS DateTime64(6, 'UTC')) AND ts < cast('2026-11-11' AS DateTime64(6, 'UTC'))";
    for (filter, accepted) in [
        (
            " AND owner='alice' AND src_ip IS NOT NULL AND src_ip <> '203.0.113.7'",
            true,
        ),
        ("", false),
        (" AND owner='alice'", false),
        (" AND src_ip IS NOT NULL AND src_ip <> '203.0.113.7'", false),
        (
            " AND (owner='alice' OR owner='bob') AND src_ip IS NOT NULL AND src_ip <> '203.0.113.7'",
            false,
        ),
        (
            " AND owner='alice' AND (src_ip IS NULL OR src_ip <> '203.0.113.7')",
            false,
        ),
    ] {
        let sql = format!("{base}{filter} LIMIT 201");
        assert_eq!(
            sqlguard::validate_remote_with_requirements(
                &sql,
                &scopes,
                "2026-11-01",
                "2026-11-11",
                &requirements()
            )
            .is_ok(),
            accepted,
            "{sql}"
        );
    }
}

fn schema() -> ColumnAccess {
    let available = [
        "event_id",
        "host_group",
        "tier",
        "ts",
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
fn requirements() -> Requirements {
    serde_json::from_value(json!({"version":1,"rows":[
        {"op":"equal","field":"owner","value":"alice"},
        {"op":"not_equal","field":"source_ip","value":"203.0.113.7"}
    ],"forbidden_columns":["message"],"unsupported_requirements":[]}))
    .unwrap()
}
fn compile(
    sql: &str,
    requirements: &Requirements,
    engine: Engine,
) -> Result<String, sqlguard::Error> {
    compile_with_requirements(
        sql,
        &[Scope {
            host_group: "dmz".into(),
            tier: "hot".into(),
        }],
        engine,
        &schema(),
        requirements,
    )
    .map(|result| result.sql)
}

#[test]
fn typed_requirements_apply_to_each_source_and_all_field_uses() {
    for engine in [Engine::Postgres, Engine::ClickHouse] {
        let sql=compile("WITH q AS (SELECT event_id FROM logs) SELECT a.event_id FROM q a JOIN logs b ON a.event_id=b.event_id",&requirements(),engine).unwrap();
        assert_eq!(sql.matches("owner = 'alice'").count(), 2, "{sql}");
        assert_eq!(sql.matches("src_ip <> '203.0.113.7'").count(), 2, "{sql}");
        assert_eq!(sql.matches("src_ip IS NOT NULL").count(), 2, "{sql}");
        for query in [
            "SELECT message FROM logs",
            "SELECT event_id FROM logs WHERE message='secret'",
            "SELECT event_id FROM logs ORDER BY message",
            "SELECT count(*) AS n FROM logs GROUP BY message",
        ] {
            assert!(compile(query, &requirements(), engine).is_err(), "{query}");
        }
        let wildcard = compile("SELECT * FROM logs", &requirements(), engine).unwrap();
        assert!(!wildcard.contains("message"), "{wildcard}");
    }
}

#[test]
fn unsupported_requirements_and_unrepresentable_values_reject() {
    for unsupported in [
        "masking",
        "trusted_history",
        "aggregate_privacy",
        "caller_context",
        "unknown",
    ] {
        let mut value = serde_json::to_value(requirements()).unwrap();
        value["unsupported_requirements"] = json!([unsupported]);
        let requirements = serde_json::from_value(value).unwrap();
        assert!(compile("SELECT event_id FROM logs", &requirements, Engine::Postgres).is_err());
    }
    for replacement in [
        json!("alice' OR true --"),
        json!("a\\b"),
        json!("x".repeat(129)),
    ] {
        let mut value = serde_json::to_value(requirements()).unwrap();
        value["rows"][0]["value"] = replacement;
        assert!(
            compile(
                "SELECT event_id FROM logs",
                &serde_json::from_value(value).unwrap(),
                Engine::ClickHouse
            )
            .is_err()
        );
    }
    for (key, value) in [
        ("version", json!(2)),
        ("forbidden_columns", json!(["does_not_exist"])),
    ] {
        let mut input = serde_json::to_value(requirements()).unwrap();
        input[key] = value;
        assert!(
            compile(
                "SELECT event_id FROM logs",
                &serde_json::from_value(input).unwrap(),
                Engine::Postgres
            )
            .is_err()
        );
    }
    let mut unknown = serde_json::to_value(requirements()).unwrap();
    unknown["mask"] = json!(["owner"]);
    assert!(serde_json::from_value::<Requirements>(unknown).is_err());
}

#[test]
fn each_restricted_scan_has_its_engines_predicate_barrier() {
    let sql = "SELECT event_id FROM logs UNION ALL SELECT event_id FROM logs";
    for engine in [
        sqlguard::Engine::Postgres,
        sqlguard::Engine::PostgresWildcard,
    ] {
        let plan = sqlguard::compile(sql, &[], engine).unwrap();
        assert_eq!(plan.sources, 2);
        assert_eq!(plan.sql.matches("OFFSET 0").count(), plan.sources);
    }
    let clickhouse = sqlguard::compile(sql, &[], sqlguard::Engine::ClickHouse).unwrap();
    assert!(!clickhouse.sql.contains("OFFSET 0"));
    assert_eq!(
        clickhouse.sql.matches("LIMIT 18446744073709551615").count(),
        2
    );
    for gate in [
        "arrayJoin(if(__soc_allowed, [tuple(",
        "tupleElement(__soc_tuple, 1)",
        "AS __soc_source WHERE __soc_allowed LIMIT 18446744073709551615",
    ] {
        assert_eq!(
            clickhouse.sql.matches(gate).count(),
            2,
            "{}",
            clickhouse.sql
        );
    }
    assert!(clickhouse.sql.ends_with("LIMIT 201"));
}
