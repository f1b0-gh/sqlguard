use sqlguard::{Scope, validate_remote};

fn scopes() -> Vec<Scope> {
    vec![Scope {
        host_group: "dmz".into(),
        tier: "hot".into(),
    }]
}
fn sql(filter: &str) -> String {
    format!("SELECT host_group,tier,event_id FROM logs.events_ice_v WHERE {filter} LIMIT 201")
}
const FROM: &str = "2026-11-01 00:00:00";
const TO: &str = "2026-11-11 00:00:00";
const TIME: &str = "ts >= cast('2026-11-01 00:00:00' as DateTime64(6, 'UTC')) AND ts < cast('2026-11-11 00:00:00' as DateTime64(6, 'UTC'))";

#[test]
fn column_names_and_or_branches_do_not_prove_scope() {
    for filter in [
        TIME.to_string(),
        format!("{TIME} AND host_group='dmz'"),
        format!("({TIME} AND host_group='dmz' AND tier='hot') OR true"),
        format!("{TIME} AND (host_group='dmz' OR tier='hot')"),
        format!("{TIME} AND (host_group='dmz' AND tier='hot' OR host_group IS NULL)"),
        format!("{TIME} AND host_group='data' AND tier='hot'"),
        format!(
            "{TIME} AND ((host_group='dmz' AND tier='hot') OR (host_group IS NULL AND host_group NOT IN ('dmz')))"
        ),
    ] {
        assert!(
            validate_remote(&sql(&filter), &scopes(), FROM, TO).is_err(),
            "accepted {filter}"
        );
    }
}

#[test]
fn structural_scope_supports_equivalent_boolean_forms() {
    for scope in [
        "host_group='dmz' AND tier='hot'",
        "'dmz'=host_group AND tier IN ('hot')",
        "NOT (host_group!='dmz' OR tier!='hot')",
        "host_group='dmz' AND tier='hot' AND (message LIKE 'event-%' OR owner IS NULL)",
        "false",
    ] {
        assert!(
            validate_remote(&sql(&format!("{TIME} AND ({scope})")), &scopes(), FROM, TO).is_ok(),
            "rejected {scope}"
        );
    }
}

#[test]
fn crossed_pairs_cannot_be_factorized_into_broader_access() {
    let mut scopes = scopes();
    scopes.push(Scope {
        host_group: "data".into(),
        tier: "cold".into(),
    });
    let good = format!(
        "{TIME} AND ((host_group='dmz' AND tier='hot') OR (host_group='data' AND tier='cold'))"
    );
    let bad = format!("{TIME} AND host_group IN ('dmz','data') AND tier IN ('hot','cold')");
    assert!(validate_remote(&sql(&good), &scopes, FROM, TO).is_ok());
    assert!(validate_remote(&sql(&bad), &scopes, FROM, TO).is_err());
}

#[test]
fn time_bounds_source_and_cap_are_checked_structurally() {
    let good = sql(&format!("{TIME} AND host_group='dmz' AND tier='hot'"));
    for bad in [
        good.replace(
            "SELECT host_group,tier,event_id",
            "SELECT 'dmz' AS host_group, 'hot' AS tier, event_id",
        ),
        good.replace(
            "SELECT host_group,tier,event_id",
            "SELECT * REPLACE ('dmz' AS host_group, 'hot' AS tier)",
        ),
        good.replace("ts <", "ts <="),
        good.replace("2026-11-11", "2026-11-12"),
        good.replace("DateTime64(6, 'UTC')", "DateTime64(3, 'UTC')"),
        good.replace("LIMIT 201", "LIMIT 202"),
        good.replace("logs.events_ice_v", "logs.other"),
        format!("{good}; SELECT * FROM logs.events_ice_v"),
        good.replace(
            "ts >= cast('2026-11-01 00:00:00' as DateTime64(6, 'UTC'))",
            "true",
        ),
        good.replace(
            "cast('2026-11-01 00:00:00' as DateTime64(6, 'UTC'))",
            "{p1:DateTime64(6, 'UTC')}",
        ),
    ] {
        assert!(
            validate_remote(&bad, &scopes(), FROM, TO).is_err(),
            "accepted {bad}"
        );
    }
    assert!(validate_remote(&good, &[], FROM, TO).is_err());
    assert!(validate_remote(&sql("false"), &[], FROM, TO).is_ok());
    assert!(validate_remote(&sql("host_group NOT IN ('dmz', NULL)"), &[], FROM, TO).is_err());
}

#[test]
fn unqualified_clickhouse_string_decoding_cannot_prove_an_empty_result() {
    assert!(validate_remote(&sql(r"'dmz'='\x64mz'"), &[], FROM, TO).is_err());
}

#[test]
fn remote_rejections_distinguish_unsupported_limits_from_excess_work_and_denials() {
    use sqlguard::Error;
    let check = |suffix: &str| {
        let sql = format!("SELECT event_id FROM logs.events_ice_v WHERE true {suffix}");
        validate_remote(&sql, &scopes(), FROM, TO)
    };
    assert!(matches!(check("LIMIT 201"), Err(Error::Denied(_))));
    assert!(matches!(check("LIMIT 202"), Err(Error::BudgetExceeded(_))));
    assert!(matches!(
        check("LIMIT 10 OFFSET 1"),
        Err(Error::Unsupported(_))
    ));
}
