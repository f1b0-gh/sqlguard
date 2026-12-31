// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "wildcard-search")]
use sqlguard::{ColumnAccess, Engine, Scope, compile_with_columns, validate};

fn scopes() -> Vec<Scope> {
    vec![Scope {
        host_group: "dmz".into(),
        tier: "hot".into(),
    }]
}
fn columns(allow_message: bool) -> ColumnAccess {
    let available: Vec<String> = ["ts", "host_group", "tier", "event_id", "message"]
        .into_iter()
        .map(String::from)
        .collect();
    ColumnAccess {
        allowed: available
            .iter()
            .filter(|c| allow_message || *c != "message")
            .cloned()
            .collect(),
        available,
    }
}
fn compile(sql: &str) -> Result<String, sqlguard::Error> {
    compile_with_columns(sql, &scopes(), Engine::ClickHouse, &columns(true)).map(|c| c.sql)
}

#[test]
fn lowers_security_patterns_without_changing_scope_or_raw_projection() {
    for (call, expected) in [
        (
            "wc_match(message, '*PowerShell?*')",
            "message LIKE '%PowerShell_%'",
        ),
        (
            "wc_like(message, '%ADMIN%', 'lower')",
            "lower(message) LIKE '%admin%'",
        ),
        (
            "wc_match(message, '*/WP-ADMIN/*', 'decoded')",
            "lower(decodeURLComponent(message)) LIKE '%/wp-admin/%'",
        ),
        (
            "wc_regex(message, 'powershell[.]exe', true)",
            "match(message, '(?i)powershell[.]exe')",
        ),
    ] {
        let sql = format!("SELECT event_id,message FROM logs WHERE {call}");
        validate(&sql, Engine::ClickHouse).unwrap();
        let result = compile(&sql).unwrap();
        assert!(result.contains(expected), "{result}");
        assert!(result.contains("host_group = 'dmz'"), "{result}");
        assert!(result.contains("tier = 'hot'"), "{result}");
        assert!(
            result.contains("scope_from: DateTime64(6, 'UTC')"),
            "{result}"
        );
        assert!(result.ends_with("LIMIT 201"), "{result}");
        assert!(!result.contains("wc_"), "{result}");
    }
}

#[test]
fn wildcard_literal_escapes_are_serialized_once() {
    let sql = compile("SELECT message FROM logs WHERE wc_match(message, '*a_b%*')").unwrap();
    assert!(sql.contains(r"LIKE '%a\\_b\\%%'"), "{sql}");
    let sql = compile("SELECT message FROM logs WHERE wc_match(message, '*O''Reilly*')").unwrap();
    assert!(sql.contains("O''Reilly"), "{sql}");
}

#[test]
fn values_that_look_like_sql_remain_literal_data() {
    let sql = compile(
        "SELECT 'wc_match(message, 1)' AS note FROM logs WHERE wc_match(message, '*'' OR 1=1 --*')",
    )
    .unwrap();
    assert!(sql.contains("'wc_match(message, 1)'"), "{sql}");
    assert!(sql.contains("LIKE '%'' OR 1=1 --%'"), "{sql}");
    assert!(sql.contains("WHERE __soc_allowed LIMIT"), "{sql}");
}

#[test]
fn derived_views_use_the_authorized_input_even_through_aliases() {
    let sql = compile("WITH q AS (SELECT message AS m FROM logs) SELECT m FROM q WHERE wc_match(m, '*ADMIN*', 'decoded')").unwrap();
    assert!(sql.contains("lower(decodeURLComponent(m))"), "{sql}");
    assert!(!sql.contains("m_decoded"), "{sql}");
    let sql =
        compile("SELECT count(*) FROM logs l WHERE wc_match(l.message, 'com.evil.*', 'revdomain')")
            .unwrap();
    assert!(sql.contains("arrayReverse"), "{sql}");
    assert!(sql.contains("l.message"), "{sql}");
    assert!(sql.contains("\"message\" FROM logs.events_ice_v"), "{sql}");
}

#[test]
fn wildcard_never_grants_access_to_a_forbidden_field() {
    for sql in [
        "SELECT event_id FROM logs WHERE wc_match(message, '*', 'decoded')",
        "SELECT wc_regex(message, '.*') FROM logs",
        "SELECT event_id FROM logs ORDER BY wc_like(message, '%')",
        "WITH q AS (SELECT message AS m FROM logs) SELECT m FROM q WHERE wc_match(m, '*')",
    ] {
        assert!(
            compile_with_columns(sql, &scopes(), Engine::ClickHouse, &columns(false)).is_err(),
            "{sql}"
        );
    }
}

#[test]
fn new_functions_cannot_bypass_read_only_or_scope_admission() {
    for sql in [
        "SELECT message FROM logs WHERE wc_match(message, message)",
        "SELECT message FROM logs WHERE wc_match(lower(message), '*')",
        "SELECT message FROM logs WHERE wc_match(message, '*', message)",
        "SELECT message FROM logs WHERE wc_match(message, '*', 'typo')",
        "SELECT message FROM logs WHERE wc_regex(message, '(?=secret)')",
        "SELECT message FROM logs WHERE wc_regex(message, 'x', 1)",
        "SELECT message FROM logs WHERE wc_regex(message, 'x', false, 'raw', 0)",
        "SELECT message FROM logs WHERE wc_ch_predicate(message, '*')",
        "SELECT message FROM logs WHERE match(message, '.*')",
        "SELECT message FROM logs WHERE public.wc_match(message, '*')",
        "SELECT wc_match(DISTINCT message, '*') FROM logs",
        "SELECT wc_match(message, '*') OVER () FROM logs",
        "SELECT * FROM s3('https://example.com') WHERE wc_match(message, '*')",
        "SELECT * FROM logs WHERE wc_match(message, '*') SETTINGS readonly=0",
    ] {
        assert!(compile(sql).is_err(), "accepted {sql}");
    }
    let result = compile_with_columns(
        "SELECT message FROM logs WHERE wc_match(message, '*') OR true",
        &[],
        Engine::ClickHouse,
        &columns(true),
    )
    .unwrap();
    assert!(result.sql.contains("((false) AND"), "{}", result.sql);
    assert!(result.sql.contains("AS __soc_allowed"), "{}", result.sql);
}

#[test]
fn patterns_and_call_count_are_bounded_before_database_contact() {
    assert!(
        compile(&format!(
            "SELECT message FROM logs WHERE wc_match(message, '{}')",
            "x".repeat(4096)
        ))
        .is_ok()
    );
    assert!(
        compile(&format!(
            "SELECT message FROM logs WHERE wc_match(message, '{}')",
            "x".repeat(4097)
        ))
        .is_err()
    );
    for (n, accepted) in [(16, true), (17, false)] {
        let filter = vec!["wc_match(message, '*')"; n].join(" OR ");
        assert_eq!(
            validate(
                &format!("SELECT message FROM logs WHERE {filter}"),
                Engine::ClickHouse
            )
            .is_ok(),
            accepted
        );
    }
    assert!(compile("SELECT message FROM logs WHERE wc_match(message, 'a\\b')").is_err());
    assert!(compile("SELECT message FROM logs WHERE wc_match(message, '\0')").is_err());
}

#[test]
fn legacy_postgres_route_does_not_gain_unqualified_functions() {
    assert!(
        validate(
            "SELECT message FROM logs WHERE wc_match(message, '*')",
            Engine::Postgres
        )
        .is_err()
    );
}

#[test]
fn windows_view_uses_normalized_patterns_without_analyst_backslashes() {
    let sql = compile(
        "SELECT message FROM logs WHERE wc_match(message, '*/Windows/System32/*.exe', 'winpath')",
    )
    .unwrap();
    assert!(
        sql.contains(r"lower(replaceAll(message, '\\', '/'))"),
        "{sql}"
    );
    assert!(sql.contains("%/windows/system32/%.exe"), "{sql}");
    assert!(sql.contains("host_group = 'dmz'"));
}

#[test]
fn qualified_postgres_wildcard_only_admits_the_raw_matcher_with_authorized_columns() {
    let sql = "SELECT message FROM logs WHERE wc_match(message, '*token expired*')";
    let engine = Engine::PostgresWildcard;
    let compiled = compile_with_columns(sql, &scopes(), engine, &columns(true)).unwrap();
    assert!(compiled.sql.contains("public.wc_match("));
    assert_eq!(compiled.sql.matches("pg_catalog.text").count(), 3);
    assert!(matches!(
        compile_with_columns(
            "SELECT event_id FROM logs WHERE wc_match(message, '*token expired*')",
            &scopes(),
            engine,
            &columns(false)
        ),
        Err(sqlguard::Error::Denied(_))
    ));
    assert!(validate(sql, Engine::Postgres).is_err());
    for predicate in [
        "wc_match(message, '*foo*', 'decoded')",
        "wc_match(message, message)",
        "wc_regex(message, 'foo')",
        "public.wc_match(message, 'foo')",
        "unknown_function(message, 'foo')",
    ] {
        assert!(
            validate(
                &format!("SELECT message FROM logs WHERE {predicate}"),
                engine
            )
            .is_err(),
            "{predicate}"
        );
    }
}
