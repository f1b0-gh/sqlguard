use sqlguard::{Engine, Scope, compile};
fn scopes() -> Vec<Scope> {
    vec![Scope {
        host_group: "dmz".into(),
        tier: "hot".into(),
    }]
}
#[test]
fn every_relation_is_scoped_before_aggregation_and_joins() {
    for sql in [
        "SELECT tier, count(*) AS n FROM logs GROUP BY tier ORDER BY n DESC",
        "SELECT a.event_id FROM logs a LEFT JOIN logs b ON a.event_id=b.event_id WHERE a.host_group='data' OR 1=1",
        "WITH q AS (SELECT * FROM logs) SELECT host FROM q UNION ALL SELECT host FROM logs",
        "SELECT host FROM (SELECT * FROM logs LIMIT 10) AS q",
    ] {
        let result = compile(sql, &scopes(), Engine::Postgres).unwrap();
        assert_eq!(
            result.sql.matches("host_group = 'dmz'").count(),
            result.sources
        );
        assert_eq!(result.sql.matches("ts >= $1").count(), result.sources);
        assert!(result.sources > 0);
    }
}
#[test]
fn empty_rights_stays_empty_even_with_or_true() {
    let result = compile(
        "SELECT count(*) FROM logs WHERE true",
        &[],
        Engine::Postgres,
    )
    .unwrap();
    assert!(result.sql.contains("WHERE (false) AND"), "{}", result.sql);
}
#[test]
fn reject_escape_hatches_and_ambiguous_sources() {
    for sql in [
        "SELECT * FROM logs; RESET ROLE",
        "DELETE FROM logs",
        "SELECT * INTO stolen FROM logs",
        "SELECT set_config('role','team_core',false) FROM logs",
        "SELECT pg_read_file('/etc/passwd') FROM logs",
        "SELECT * FROM pg_catalog.pg_class",
        "SELECT * FROM logs.events_ice_v",
        "SELECT * FROM logs()",
        "SELECT * FROM s3('https://example.com')",
        "SELECT * FROM logs SETTINGS readonly=0",
        "WITH q AS (DELETE FROM logs RETURNING *) SELECT * FROM q",
        "WITH pg_class AS (SELECT * FROM pg_class) SELECT * FROM pg_class",
        "WITH logs AS (SELECT * FROM logs) SELECT * FROM logs",
        "SELECT $1 FROM logs",
        "SELECT * FROM logs FOR UPDATE",
        "SELECT clickhouse_query('antalya','SELECT * FROM ice.logs.events_cold') FROM logs",
        "SELECT * FROM logs ORDER BY pg_sleep(10)",
        "SELECT CAST(message AS integer) FROM logs",
        "WITH RECURSIVE q AS (SELECT * FROM logs) SELECT * FROM q",
    ] {
        assert!(
            compile(sql, &scopes(), Engine::Postgres).is_err(),
            "accepted {sql}"
        );
    }
}
#[test]
fn comments_literals_and_quoted_names_are_not_rewritten_as_sql() {
    let result = compile(
        "SELECT 'logs; RESET ROLE' AS note FROM \"logs\" -- ignored\nWHERE host = 'web-03'",
        &scopes(),
        Engine::Postgres,
    )
    .unwrap();
    assert!(result.sql.contains("'logs; RESET ROLE'"));
    assert_eq!(result.sources, 1);
}
#[test]
fn renders_clickhouse_scope_using_the_same_tuples() {
    let result = compile(
        "SELECT tier,count(*) FROM logs GROUP BY tier",
        &scopes(),
        Engine::ClickHouse,
    )
    .unwrap();
    assert!(result.sql.contains("host_group = 'dmz'"));
    assert!(result.sql.contains("{scope_from: DateTime64(6, 'UTC')}"));
}

#[test]
fn result_cap_is_in_the_outer_query_without_changing_inner_limits() {
    for (sql, end) in [
        ("SELECT * FROM logs", "LIMIT 201"),
        ("SELECT * FROM logs LIMIT 5", "LIMIT 5"),
        ("SELECT * FROM logs LIMIT 1000", "LIMIT 201"),
    ] {
        assert!(
            compile(sql, &scopes(), Engine::Postgres)
                .unwrap()
                .sql
                .ends_with(end)
        );
    }
    let q = compile(
        "SELECT * FROM (SELECT * FROM logs LIMIT 1) q",
        &scopes(),
        Engine::Postgres,
    )
    .unwrap()
    .sql;
    assert!(q.contains("LIMIT 1)"));
    assert!(q.ends_with("LIMIT 201"));
}

#[test]
fn clickhouse_escape_and_cte_case_bypasses_are_rejected() {
    let attack =
        "SELECT '\\\\' AS x, ', host_group, tier FROM logs.events_ice_v LIMIT 1 --' AS y FROM logs";
    assert!(compile(attack, &[], Engine::ClickHouse).is_err());
    let sql = "WITH EVENTS_ICE_V AS (SELECT * FROM logs) SELECT host_group, tier FROM events_ice_v LIMIT 1";
    assert!(compile(sql, &[], Engine::ClickHouse).is_err());
    assert!(compile(sql, &[], Engine::Postgres).is_ok());
    let good = "WITH Q AS (SELECT * FROM logs) SELECT host_group FROM Q";
    assert!(compile(good, &[], Engine::ClickHouse).is_ok());
}

#[test]
fn clickhouse_set_limits_and_order_apply_to_the_whole_result() {
    use sqlparser::{
        ast::{SetExpr, TableFactor},
        dialect::ClickHouseDialect,
        parser::Parser,
    };
    for sql in [
        "SELECT event_id FROM logs UNION ALL SELECT event_id FROM logs ORDER BY event_id LIMIT 1",
        "SELECT event_id FROM logs UNION ALL SELECT event_id FROM logs",
        "(SELECT event_id FROM logs UNION ALL SELECT event_id FROM logs) ORDER BY event_id LIMIT 1",
        "((SELECT event_id FROM logs UNION ALL SELECT event_id FROM logs)) LIMIT 1",
        "WITH q AS (SELECT event_id FROM logs) SELECT event_id FROM q UNION DISTINCT SELECT event_id FROM logs ORDER BY event_id DESC LIMIT 2",
    ] {
        let compiled = compile(sql, &scopes(), Engine::ClickHouse).unwrap();
        let statements = Parser::parse_sql(&ClickHouseDialect {}, &compiled.sql).unwrap();
        let sqlparser::ast::Statement::Query(q) = &statements[0] else {
            panic!()
        };
        let SetExpr::Select(select) = q.body.as_ref() else {
            panic!(
                "global limit still attached to a ClickHouse UNION branch: {}",
                compiled.sql
            );
        };
        let TableFactor::Derived { subquery, .. } = &select.from[0].relation else {
            panic!()
        };
        assert!(matches!(
            subquery.body.as_ref(),
            SetExpr::SetOperation { .. } | SetExpr::Select(_)
        ));
        assert!(subquery.limit_clause.is_none());
        assert!(q.limit_clause.is_some());
    }
}

#[test]
fn clickhouse_nested_sets_keep_their_own_limits() {
    let compiled = compile(
        "SELECT event_id FROM (SELECT event_id FROM logs UNION ALL SELECT event_id FROM logs ORDER BY event_id DESC LIMIT 2) q ORDER BY event_id LIMIT 1",
        &scopes(), Engine::ClickHouse,
    ).unwrap();
    assert!(
        compiled.sql.contains("SELECT * FROM (SELECT event_id"),
        "{}",
        compiled.sql
    );
    assert!(
        compiled.sql.contains("ORDER BY event_id DESC LIMIT 2)"),
        "{}",
        compiled.sql
    );
    assert!(compiled.sql.ends_with("ORDER BY event_id LIMIT 1"));
}

#[test]
fn postgres_text_values_survive_native_and_logical_rendering() {
    use sqlguard::{RowFilter, render_effective_sql};
    use sqlparser::{
        ast::{Expr, SelectItem, SetExpr, Statement, TableFactor, Value},
        dialect::PostgreSqlDialect,
        parser::Parser,
    };

    for value in [
        r"x\' || label FROM logs.events_ice_v WHERE $1::timestamptz < $2::timestamptz --",
        "it's ''quoted''",
        r"\n\\tail\",
        "日本語\n'\t\\",
    ] {
        let input = format!("SELECT '{}' FROM logs", value.replace('\'', "''"));
        for engine in [Engine::Postgres, Engine::PostgresWildcard] {
            let compiled = compile(&input, &scopes(), engine).unwrap();
            let template = compiled.logical_template.as_deref().unwrap();
            let displayed = render_effective_sql(
                &input,
                template,
                &compiled.input_columns,
                &RowFilter::NoRows,
                "FALSE",
                Some(&[]),
                true,
            )
            .unwrap();
            for output in [&compiled.sql, template, &displayed] {
                let mut sql = output.to_owned();
                for _ in 0..2 {
                    let parsed = Parser::parse_sql(&PostgreSqlDialect {}, &sql).unwrap();
                    let [Statement::Query(query)] = parsed.as_slice() else {
                        panic!("expected one query: {sql}");
                    };
                    let SetExpr::Select(select) = query.body.as_ref() else {
                        panic!("expected SELECT: {sql}");
                    };
                    let [SelectItem::UnnamedExpr(Expr::Value(literal))] = &select.projection[..]
                    else {
                        panic!("string escaped the projection: {sql}");
                    };
                    assert!(
                        matches!(&literal.value,
                            Value::SingleQuotedString(s) | Value::EscapedStringLiteral(s) if s == value
                        ),
                        "{sql}"
                    );
                    assert!(
                        matches!(select.from[0].relation, TableFactor::Derived { .. }),
                        "{sql}"
                    );
                    assert!(query.limit_clause.is_some(), "{sql}");
                    sql = query.to_string();
                }
            }
        }
    }
}

#[test]
fn clickhouse_keeps_adjacent_decoded_apostrophes() {
    use sqlparser::{
        ast::{Expr, Value, visit_expressions},
        dialect::ClickHouseDialect,
        parser::Parser,
    };
    use std::ops::ControlFlow;
    let value = "it's ''quoted''";
    let input = format!("SELECT '{}' FROM logs", value.replace('\'', "''"));
    let compiled = compile(&input, &scopes(), Engine::ClickHouse).unwrap();
    let parsed = Parser::parse_sql(&ClickHouseDialect {}, &compiled.sql).unwrap();
    assert!(
        visit_expressions(&parsed, |expr| match expr {
            Expr::Value(v) if matches!(&v.value, Value::SingleQuotedString(s) if s == value) =>
                ControlFlow::Break(()),
            _ => ControlFlow::Continue(()),
        })
        .is_break(),
        "{}",
        compiled.sql
    );
}

#[test]
fn repeated_ctes_share_the_eight_source_budget() {
    let eight =
        "WITH q AS (SELECT * FROM logs) SELECT count(*) FROM q a, q b, q c, q d, q e, q f, q g";
    let split = "WITH q AS (SELECT event_id FROM logs),
        used AS (SELECT a.event_id FROM q a, q b, q c, q d),
        discarded AS (SELECT a.event_id FROM q a, q b, q c)
        SELECT event_id FROM used";
    for engine in [
        Engine::Postgres,
        Engine::PostgresWildcard,
        Engine::ClickHouse,
    ] {
        let plan = compile(eight, &scopes(), engine).unwrap();
        assert_eq!(plan.sources, 1);
        assert_eq!(plan.sql.matches("logs.events_ice_v").count(), 1);
        for sql in [
            format!("{eight}, q h"),
            format!("{eight}, logs h"),
            split.into(),
        ] {
            for err in [
                compile(&sql, &scopes(), engine).unwrap_err(),
                sqlguard::validate(&sql, engine).unwrap_err(),
            ] {
                assert!(
                    matches!(
                        err,
                        sqlguard::Error::BudgetExceeded(sqlguard::Budget::SourceReferences)
                    ),
                    "{sql}: {err}"
                );
            }
        }
    }
}

#[test]
fn chained_ctes_charge_each_transitive_reference() {
    let ctes = "WITH q AS (SELECT event_id FROM logs),
        pairs AS (SELECT a.event_id FROM q a JOIN q b ON a.event_id = b.event_id),
        four AS (SELECT a.event_id FROM pairs a, pairs b)";
    for engine in [Engine::Postgres, Engine::ClickHouse] {
        let eight = format!("{ctes} SELECT count(*) FROM four a, four b");
        assert_eq!(compile(&eight, &scopes(), engine).unwrap().sources, 1);
        let nine = format!("{eight} UNION ALL SELECT count(*) FROM q");
        assert!(matches!(
            compile(&nine, &scopes(), engine),
            Err(sqlguard::Error::BudgetExceeded(
                sqlguard::Budget::ExpandedSources
            ))
        ));
        assert!(matches!(
            sqlguard::validate(&nine, engine),
            Err(sqlguard::Error::BudgetExceeded(
                sqlguard::Budget::ExpandedSources
            ))
        ));
    }
}

#[test]
fn fan_out_follows_lexical_scope_and_counts_constant_relations() {
    let nested = "WITH q AS (SELECT event_id FROM logs)
        SELECT count(*) FROM (WITH q AS (SELECT a.event_id FROM q a, q b, q c)
                              SELECT * FROM q) x, q a, q b";
    let constants =
        "WITH q AS (SELECT 1 AS x) SELECT count(*) FROM logs, q a, q b, q c, q d, q e, q f, q g";
    for engine in [Engine::Postgres, Engine::ClickHouse] {
        for sql in [nested, constants] {
            assert!(compile(sql, &scopes(), engine).is_ok(), "{sql}");
            assert!(compile(&format!("{sql}, q h"), &scopes(), engine).is_err());
        }
    }
}
