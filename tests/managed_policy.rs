#![cfg(feature = "managed-policy")]
#[path = "../crates/sqlguard-policy/tests/support/mod.rs"]
mod support;
use sqlguard::{
    ColumnAccess, Engine, Scope, policy, validate_remote_with_managed_policy_under_schema,
};
use sqlguard_policy::managed::ManagedSqlPolicy;
use std::collections::BTreeSet;
use support::*;

fn scopes() -> Vec<Scope> {
    vec![Scope {
        host_group: "dmz".into(),
        tier: "hot".into(),
    }]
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
fn remote(predicate: &str) -> String {
    format!(
        "SELECT event_id FROM logs.events_ice_v WHERE host_group='dmz' AND tier='hot' AND ts >= cast('2026-11-01 00:00:00' as DateTime64(6, 'UTC')) AND ts < cast('2026-11-11 00:00:00' as DateTime64(6, 'UTC')) AND ({predicate}) LIMIT 201"
    )
}

#[tokio::test]
async fn remote_plan_must_imply_each_required_layer() {
    let (store, clock) = fixture().await;
    install(&store, &clock, "owner", OWNER).await;
    install(&store, &clock, "source", SOURCE).await;
    let managed = ManagedSqlPolicy::new(
        compiler(&store)
            .prepare(&request(), deadline())
            .await
            .unwrap(),
        &mapping(),
    )
    .unwrap();
    for (predicate, expected) in [
        ("owner='alice' AND src_ip='approved'", true),
        ("owner='alice'", false),
        ("src_ip='approved'", false),
        ("owner='alice' OR src_ip='approved'", false),
        ("owner='alice' AND src_ip='blocked'", false),
        ("true", false),
    ] {
        let actual = validate_remote_with_managed_policy_under_schema(
            &remote(predicate),
            &scopes(),
            "2026-11-01 00:00:00",
            "2026-11-11 00:00:00",
            &managed,
            &BTreeSet::new(),
        );
        assert_eq!(actual.is_ok(), expected, "{predicate}: {actual:?}");
    }
    store.close().await.unwrap();
}

#[tokio::test]
async fn managed_rewrite_preserves_field_denials_and_error_domain() {
    let (store, clock) = fixture().await;
    install(&store, &clock, "owner", OWNER).await;
    install(&store, &clock, "source", SOURCE).await;
    let managed = ManagedSqlPolicy::new(
        compiler(&store)
            .prepare(&request(), deadline())
            .await
            .unwrap(),
        &mapping(),
    )
    .unwrap();
    let forbidden = ["owner".into(), "src_ip".into()];
    for engine in [Engine::Postgres, Engine::ClickHouse] {
        for query in [
            "SELECT owner FROM logs",
            "SELECT count(*) FROM logs WHERE src_ip='approved'",
            "SELECT message FROM logs ORDER BY owner",
        ] {
            assert!(
                policy::compile_managed(query, &scopes(), engine, &access(), &forbidden, &managed)
                    .is_err()
            );
        }
        let plan = policy::compile_managed(
            "SELECT count(*) AS n FROM logs WHERE event_id=999 LIMIT 0",
            &scopes(),
            engine,
            &access(),
            &forbidden,
            &managed,
        )
        .unwrap();
        // Analyst conditions and permit predicates must never hide a record error.
        assert!(!plan.error_probe_sql.contains("999"));
        assert!(!plan.error_probe_sql.contains("alice"));
        assert!(!plan.error_probe_sql.contains("approved"));
        assert!(!plan.error_probe_sql.contains("count"));
        let mut native = access();
        native.allowed.retain(|name| name != "src_ip");
        assert!(
            policy::compile_managed(
                "SELECT event_id FROM logs",
                &scopes(),
                engine,
                &native,
                &[],
                &managed
            )
            .is_err()
        );
    }
    store.close().await.unwrap();
}

#[tokio::test]
async fn wildcard_source_requires_native_bounds_scope_and_every_pushed_layer() {
    let (store, clock) = fixture().await;
    install(&store, &clock, "owner", OWNER).await;
    install(&store, &clock, "source", SOURCE).await;
    let managed = ManagedSqlPolicy::new(
        compiler(&store)
            .prepare(&request(), deadline())
            .await
            .unwrap(),
        &mapping(),
    )
    .unwrap();
    let sql = "SELECT `id`, `ts`, `owner`, `message`, `host_group`, `tier` FROM logs.events_ice_v WHERE `ts` >= fromUnixTimestamp64Micro(1795737600000000, 'UTC') AND `ts` < fromUnixTimestamp64Micro(1795824000000000, 'UTC') AND like(message, '%token expired%') AND `host_group` = 'dmz' AND `tier` = 'hot' AND `owner` = 'alice' AND `src_ip` = 'approved'";
    let check = |sql: &str, cap| {
        policy::validate_wildcard_remote(
            sql,
            &scopes(),
            "2026-11-27 00:00:00.000000",
            "2026-11-28 00:00:00.000000",
            &managed,
            &BTreeSet::new(),
            cap,
        )
    };
    assert_eq!(check(sql, 1000), Ok(()));
    assert_eq!(
        check(&format!("{sql} ORDER BY `id` DESC LIMIT 50"), 1000),
        Ok(())
    );
    for changed in [
        sql.replace("1795737600000000", "1795737599999999"),
        sql.replace("1795824000000000", "1795824000000001"),
        sql.replace("'UTC'", "'Europe/Paris'"),
        sql.replace("fromUnixTimestamp64Micro", "fromUnixTimestamp64Milli"),
        sql.replace("`host_group` = 'dmz'", "true"),
        sql.replace("`tier` = 'hot'", "true"),
        sql.replace("`owner` = 'alice'", "true"),
        sql.replace("`src_ip` = 'approved'", "true"),
        sql.replace("logs.events_ice_v", "logs.other"),
        format!("{sql} OR true"),
        format!("{sql} GROUP BY ALL"),
        format!("{sql} AND id IN other_table"),
        format!("{sql} AND dictGet('other', 'n', id)=0"),
        format!("{sql} ORDER BY `id` WITH FILL LIMIT 50"),
        sql.replace("SELECT `id`", "SELECT count(*)"),
        format!("{sql} AND id IN (SELECT id FROM logs.events_ice_v)"),
    ] {
        assert!(check(&changed, 1000).is_err(), "{changed}");
    }
    assert!(check(sql, 0).is_err());
    assert!(check(sql, 10001).is_err());
    assert!(
        validate_remote_with_managed_policy_under_schema(
            sql,
            &scopes(),
            "2026-11-27 00:00:00",
            "2026-11-28 00:00:00",
            &managed,
            &BTreeSet::new()
        )
        .is_err()
    );
    let compile = |nn: &BTreeSet<String>| {
        policy::compile_managed_wildcard(
            "SELECT event_id FROM logs",
            &scopes(),
            Engine::Postgres,
            &access(),
            &[],
            &managed,
            nn,
        )
        .unwrap()
    };
    let nullable = compile(&BTreeSet::new());
    let required = compile(&BTreeSet::from(["owner".into(), "src_ip".into()]));
    assert!(nullable.policy.allow_sql.contains("COALESCE"));
    assert!(
        !required.policy.allow_sql.contains("COALESCE"),
        "{}",
        required.policy.allow_sql
    );
    assert_eq!(nullable.error_probe_sql, required.error_probe_sql);
    store.close().await.unwrap();
}

#[tokio::test]
async fn both_remote_profiles_reject_unequal_unmentioned_scope_values() {
    let (store, clock) = fixture().await;
    install(&store, &clock, "owner", OWNER).await;
    install(&store, &clock, "source", SOURCE).await;
    let managed = ManagedSqlPolicy::new(
        compiler(&store)
            .prepare(&request(), deadline())
            .await
            .unwrap(),
        &mapping(),
    )
    .unwrap();
    let from = "2026-11-27 00:00:00";
    let to = "2026-11-28 00:00:00";
    // The second branch permits (prod, cold) although every literal in the
    // statement is excluded from both columns. The policy and time guards hold.
    let exclusions = [
        "dmz",
        "hot",
        "UTC",
        from,
        to,
        "alice",
        "approved",
        "%token expired%",
    ]
    .map(|value| format!("host_group != '{value}' AND tier != '{value}'"))
    .join(" AND ");
    let select = format!(
        "SELECT id FROM logs.events_ice_v WHERE ((host_group='dmz' AND tier='hot') OR (host_group != tier AND {exclusions})) AND like(message, '%token expired%') AND owner='alice' AND src_ip='approved'"
    );
    let pg_clickhouse = format!(
        "{select} AND ts >= cast('{from}' AS DateTime64(6, 'UTC')) AND ts < cast('{to}' AS DateTime64(6, 'UTC')) LIMIT 201"
    );
    let wildcard = format!(
        "{select} AND ts >= fromUnixTimestamp64Micro(1795737600000000, 'UTC') AND ts < fromUnixTimestamp64Micro(1795824000000000, 'UTC')"
    );
    let non_null = BTreeSet::new();
    let pg_result = validate_remote_with_managed_policy_under_schema(
        &pg_clickhouse,
        &scopes(),
        from,
        to,
        &managed,
        &non_null,
    );
    let wildcard_result =
        policy::validate_wildcard_remote(&wildcard, &scopes(), from, to, &managed, &non_null, 1000);
    assert_eq!(
        (pg_result.is_ok(), wildcard_result.is_ok()),
        (false, false),
        "pg_clickhouse={pg_result:?}, pg_wildcard={wildcard_result:?}"
    );
    store.close().await.unwrap();
}

#[tokio::test]
async fn principal_scope_heads_fit_the_governed_wildcard_profile() {
    use lo_pdp_sdk::{
        CompilerMapping, CompilerRequest, DeploymentContract, ManagedCompiler, ManagedDeployment,
    };
    use serde_json::json;
    let schema = "entity User { issuer: String, subject: String }; entity Item { owner: String }; action read appliesTo {principal: User, resource: Item, context: {}};";
    let issuer = "http://127.0.0.1:4350/realms/lookout";
    let alice = "10000000-0000-4000-8000-000000000001";
    let bob = "10000000-0000-4000-8000-000000000002";
    let nested = format!(
        "permit(principal, action, resource) when {{ principal.issuer == \"{issuer}\" && ((principal.subject == \"{alice}\" && resource.owner == \"alice\") || (principal.subject == \"{bob}\" && resource.owner == \"reviewer\")) }};"
    );
    let uid = |iss: &str, sub: &str| {
        format!(
            "User::{}",
            json!(serde_json::to_string(&(iss, sub)).unwrap())
        )
    };
    let scoped = [(alice, "alice"), (bob, "reviewer")]
        .map(|(sub, owner)| {
            format!(
                "permit(principal == {}, action, resource) when {{resource.owner == {}}};",
                uid(issuer, sub),
                json!(owner)
            )
        })
        .join("\n");
    for (source, compact) in [(nested, false), (scoped, true)] {
        let document = json!({"version":1,"expires_at":200,"policy":{"kind":"cedar","schema":schema,"source":source}});
        let mut mapped = mapping_value();
        mapped["schema"] = json!(schema);
        mapped["host_binding"]["attributes"] = json!({"owner":"owner"});
        let mapping =
            CompilerMapping::from_host_document(&serde_json::to_vec(&mapped).unwrap()).unwrap();
        let mut definition = definition("owner", &mapping);
        definition["template"] = document.clone();
        let contract = || {
            DeploymentContract::from_document(&serde_json::to_vec(&definition).unwrap()).unwrap()
        };
        let (store, clock) = fixture().await;
        let mut deployment = ManagedDeployment::new(store.clone(), contract(), clock).unwrap();
        deployment.provision("init", 150, deadline()).await.unwrap();
        let revision = deployment
            .publish(
                &caller("editor"),
                None,
                "first",
                &serde_json::to_vec(&document).unwrap(),
                150,
                deadline(),
            )
            .await
            .unwrap();
        deployment
            .activate(
                &caller("activator"),
                0,
                "select",
                Some(reference(&revision)),
                150,
                deadline(),
            )
            .await
            .unwrap();
        let compiler = ManagedCompiler::new(
            store.clone(),
            vec![contract()],
            CompilerMapping::from_host_document(&serde_json::to_vec(&mapped).unwrap()).unwrap(),
            "soc-api",
        )
        .unwrap();
        let available = [
            "ts",
            "id",
            "owner",
            "message",
            "host_group",
            "tier",
            "src_ip",
        ]
        .map(String::from)
        .to_vec();
        let access = ColumnAccess {
            allowed: available.clone(),
            available,
        };
        let non_null = BTreeSet::from(["owner".to_owned()]);
        for (iss, sub, owner) in [
            (issuer, alice, Some("alice")),
            (issuer, bob, Some("reviewer")),
            ("https://different.example", alice, None),
            (issuer, "unknown", None),
        ] {
            let mut fixed = fixed();
            fixed.principal = uid(iss, sub);
            fixed.principal_attributes = json!({"issuer":iss,"subject":sub});
            let req = CompilerRequest::from_authenticated_host(fixed, 100, 180).unwrap();
            let policy =
                ManagedSqlPolicy::new(compiler.prepare(&req, deadline()).await.unwrap(), &mapping)
                    .unwrap();
            let compile = |sql: &str| {
                policy::compile_managed_wildcard(
                    sql,
                    &scopes(),
                    Engine::Postgres,
                    &access,
                    &["message".into()],
                    &policy,
                    &non_null,
                )
            };
            let latest = compile("SELECT ts,id,owner FROM logs ORDER BY ts DESC,id DESC LIMIT 50");
            if !compact {
                assert!(latest.unwrap_err().contains("recursion limit exceeded"));
                break;
            }
            latest.unwrap();
            compile("SELECT owner, COUNT(*) AS events FROM logs GROUP BY owner ORDER BY events DESC, owner ASC LIMIT 20").unwrap();
            #[cfg(feature = "wildcard-search")]
            {
                compile("SELECT id FROM logs WHERE wc_match(src_ip, '10.*')").unwrap();
                assert!(
                    compile("SELECT id FROM logs WHERE wc_match(message, '*token expired*')")
                        .unwrap_err()
                        .contains("outside its authorized schema")
                );
            }
            assert!(
                compile("SELECT message FROM logs")
                    .unwrap_err()
                    .contains("outside its authorized schema")
            );
            for candidate in ["alice", "reviewer"] {
                let sql = format!(
                    "SELECT id FROM logs.events_ice_v WHERE host_group='dmz' AND tier='hot' AND ts >= fromUnixTimestamp64Micro(1795737600000000, 'UTC') AND ts < fromUnixTimestamp64Micro(1795824000000000, 'UTC') AND owner='{candidate}'"
                );
                let actual = policy::validate_wildcard_remote(
                    &sql,
                    &scopes(),
                    "2026-11-27 00:00:00",
                    "2026-11-28 00:00:00",
                    &policy,
                    &non_null,
                    1000,
                );
                assert_eq!(
                    actual.is_ok(),
                    owner == Some(candidate),
                    "{iss}/{sub}/{candidate}, {actual:?}"
                );
            }
        }
        store.close().await.unwrap();
    }
}

#[tokio::test]
async fn managed_probe_preserves_protected_text_on_postgres_reparse() {
    use sqlparser::{
        ast::{Expr, Statement, Value, visit_expressions},
        dialect::PostgreSqlDialect,
        parser::Parser,
    };
    use std::ops::ControlFlow;

    let protected = r"policy\''owner\\end'";
    let owner = format!(
        "permit(principal,action,resource) when {{resource.owner == {} && resource.source_ip == \"blocked\"}};",
        serde_json::to_string(protected).unwrap()
    );
    let (store, clock) = fixture().await;
    install(&store, &clock, "owner", &owner).await;
    install(&store, &clock, "source", SOURCE).await;
    let managed = ManagedSqlPolicy::new(
        compiler(&store)
            .prepare(&request(), deadline())
            .await
            .unwrap(),
        &mapping(),
    )
    .unwrap();
    let plan = policy::compile_managed(
        "SELECT event_id FROM logs",
        &scopes(),
        Engine::Postgres,
        &access(),
        &["owner".into()],
        &managed,
    )
    .unwrap();
    // The adapter parses and prints the generated probe when substituting its page source.
    let mut sql = plan.error_probe_sql;
    for _ in 0..2 {
        let statements = Parser::parse_sql(&PostgreSqlDialect {}, &sql).unwrap();
        let [Statement::Query(probe)] = statements.as_slice() else {
            panic!("expected one error probe: {sql}");
        };
        assert!(visit_expressions(probe, |expr| match expr {
            Expr::Value(v) if matches!(&v.value, Value::EscapedStringLiteral(s) if s == protected) =>
                ControlFlow::Break(()),
            _ => ControlFlow::Continue(()),
        }).is_break(), "{sql}");
        sql = probe.to_string();
    }
    store.close().await.unwrap();
}
