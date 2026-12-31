#![cfg(feature = "managed")]
mod support;
use lo_pdp_sdk::{CompilerMapping, ManagedCompiler};
use sqlguard_policy::{Dialect, managed::ManagedSqlPolicy};
use std::sync::atomic::Ordering;
use support::*;

#[tokio::test]
async fn physical_mapping_substitution_cannot_reuse_selection() {
    let (store, clock) = fixture().await;
    install(&store, &clock, "owner", OWNER).await;
    install(&store, &clock, "source", SOURCE).await;
    let consumer = compiler(&store);
    let mut value = mapping_value();
    value["host_binding"]["attributes"]["owner"] = "message".into();
    let changed =
        CompilerMapping::from_host_document(&serde_json::to_vec(&value).unwrap()).unwrap();
    let selected = consumer.prepare(&request(), deadline()).await.unwrap();
    assert!(ManagedSqlPolicy::new(selected, &changed).is_err());
    store.close().await.unwrap();
}

#[tokio::test]
async fn lowered_policy_keeps_original_fence_after_withdrawal() {
    let (store, clock) = fixture().await;
    install(&store, &clock, "owner", OWNER).await;
    let mut source = install(&store, &clock, "source", SOURCE).await;
    let consumer = compiler(&store);
    let policy = ManagedSqlPolicy::new(
        consumer.prepare(&request(), deadline()).await.unwrap(),
        &mapping(),
    )
    .unwrap();
    policy
        .selection()
        .fence(deadline())
        .await
        .unwrap()
        .check()
        .unwrap();
    source
        .activate(&caller("activator"), 1, "withdraw", None, 150, deadline())
        .await
        .unwrap();
    assert!(policy.selection().fence(deadline()).await.is_err());
    assert!(consumer.prepare(&request(), deadline()).await.is_err());
    // Generated SQL survives as diagnostics, never as renewed execution authority.
    assert_eq!(policy.mapping()["source_ip"], "src_ip");
    assert!(!policy.plan(Dialect::Postgres).allow_sql.is_empty());
    store.close().await.unwrap();
}

#[tokio::test]
async fn pinned_but_unsupported_native_bindings_refuse() {
    for (field, value) in [
        ("version", serde_json::json!(2)),
        ("relation", serde_json::json!("logs.other")),
        ("semantics", serde_json::json!("case-insensitive")),
        ("unexpected", serde_json::json!(true)),
        (
            "attributes",
            serde_json::json!({"owner":"owner", "source_ip":"owner"}),
        ),
        ("attributes", serde_json::json!({"owner":"owner"})),
    ] {
        let (store, clock) = fixture().await;
        let mut value_map = mapping_value();
        value_map["host_binding"][field] = value;
        let binding =
            CompilerMapping::from_host_document(&serde_json::to_vec(&value_map).unwrap()).unwrap();
        install_contract(
            &store,
            &clock,
            contract_with_mapping("owner", &binding),
            OWNER,
        )
        .await;
        let consumer = ManagedCompiler::new(
            store.clone(),
            vec![contract_with_mapping("owner", &binding)],
            CompilerMapping::from_host_document(&serde_json::to_vec(&value_map).unwrap()).unwrap(),
            "soc-api",
        )
        .unwrap();
        let selected = consumer.prepare(&request(), deadline()).await.unwrap();
        assert!(
            ManagedSqlPolicy::new(selected, &binding).is_err(),
            "{field}"
        );
        store.close().await.unwrap();
    }
}

#[tokio::test]
async fn combined_layers_cannot_bypass_sql_output_budget() {
    let (store, clock) = fixture().await;
    let source = format!(
        "permit(principal, action, resource) when {{ resource.owner == \"{}\" }};",
        "x".repeat(4000)
    );
    let mut contracts = Vec::new();
    for i in 0..20 {
        let id = format!("layer{i}");
        install(&store, &clock, &id, &source).await;
        contracts.push(contract(&id));
    }
    let consumer = ManagedCompiler::new(store.clone(), contracts, mapping(), "soc-api").unwrap();
    let selected = consumer.prepare(&request(), deadline()).await.unwrap();
    // Each input layer fits the old per-program budget; only composition exceeds it.
    for layer in selected.layers() {
        sqlguard_policy::lower(
            layer.program(),
            &std::collections::BTreeMap::from([
                ("owner".into(), "owner".into()),
                ("source_ip".into(), "src_ip".into()),
            ]),
            Dialect::Postgres,
        )
        .unwrap();
    }
    assert!(matches!(
        ManagedSqlPolicy::new(selected, &mapping()),
        Err(
            sqlguard_policy::managed::Error::Lowering(sqlguard_policy::LowerError::BudgetExceeded)
                | sqlguard_policy::managed::Error::CombinedBudgetExceeded
        )
    ));
    store.close().await.unwrap();
}

#[tokio::test]
async fn lowered_policy_preserves_original_identity_expiry() {
    let (store, clock) = fixture().await;
    install(&store, &clock, "owner", OWNER).await;
    install(&store, &clock, "source", SOURCE).await;
    let consumer = compiler(&store);
    let policy = ManagedSqlPolicy::new(
        consumer.prepare(&request(), deadline()).await.unwrap(),
        &mapping(),
    )
    .unwrap();
    policy
        .selection()
        .fence(deadline())
        .await
        .unwrap()
        .check()
        .unwrap();
    clock.0.store(180, Ordering::SeqCst);
    assert!(policy.selection().fence(deadline()).await.is_err());
    assert!(consumer.prepare(&request(), deadline()).await.is_err());
    store.close().await.unwrap();
}
