#![cfg(feature = "managed")]
//! Alert reads must preserve every original business layer and never borrow a
//! mapping approved for log search, even when column names happen to match.
#[allow(dead_code)] // The original-store fixture is shared with log-policy tests.
mod support;
use lo_pdp_sdk::{CompilerMapping, ManagedCompiler};
use serde_json::{Value, json};
use sqlguard_policy::managed::{ManagedAlertPolicy, ManagedSqlPolicy};
use std::sync::atomic::Ordering;
use support::*;

fn alert_mapping_value() -> Value {
    let mut value = mapping_value();
    value["host_binding"] = json!({
        "version":2, "relation":"public.alerts", "semantics":"soc-alert-text-v1",
        "attributes":{"owner":"user", "source_ip":"host"},
        "field_policy_digest":"a".repeat(64)
    });
    value
}

fn binding(value: &Value) -> CompilerMapping {
    CompilerMapping::from_host_document(&serde_json::to_vec(value).unwrap()).unwrap()
}

#[tokio::test]
async fn alert_mapping_preserves_all_layers_original_inputs_and_expiry() {
    let (store, clock) = fixture().await;
    let mapping = binding(&alert_mapping_value());
    for (id, source) in [("owner", OWNER), ("source", SOURCE)] {
        install_contract(&store, &clock, contract_with_mapping(id, &mapping), source).await;
    }
    let compiler = ManagedCompiler::new(
        store.clone(),
        vec![
            contract_with_mapping("owner", &mapping),
            contract_with_mapping("source", &mapping),
        ],
        binding(&alert_mapping_value()),
        "soc-api",
    )
    .unwrap();
    let selected = compiler.prepare(&request(), deadline()).await.unwrap();
    let policy = ManagedAlertPolicy::new(selected, &mapping).unwrap();
    assert_eq!(policy.mapping_document(), mapping.host_document());
    assert_eq!(policy.field_policy_digest(), "a".repeat(64));
    assert_eq!(policy.selection().layers().len(), 2);
    assert!(policy.plan().allow_sql.contains("\"user\""));
    assert!(policy.plan().allow_sql.contains("alice"));
    assert!(policy.plan().allow_sql.contains("\"host\""));
    assert!(policy.plan().allow_sql.contains("approved"));
    assert_eq!(
        policy
            .plan()
            .required_fields
            .iter()
            .map(|f| f.column.as_str())
            .collect::<Vec<_>>(),
        ["user", "host"]
    );
    policy
        .selection()
        .fence(deadline())
        .await
        .unwrap()
        .check()
        .unwrap();
    clock.0.store(180, Ordering::SeqCst);
    assert!(policy.selection().fence(deadline()).await.is_err());
    assert!(compiler.prepare(&request(), deadline()).await.is_err());
    store.close().await.unwrap();
}

#[tokio::test]
async fn alert_and_log_policy_constructors_cannot_exchange_authority() {
    for alert in [false, true] {
        let (store, clock) = fixture().await;
        let value = if alert {
            alert_mapping_value()
        } else {
            mapping_value()
        };
        let mapping = binding(&value);
        install_contract(
            &store,
            &clock,
            contract_with_mapping("owner", &mapping),
            OWNER,
        )
        .await;
        let compiler = ManagedCompiler::new(
            store.clone(),
            vec![contract_with_mapping("owner", &mapping)],
            binding(&value),
            "soc-api",
        )
        .unwrap();
        let selected = compiler.prepare(&request(), deadline()).await.unwrap();
        if alert {
            assert!(
                ManagedSqlPolicy::new(selected, &mapping).is_err(),
                "alert mapping entered log compiler"
            );
        } else {
            assert!(
                ManagedAlertPolicy::new(selected, &mapping).is_err(),
                "log mapping authorized alert reads"
            );
        }
        store.close().await.unwrap();
    }
}

#[tokio::test]
async fn alert_policy_refuses_substituted_or_unpinned_native_contracts() {
    for mutation in [
        "relation",
        "semantics",
        "field-pin",
        "null-pin",
        "short-pin",
        "non-hex-pin",
        "legacy-pinless",
        "version",
        "substitution",
    ] {
        let (store, clock) = fixture().await;
        let mut value = alert_mapping_value();
        match mutation {
            "relation" => value["host_binding"]["relation"] = json!("public.other"),
            "semantics" => value["host_binding"]["semantics"] = json!("soc-log-text-v1"),
            "field-pin" | "legacy-pinless" => {
                value["host_binding"]
                    .as_object_mut()
                    .unwrap()
                    .remove("field_policy_digest");
                if mutation == "legacy-pinless" {
                    value["host_binding"]["version"] = json!(1);
                }
            }
            "null-pin" => value["host_binding"]["field_policy_digest"] = Value::Null,
            "short-pin" => value["host_binding"]["field_policy_digest"] = json!("a".repeat(63)),
            "non-hex-pin" => value["host_binding"]["field_policy_digest"] = json!("g".repeat(64)),
            "version" => value["host_binding"]["version"] = json!(1),
            _ => (),
        }
        let mapping = binding(&value);
        install_contract(
            &store,
            &clock,
            contract_with_mapping("owner", &mapping),
            OWNER,
        )
        .await;
        let compiler = ManagedCompiler::new(
            store.clone(),
            vec![contract_with_mapping("owner", &mapping)],
            binding(&value),
            "soc-api",
        )
        .unwrap();
        let selected = compiler.prepare(&request(), deadline()).await.unwrap();
        if mutation == "substitution" {
            value["host_binding"]["attributes"]["owner"] = json!("title");
        }
        assert!(
            ManagedAlertPolicy::new(selected, &binding(&value)).is_err(),
            "{mutation}"
        );
        store.close().await.unwrap();
    }
}

#[tokio::test]
async fn alert_policy_cannot_reopen_a_withdrawn_required_layer() {
    let (store, clock) = fixture().await;
    let mapping = binding(&alert_mapping_value());
    install_contract(
        &store,
        &clock,
        contract_with_mapping("owner", &mapping),
        OWNER,
    )
    .await;
    let mut source = install_contract(
        &store,
        &clock,
        contract_with_mapping("source", &mapping),
        SOURCE,
    )
    .await;
    let compiler = ManagedCompiler::new(
        store.clone(),
        vec![
            contract_with_mapping("owner", &mapping),
            contract_with_mapping("source", &mapping),
        ],
        binding(&alert_mapping_value()),
        "soc-api",
    )
    .unwrap();
    let policy = ManagedAlertPolicy::new(
        compiler.prepare(&request(), deadline()).await.unwrap(),
        &mapping,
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
    assert!(compiler.prepare(&request(), deadline()).await.is_err());
    store.close().await.unwrap();
}
