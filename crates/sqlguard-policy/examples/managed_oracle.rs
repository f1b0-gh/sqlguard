//! Synthetic trusted-host fixture, not a GNAP credential or deployment adapter.
//! Native qualification consumes this executable's plans and independent full PDP outcomes.
#[allow(dead_code)]
#[path = "../tests/support/mod.rs"]
mod support;
use lo_pdp_sdk::{Compiled, ManagedCompiler, Outcome};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlguard_policy::{Dialect, managed::ManagedSqlPolicy};
use std::io::{self, Read};
use support::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    sources: Vec<String>,
    rows: Vec<Row>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    id: i32,
    attributes: Value,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    io::stdin().take(262145).read_to_end(&mut bytes)?;
    if bytes.len() > 262144 {
        return Err("Oracle input budget".into());
    }
    let case: Case = serde_json::from_slice(&bytes)?;
    if case.sources.is_empty() || case.sources.len() > 32 || case.rows.len() > 128 {
        return Err("Oracle layer/row budget".into());
    }
    let (store, clock) = fixture().await;
    let mut contracts = Vec::new();
    for (index, source) in case.sources.iter().enumerate() {
        let id = format!("layer{index}");
        install(&store, &clock, &id, source).await;
        contracts.push(contract(&id));
    }
    let owner = ManagedCompiler::new(store.clone(), contracts, mapping(), "soc-api")?;
    let policy = ManagedSqlPolicy::new(owner.prepare(&request(), deadline()).await?, &mapping())?;
    let mut reference = Vec::new();
    for row in case.rows {
        let input = serde_json::to_vec(&json!({"principal":"User::\"alice\"",
            "action":"Action::\"read\"","resource":"Item::\"row\"","context":{},
            "entities":[{"uid":{"type":"Item","id":"row"},"attrs":row.attributes,"parents":[]}]}))?;
        let outcomes = policy
            .selection()
            .layers()
            .iter()
            .map(|layer| {
                Compiled::from_document(&layer.policy_revision().document)
                    .map(|compiled| compiled.evaluate(&input, 100).outcome)
            })
            .collect::<Result<Vec<_>, _>>()?;
        reference.push(json!({"event_id":row.id,
            "allowed":outcomes.iter().all(|value| *value == Outcome::Allow),
            "error":outcomes.contains(&Outcome::Unknown),"outcomes":outcomes}));
    }
    {
        let fence = policy.selection().fence(deadline()).await?;
        fence.check()?;
        println!(
            "{}",
            json!({"reference":reference,
            "mapping_digest":policy.selection().mapping_digest(),
            "layer_count":policy.selection().layers().len(),
            "postgres":policy.plan(Dialect::Postgres),
            "clickhouse":policy.plan(Dialect::ClickHouse)})
        );
    }
    store.close().await?;
    Ok(())
}
