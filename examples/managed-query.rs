//! Test-only managed row policy plus actual SQL guard. No execution authority.
#[path = "../crates/sqlguard-policy/tests/support/mod.rs"]
mod support;
use serde::Deserialize;
use serde_json::json;
use sqlguard::{
    ColumnAccess, Engine, Scope, policy, validate_remote_with_managed_policy_under_schema,
};
use sqlguard_policy::managed::ManagedSqlPolicy;
use std::{
    collections::BTreeSet,
    io::{self, Read},
};
use support::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    sql: String,
    from: String,
    to: String,
    remote_sql: Option<String>,
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    io::stdin().take(131073).read_to_end(&mut bytes)?;
    if bytes.len() > 131072 {
        return Err("Input budget".into());
    }
    let input: Input = serde_json::from_slice(&bytes)?;
    let (store, clock) = fixture().await;
    install(&store, &clock, "owner", OWNER).await;
    install(&store, &clock, "source", SOURCE).await;
    let managed = ManagedSqlPolicy::new(
        compiler(&store).prepare(&request(), deadline()).await?,
        &mapping(),
    )?;
    let scopes = vec![Scope {
        host_group: "dmz".into(),
        tier: "hot".into(),
    }];
    let output = if let Some(remote) = input.remote_sql {
        json!({"valid":validate_remote_with_managed_policy_under_schema(&remote, &scopes, &input.from, &input.to, &managed, &BTreeSet::new()).is_ok()})
    } else {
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
        let access = ColumnAccess {
            allowed: available.clone(),
            available,
        };
        let forbidden = ["owner".into(), "src_ip".into()];
        json!({"postgres":policy::compile_managed(&input.sql, &scopes, Engine::Postgres, &access, &forbidden, &managed)?,
            "clickhouse":policy::compile_managed(&input.sql, &scopes, Engine::ClickHouse, &access, &forbidden, &managed)?})
    };
    {
        let fence = managed.selection().fence(deadline()).await?;
        fence.check()?;
        println!("{output}");
    }
    store.close().await?;
    Ok(())
}
