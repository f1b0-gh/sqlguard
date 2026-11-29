//! Test/local compilation harness; caller-supplied inputs do not establish authority.
#[cfg(feature = "policy-compiler")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use lo_pdp::compiler::{Input, compile};
    use serde::Deserialize;
    use serde_json::json;
    use sqlguard::{ColumnAccess, Engine, Scope, policy};
    use std::{collections::BTreeMap, io::Read};
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        sql: String,
        scopes: Vec<Scope>,
        columns: ColumnAccess,
        forbidden_columns: Vec<String>,
        policy: Input,
        mapping: BTreeMap<String, String>,
        remote_sql: Option<String>,
    }
    let mut bytes = Vec::new();
    std::io::stdin().take(131073).read_to_end(&mut bytes)?;
    if bytes.len() > 131072 {
        return Err("input budget".into());
    }
    let request: Request = serde_json::from_slice(&bytes)?;
    let program = compile(&request.policy)?;
    if let Some(remote) = &request.remote_sql {
        sqlguard::validate_remote_with_policy(
            remote,
            &request.scopes,
            "2026-11-01 00:00:00",
            "2026-11-11 00:00:00",
            &program,
            &request.mapping,
        )?;
        println!("{}", json!({"valid":true}));
        return Ok(());
    }
    let pg = policy::compile(
        &request.sql,
        &request.scopes,
        Engine::Postgres,
        &request.columns,
        &request.forbidden_columns,
        &program,
        &request.mapping,
    )?;
    let ch = policy::compile(
        &request.sql,
        &request.scopes,
        Engine::ClickHouse,
        &request.columns,
        &request.forbidden_columns,
        &program,
        &request.mapping,
    )?;
    println!(
        "{}",
        json!({"postgres":pg,"clickhouse":ch,"authority":"not_established","gateway_integration":"not_enabled"})
    );
    Ok(())
}
#[cfg(not(feature = "policy-compiler"))]
fn main() {
    eprintln!("Enable the policy-compiler feature for this experiment");
    std::process::exit(2)
}
