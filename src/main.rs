use serde::Deserialize;
use sqlguard::{
    ColumnAccess, Engine, Requirements, Scope, compile, compile_with_columns,
    compile_with_requirements, validate_remote_with_requirements,
};
use std::io::Read;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    sql: String,
    scopes: Vec<Scope>,
    engine: String,
    columns: Option<ColumnAccess>,
    requirements: Option<Requirements>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteInput {
    sql: String,
    scopes: Vec<Scope>,
    from: String,
    to: String,
    requirements: Option<Requirements>,
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = String::new();
    std::io::stdin().take(65537).read_to_string(&mut input)?;
    if input.len() > 65536 {
        return Err("input too large".into());
    }
    if std::env::args().nth(1).as_deref() == Some("--validate-remote") {
        let input: RemoteInput = serde_json::from_str(&input)?;
        match validate_remote_with_requirements(
            &input.sql,
            &input.scopes,
            &input.from,
            &input.to,
            &input.requirements.unwrap_or_else(Requirements::none),
        ) {
            Ok(()) => println!("{{\"valid\":true}}"),
            Err(error) => {
                println!("{}", serde_json::json!({"error":error}));
                std::process::exit(2);
            }
        }
        return Ok(());
    }
    let input: Input = serde_json::from_str(&input)?;
    let engine = match input.engine.as_str() {
        "postgres" => Engine::Postgres,
        "clickhouse" => Engine::ClickHouse,
        _ => return Err("unknown dialect".into()),
    };
    let result = match (&input.columns, &input.requirements) {
        (Some(columns), Some(requirements)) => {
            compile_with_requirements(&input.sql, &input.scopes, engine, columns, requirements)
        }
        (None, Some(_)) => Err("Policy requirements need an authoritative schema".into()),
        (Some(columns), None) => compile_with_columns(&input.sql, &input.scopes, engine, columns),
        (None, None) => compile(&input.sql, &input.scopes, engine),
    };
    match result {
        Ok(result) => println!("{}", serde_json::to_string(&result)?),
        Err(message) => {
            println!("{}", serde_json::json!({"error":message}));
            std::process::exit(2)
        }
    }
    Ok(())
}
