use serde::Deserialize;
use sqlguard::{
    ColumnAccess, Denial, Engine, Error, Requirements, Scope, compile, compile_with_columns,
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
#[derive(Debug, thiserror::Error)]
enum RequestError {
    #[error("input too large")]
    TooLarge,
    #[error("unknown dialect")]
    UnknownDialect,
}

fn refuse(error: Error) -> ! {
    use serde_json::json;
    use sqlparser::parser::ParserError;
    let reason = match &error {
        Error::Syntax(ParserError::TokenizerError(_)) => json!({"code": "tokenize"}),
        Error::Syntax(_) => json!({"code": "parse"}),
        Error::Unsupported(reason) => json!(reason),
        Error::Denied(reason) => json!(reason),
        Error::BudgetExceeded(reason) => json!(reason),
    };
    println!(
        "{}",
        json!({"error": error.to_string(), "kind": error.kind(), "reason": reason})
    );
    std::process::exit(2)
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = String::new();
    std::io::stdin().take(65537).read_to_string(&mut input)?;
    if input.len() > 65536 {
        return Err(RequestError::TooLarge.into());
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
            Err(error) => refuse(error),
        }
        return Ok(());
    }
    let input: Input = serde_json::from_str(&input)?;
    let engine = match input.engine.as_str() {
        "postgres" => Engine::Postgres,
        "clickhouse" => Engine::ClickHouse,
        _ => return Err(RequestError::UnknownDialect.into()),
    };
    let result = match (&input.columns, &input.requirements) {
        (Some(columns), Some(requirements)) => {
            compile_with_requirements(&input.sql, &input.scopes, engine, columns, requirements)
        }
        (None, Some(_)) => Err(Denial::MissingSchema.into()),
        (Some(columns), None) => compile_with_columns(&input.sql, &input.scopes, engine, columns),
        (None, None) => compile(&input.sql, &input.scopes, engine),
    };
    match result {
        Ok(result) => println!("{}", serde_json::to_string(&result)?),
        Err(error) => refuse(error),
    }
    Ok(())
}
