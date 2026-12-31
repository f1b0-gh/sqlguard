//! Trusted local compilation tool; no database access or policy authentication.
use lo_pdp::compiler::{Input, compile};
use serde::Deserialize;
use serde_json::json;
use sqlguard_policy::{Dialect, lower};
use std::{
    collections::BTreeMap,
    io::{self, Read},
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    policy: Input,
    mapping: BTreeMap<String, String>,
}

#[derive(Debug, thiserror::Error)]
enum RequestError {
    #[error("Input budget exceeded")]
    InputBudget,
    #[error("Output budget exceeded")]
    OutputBudget,
}

fn run() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    io::stdin().take(131073).read_to_end(&mut bytes)?;
    if bytes.len() > 131072 {
        return Err(RequestError::InputBudget.into());
    }
    let request: Request = serde_json::from_slice(&bytes)?;
    let program = compile(&request.policy)?;
    let pg = lower(&program, &request.mapping, Dialect::Postgres)?;
    let ch = lower(&program, &request.mapping, Dialect::ClickHouse)?;
    let output = serde_json::to_vec(&json!({"program":program,"postgres":pg,"clickhouse":ch,
  "authority":"not_established_by_compilation","gateway_integration":"not_enabled"}))?;
    if output.len() > 262144 {
        return Err(RequestError::OutputBudget.into());
    }
    Ok(output)
}
fn main() {
    match run() {
        Ok(bytes) => println!("{}", String::from_utf8_lossy(&bytes)),
        Err(_) => {
            eprintln!("Policy compilation refused; no authority or execution implied");
            std::process::exit(2)
        }
    }
}
