//! Test-only independent concrete-policy oracle. No database connectivity.
use lo_pdp::compiler::{Input, compile};
use lo_pdp::{
    Decision, Policy,
    cedar::{Context, Entities, EntityUid, Request, Schema},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlguard_policy::{Dialect, lower};
use std::{
    collections::BTreeMap,
    io::{self, Read},
};
#[derive(Deserialize)]
struct Row {
    id: i32,
    attributes: Value,
}
#[derive(Deserialize)]
struct Case {
    policy: Input,
    mapping: BTreeMap<String, String>,
    rows: Vec<Row>,
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    io::stdin().take(131073).read_to_end(&mut bytes)?;
    if bytes.len() > 131072 {
        return Err("Oracle input budget".into());
    }
    let case: Case = serde_json::from_slice(&bytes)?;
    let compiled = compile(&case.policy)?;
    let reference = Policy::compile(
        &case.policy.source,
        Schema::from_json_value(case.policy.schema.clone())?,
    )?;
    let principal: EntityUid = case.policy.request.principal.parse()?;
    let action: EntityUid = case.policy.request.action.parse()?;
    let mut rows = Vec::new();
    for row in case.rows {
        let resource = EntityUid::from_type_name_and_id(
            case.policy.request.resource_type.parse()?,
            row.id.to_string().parse()?,
        );
        let request = Request::new(
            principal.clone(),
            action.clone(),
            resource.clone(),
            Context::empty(),
            Some(reference.schema()),
        )?;
        let entities = Entities::from_json_value(
            json!([
   {"uid":{"type":principal.type_name().to_string(),"id":principal.id().unescaped()},"attrs":case.policy.request.principal_attributes,"parents":[]},
   {"uid":{"type":resource.type_name().to_string(),"id":resource.id().unescaped()},"attrs":row.attributes,"parents":[]}]),
            None,
        );
        let decision = match entities {
            Ok(e) => reference
                .evaluate(&request, &e)
                .map(|d| {
                    if d == Decision::Allow {
                        "Allow"
                    } else {
                        "Deny"
                    }
                })
                .unwrap_or("Error"),
            Err(_) => "Error",
        };
        rows.push(json!({"event_id":row.id,"allowed":decision=="Allow","error":decision=="Error","decision":decision}));
    }
    println!(
        "{}",
        json!({"program":compiled,"postgres":lower(&compiled,&case.mapping,Dialect::Postgres)?,"clickhouse":lower(&compiled,&case.mapping,Dialect::ClickHouse)?,"reference":rows})
    );
    Ok(())
}
