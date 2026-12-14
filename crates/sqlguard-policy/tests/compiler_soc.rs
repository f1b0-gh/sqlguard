use lo_pdp::compiler::{Effect, Expr, FixedRequest, Input, Program, Term, compile};
use lo_pdp::{
    Decision, Policy as Pdp,
    cedar::{Context, Entities, Request, Schema},
};
use serde_json::{Value, json};
fn input(source: &str) -> Input {
    Input {
        source: source.into(),
        schema: json!({"SOC":{"entityTypes":{
  "Analyst":{"shape":{"type":"Record","attributes":{"group":{"type":"String"}}}},
  "Event":{"shape":{"type":"Record","attributes":{
   "host_group":{"type":"String"},"owner":{"type":"String","required":false},"source_ip":{"type":"String","required":false}}}}
 },"actions":{"ReadLogs":{"appliesTo":{"principalTypes":["Analyst"],"resourceTypes":["Event"],"context":{"type":"Record","attributes":{}}}},
 "Other":{"appliesTo":{"principalTypes":["Analyst"],"resourceTypes":["Event"],"context":{"type":"Record","attributes":{}}}}}}}),
        request: FixedRequest {
            principal: "SOC::Analyst::\"alice\"".into(),
            principal_attributes: json!({"group":"dmz"}),
            action: "SOC::Action::\"ReadLogs\"".into(),
            resource_type: "SOC::Event".into(),
        },
        external_requirements: vec![],
    }
}
fn oracle(i: &Input, row: &Value) -> Result<bool, ()> {
    let schema = Schema::from_json_value(i.schema.clone()).map_err(|_| ())?;
    let policy = Pdp::compile(&i.source, schema).map_err(|_| ())?;
    let resource = "SOC::Event::\"row\"".parse().unwrap();
    let req = Request::new(
        i.request.principal.parse().unwrap(),
        i.request.action.parse().unwrap(),
        resource,
        Context::empty(),
        Some(policy.schema()),
    )
    .map_err(|_| ())?;
    let entities = Entities::from_json_value(
        json!([
 {"uid":{"type":"SOC::Analyst","id":"alice"},"attrs":i.request.principal_attributes,"parents":[]},
 {"uid":{"type":"SOC::Event","id":"row"},"attrs":row,"parents":[]}]),
        None,
    )
    .map_err(|_| ())?;
    policy
        .evaluate(&req, &entities)
        .map(|d| d == Decision::Allow)
        .map_err(|_| ())
}
// Test-only interpreter of the emitted representation; expected authorization
// always comes from the independent concrete lo-pdp evaluator above.
fn term<'a>(t: &'a Term, row: &'a Value) -> Result<&'a str, ()> {
    match t {
        Term::Absent => Err(()),
        Term::Literal { value } => Ok(value),
        Term::Attribute { name } => row[name].as_str().ok_or(()),
    }
}
fn expr(e: &Expr, row: &Value) -> Result<bool, ()> {
    Ok(match e {
        Expr::Bool { value } => *value,
        Expr::Has { attribute } => row.get(attribute).is_some(),
        Expr::Eq { left, right } => term(left, row)? == term(right, row)?,
        Expr::Not { arg } => !expr(arg, row)?,
        Expr::And { left, right } => expr(left, row)? && expr(right, row)?,
        Expr::Or { left, right } => expr(left, row)? || expr(right, row)?,
    })
}
fn residual(p: &Program, row: &Value) -> Result<bool, ()> {
    let attrs = row.as_object().ok_or(())?;
    for (name, field) in p.fields() {
        match attrs.get(name) {
            Some(v) if !v.is_string() => return Err(()),
            None if field.required => return Err(()),
            _ => {}
        }
    }
    if attrs.keys().any(|k| !p.fields().contains_key(k)) {
        return Err(());
    }
    let (mut allow, mut deny) = (false, false);
    for policy in p.policies() {
        let matched = policy.scope_matches && expr(&policy.condition, row)?;
        match policy.effect {
            Effect::Permit => allow |= matched,
            Effect::Forbid => deny |= matched,
        }
    }
    Ok(allow && !deny)
}
const BASE: &str = r#"permit(principal,action == SOC::Action::"ReadLogs",resource) when { resource.host_group == principal.group };"#;

#[test]
fn schema_totality_preserves_missing_values_and_requires_the_whole_schema() {
    let source = format!(
        "{BASE} forbid(principal,action,resource) unless {{resource has owner && resource.owner!=\"bob\"}};"
    );
    let i = input(&source);
    let p = compile(&i).unwrap();
    let proof = p
        .prove_total_under_schema()
        .expect("schema-conditioned totality");
    let proof = serde_json::to_value(proof).unwrap();
    assert_eq!(proof["optional_presence_assignments"], 2);
    assert_eq!(
        proof["source_sha256"],
        serde_json::to_value(&p).unwrap()["source_sha256"]
    );
    for owner in [None, Some(json!("alice")), Some(json!("bob"))] {
        let mut row = json!({"host_group":"dmz"});
        if let Some(owner) = owner {
            row["owner"] = owner;
        }
        assert!(oracle(&i, &row).is_ok());
    }
    // A certificate is conditional: missing required or wrong-type even unused
    // attributes still cause actual PDP errors and require native enforcement.
    for row in [json!({}), json!({"host_group":"dmz","source_ip":42})] {
        assert!(oracle(&i, &row).is_err());
    }
}
#[test]
fn actual_policy_source_preserves_permits_forbids_and_missing_values() {
    let cases=[
 BASE.to_owned(),
 r#"permit(principal,action,resource) when {resource has owner && resource.owner=="alice"}; permit(principal,action,resource) when {resource has owner && resource.owner=="bob"}; forbid(principal,action,resource) when {resource has source_ip && resource.source_ip=="blocked"};"#.into(),
 format!("{BASE} forbid(principal,action,resource) unless {{resource has owner && resource.owner!=\"bob\"}};"),
 r#"permit(principal,action,resource) when {!(resource has owner) || (resource has owner && resource.owner=="alice")};"#.into(),
 String::new(),
 ];
    for source in cases {
        let i = input(&source);
        let p = compile(&i).unwrap_or_else(|error| {
            panic!(
                "source={source}; error={error:?}; reference={:?}",
                Pdp::compile_detailed(&source, Schema::from_json_value(i.schema.clone()).unwrap())
                    .err()
            )
        });
        for group in [json!("dmz"), json!("data"), json!(42)] {
            for owner in [
                None,
                Some(json!("alice")),
                Some(json!("bob")),
                Some(json!(42)),
            ] {
                for ip in [None, Some(json!("blocked")), Some(json!("safe"))] {
                    let mut row = json!({"host_group":group});
                    if let Some(v) = &owner {
                        row["owner"] = v.clone()
                    };
                    if let Some(v) = &ip {
                        row["source_ip"] = v.clone()
                    };
                    assert_eq!(residual(&p, &row), oracle(&i, &row), "{source}: {row}");
                }
            }
        }
        for row in [
            json!({}),
            json!({"host_group":"dmz","unknown":"x"}),
            json!({"host_group":"dmz","owner":null}),
        ] {
            assert_eq!(residual(&p, &row), oracle(&i, &row));
        }
    }
}
#[test]
fn fixed_scope_and_all_policy_coverage_are_retained() {
    let i = input(
        r#"permit(principal == SOC::Analyst::"other",action,resource); permit(principal,action == SOC::Action::"Other",resource); permit(principal is SOC::Analyst,action,resource is SOC::Event) when {resource.host_group=="dmz"};"#,
    );
    let p = compile(&i).unwrap();
    assert_eq!(p.policies().len(), 3);
    assert_eq!(p.policies().iter().filter(|p| p.scope_matches).count(), 1);
    assert_eq!(
        residual(&p, &json!({"host_group":"dmz"})),
        oracle(&i, &json!({"host_group":"dmz"}))
    );
    let serialized = serde_json::to_value(&p).unwrap();
    assert_eq!(serialized["source_sha256"].as_str().unwrap().len(), 64);
}
#[test]
fn unsupported_requirements_and_unused_policy_constructs_refuse() {
    for source in [
        format!(
            "{BASE} forbid(principal,action,resource) when {{resource.host_group like \"d*\"}};"
        ),
        format!("{BASE} @obligation(\"mask\") permit(principal,action,resource);"),
        format!("{BASE} permit(principal == ?principal,action,resource);"),
        format!(
            "{BASE} permit(principal,action,resource) when {{resource.host_group.contains(\"d\")}};"
        ),
        format!(
            "{BASE} permit(principal,action,resource) when {{resource has owner && resource.owner < \"z\"}};"
        ),
    ] {
        assert!(compile(&input(&source)).is_err(), "must refuse {source}");
    }
    let mut i = input(BASE);
    i.external_requirements.push("mask".into());
    assert!(compile(&i).is_err());
}
#[test]
fn invalid_binding_schema_and_input_budgets_refuse() {
    let mut i = input(BASE);
    i.request.principal_attributes = json!({"group":42});
    assert!(compile(&i).is_err());
    let mut i = input(BASE);
    i.request.action = "SOC::Action::\"unknown\"".into();
    assert!(compile(&i).is_err());
    let mut i = input(BASE);
    i.schema["SOC"]["entityTypes"]["Event"]["shape"]["attributes"]["owner"]["type"] = json!("Long");
    assert!(compile(&i).is_err());
    let mut i = input(BASE);
    i.source = BASE.repeat(1000);
    assert!(compile(&i).is_err());
}

#[test]
fn compiled_artifact_has_version_and_binds_the_actual_request() {
    let i = input(BASE);
    let first = compile(&i).unwrap();
    let first_json = serde_json::to_value(&first).unwrap();
    assert_eq!(first_json["format_version"], 1);
    let mut changed = i.clone();
    changed.request.principal_attributes = json!({"group":"data"});
    let second = compile(&changed).unwrap();
    let second_json = serde_json::to_value(&second).unwrap();
    assert_ne!(first_json["request_sha256"], second_json["request_sha256"]);
    assert_eq!(residual(&first, &json!({"host_group":"dmz"})), Ok(true));
    assert_eq!(residual(&second, &json!({"host_group":"dmz"})), Ok(false));
    changed.source.push('\n');
    let third = serde_json::to_value(compile(&changed).unwrap()).unwrap();
    assert_ne!(second_json["source_sha256"], third["source_sha256"]);
}
#[test]
fn fixed_literals_and_generated_clause_nesting_are_bounded() {
    let mut i = input(BASE);
    i.request.principal_attributes = json!({"group":"x".repeat(4097)});
    assert_eq!(compile(&i).unwrap_err().code, "literal_budget");
    let i = input(&format!(
        "permit(principal,action,resource) {};",
        "when {true} ".repeat(33)
    ));
    assert_eq!(compile(&i).unwrap_err().code, "clause_budget");
}
#[test]
fn valid_but_unsupported_nonmatching_policy_is_not_dropped() {
    let source = format!(
        "{BASE} permit(principal == SOC::Analyst::\"other\",action,resource) when {{resource.host_group like \"d*\"}};"
    );
    let i = input(&source);
    assert!(Pdp::compile(&source, Schema::from_json_value(i.schema.clone()).unwrap()).is_ok());
    let failure = compile(&i).unwrap_err();
    assert_eq!(failure.code, "unsupported_expression");
    assert!(failure.policy_id.is_some());
    let i = input(
        r#"permit(principal,action,resource) when {!(resource has owner) || resource.owner=="alice"};"#,
    );
    assert_eq!(compile(&i).unwrap_err().code, "policy_validation_failed");
}

#[test]
fn text_schema_builtin_strings_keep_concrete_cedar_semantics() {
    for spelling in ["String", "__cedar::String"] {
        let schema = format!(
            "namespace SOC {{ entity Analyst {{ group: {spelling} }}; entity Event {{ host_group: {spelling}, owner?: {spelling}, source_ip?: {spelling} }}; action ReadLogs appliesTo {{ principal: Analyst, resource: Event, context: {{}} }}; }}"
        );
        let (fragment, _) = lo_pdp::cedar::SchemaFragment::from_cedarschema_str(&schema).unwrap();
        let mut i = input(
            "permit(principal, action, resource) when { resource has owner && resource.owner == principal.group }; forbid(principal, action, resource) when { resource has source_ip && resource.source_ip == \"blocked\" };",
        );
        i.schema = fragment.to_json_value().unwrap();
        let program = compile(&i).unwrap();
        for row in [
            json!({"host_group":"dmz","owner":"dmz"}),
            json!({"host_group":"dmz","owner":"other"}),
            json!({"host_group":"dmz","owner":"dmz","source_ip":"blocked"}),
            json!({"host_group":"dmz"}),
        ] {
            assert_eq!(
                residual(&program, &row),
                oracle(&i, &row),
                "{spelling}: {row}"
            );
        }
    }
}

#[test]
fn text_schema_shadowed_string_is_not_a_native_string() {
    let schema = "namespace SOC { entity String; entity Analyst { group: __cedar::String }; entity Event { host_group: __cedar::String, owner?: String, source_ip?: __cedar::String }; action ReadLogs appliesTo {principal: Analyst, resource: Event, context: {}}; }";
    let (fragment, _) = lo_pdp::cedar::SchemaFragment::from_cedarschema_str(schema).unwrap();
    let mut i = input("permit(principal, action, resource);");
    i.schema = fragment.to_json_value().unwrap();
    assert!(Schema::from_json_value(i.schema.clone()).is_ok());
    assert_eq!(
        compile(&i).unwrap_err().code,
        "unsupported_resource_attribute_type"
    );
}
