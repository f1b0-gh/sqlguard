//! Conservative native predicate implication for compiled String/Boolean policy.
//! Equality classes preserve NULL and arbitrary equal/distinct unmentioned values.
//! This does not prove native schema, optimizer safety, whole-query errors or authority.
use super::*;
use lo_pdp::compiler::Program;
use sqlguard_policy::{Dialect as PolicyDialect, lower};
use std::collections::BTreeMap;

/// Prove the actual remote predicate implies every required layer. This remains
/// a bounded SQL proof, not a check of current policy authority or native schema.
#[cfg(feature = "managed-policy")]
pub fn validate_remote_with_managed_policy_under_schema(
    sql: &str,
    scopes: &[Scope],
    from: &str,
    to: &str,
    managed: &sqlguard_policy::managed::ManagedSqlPolicy,
    non_null: &BTreeSet<String>,
) -> Result<()> {
    for layer in managed.selection().layers() {
        validate_remote_with_policy_under_schema(
            sql,
            scopes,
            from,
            to,
            layer.program(),
            managed.mapping(),
            non_null,
        )?;
    }
    Ok(())
}

pub fn validate_remote_with_policy(
    sql: &str,
    scopes: &[Scope],
    from: &str,
    to: &str,
    program: &Program,
    mapping: &BTreeMap<String, String>,
) -> Result<()> {
    validate_remote_with_policy_under_schema(
        sql,
        scopes,
        from,
        to,
        program,
        mapping,
        &BTreeSet::new(),
    )
}

/// The host must establish and preserve these non-null guarantees during native
/// execution. PostgreSQL foreign-column declarations alone are not sufficient.
/// This evidence is trusted input, never an analyst-supplied policy override.
pub fn validate_remote_with_policy_under_schema(
    sql: &str,
    scopes: &[Scope],
    from: &str,
    to: &str,
    program: &Program,
    mapping: &BTreeMap<String, String>,
    non_null: &BTreeSet<String>,
) -> Result<()> {
    validate_remote(sql, scopes, from, to)?;
    validate_layer(sql, from, to, program, mapping, non_null, false)
}

/// Verify pg_wildcard's final remote SELECT. The host supplies the native row
/// limit from the held, throw-on-overflow execution profile and qualified
/// physical non-null columns. Plan estimates cannot supply either guarantee.
#[cfg(feature = "managed-policy")]
pub fn validate_wildcard_remote(
    sql: &str,
    scopes: &[Scope],
    from: &str,
    to: &str,
    managed: &sqlguard_policy::managed::ManagedSqlPolicy,
    non_null: &BTreeSet<String>,
    scan_row_cap: u64,
) -> Result<()> {
    if !(1..=10000).contains(&scan_row_cap) {
        return Err("Wildcard native scan envelope is outside the qualified range".into());
    }
    fn bound(value: &str) -> Result<String> {
        let utc = chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M:%S%.f")
            .map_err(|_| "Invalid wildcard UTC time bound")?
            .and_utc();
        if !utc.timestamp_subsec_nanos().is_multiple_of(1000)
            || utc.timestamp_subsec_nanos() >= 1_000_000_000
        {
            return Err("Wildcard bound exceeds microsecond precision".into());
        }
        Ok(format!(
            "fromUnixTimestamp64Micro({}, 'UTC')",
            utc.timestamp_micros()
        ))
    }
    let from = bound(from)?;
    let to = bound(to)?;
    validate_source(sql, scopes, &from, &to, &Requirements::none(), true)?;
    for layer in managed.selection().layers() {
        validate_layer(
            sql,
            &from,
            &to,
            layer.program(),
            managed.mapping(),
            non_null,
            true,
        )?;
    }
    Ok(())
}

fn validate_layer(
    sql: &str,
    from: &str,
    to: &str,
    program: &Program,
    mapping: &BTreeMap<String, String>,
    non_null: &BTreeSet<String>,
    wildcard: bool,
) -> Result<()> {
    if non_null
        .iter()
        .any(|name| !mapping.values().any(|column| column == name))
    {
        return Err("Non-null evidence contains an unmapped policy field".into());
    }
    let plan = lower(program, mapping, PolicyDialect::ClickHouse)?;
    let expected_query = parse(
        &format!("SELECT 1 WHERE {}", plan.allow_sql),
        Engine::ClickHouse,
    )?;
    let native_query = parse(sql, Engine::ClickHouse)?;
    let predicate_of = |query: &Query| -> Result<Expr> {
        let SetExpr::Select(select) = query.body.as_ref() else {
            return Err("Expected a SELECT".into());
        };
        select.selection.clone().ok_or("Missing predicate".into())
    };
    let expected = predicate_of(&expected_query)?;
    let actual = predicate_of(&native_query)?;
    struct Inspect {
        strings: BTreeSet<String>,
        fields: BTreeSet<String>,
        nodes: usize,
    }
    impl Visitor for Inspect {
        type Break = String;
        fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<String> {
            self.nodes += 1;
            match expr {
                Expr::Value(v) => {
                    if let Value::SingleQuotedString(s) = &v.value {
                        self.strings.insert(s.clone());
                    }
                }
                Expr::Identifier(i) => {
                    self.fields.insert(i.value.clone());
                }
                _ => {}
            }
            if self.nodes > 1024 || self.strings.len() > 64 {
                ControlFlow::Break("Compiled-policy proof exceeds expression budget".into())
            } else {
                ControlFlow::Continue(())
            }
        }
    }
    let mut inspect = Inspect {
        strings: BTreeSet::new(),
        fields: BTreeSet::new(),
        nodes: 0,
    };
    if let ControlFlow::Break(error) = expected.visit(&mut inspect) {
        return Err(error);
    }
    let fields: Vec<String> = mapping
        .values()
        .filter(|column| inspect.fields.contains(*column))
        .cloned()
        .collect();
    if let ControlFlow::Break(error) = actual.visit(&mut inspect) {
        return Err(error);
    }
    let values = string_domain(inspect.strings, fields.len());
    let states = values
        .len()
        .checked_pow(fields.len().try_into().map_err(|_| "Proof field budget")?)
        .ok_or("Proof state overflow")?;
    if states > 65536 {
        return Err("Compiled-policy proof exceeds state budget".into());
    }
    let mut assignments = BTreeMap::new();
    for mut index in 0..states {
        for field in &fields {
            assignments.insert(field.clone(), values[index % values.len()].clone());
            index /= values.len();
        }
        if assignments
            .iter()
            .any(|(name, value)| value.is_none() && non_null.contains(name))
        {
            continue;
        }
        let row = Row {
            group: None,
            tier: None,
            lower: true,
            upper: true,
            from,
            to,
            extra: None,
            assignments: Some(&assignments),
            unknown_scope: true,
            wildcard,
        };
        // UNKNOWN in the native expression may be true. UNKNOWN in the expected
        // policy is never a proof of permission. Extra native filters can only
        // narrow the admitted predicate, never justify dropping a policy clause.
        if eval(&actual, &row) & TRUE != 0 && eval(&expected, &row) != TRUE {
            return Err("Remote predicate does not establish the compiled policy".into());
        }
    }
    Ok(())
}
