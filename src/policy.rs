//! Typed policy integration. A plan carries unresolved runtime obligations;
//! compiling it does not authorize execution or dropping its error probe.
use crate::{ColumnAccess, Compiled, Engine, Requirements, Scope};
use lo_pdp::compiler::Program;
use serde::Serialize;
use sqlguard_policy::{Dialect, SqlPlan, lower};
use std::collections::BTreeMap;

#[derive(Debug, Serialize)]
pub struct PolicyQuery {
    pub query: Compiled,
    pub policy: SqlPlan,
    pub error_probe_sql: String,
}

pub fn compile(
    sql: &str,
    scopes: &[Scope],
    engine: Engine,
    native: &ColumnAccess,
    forbidden: &[String],
    program: &Program,
    mapping: &BTreeMap<String, String>,
) -> Result<PolicyQuery, String> {
    let policy = lower(
        program,
        mapping,
        match engine {
            Engine::Postgres | Engine::PostgresWildcard => Dialect::Postgres,
            Engine::ClickHouse => Dialect::ClickHouse,
        },
    )?;
    compile_plan(sql, scopes, engine, native, forbidden, mapping, policy)
}

/// Uses every mandatory layer and the exact pinned physical mapping. The result
/// is diagnostic until the caller preserves the managed selection's source fence
/// and all independent query/native/output authorization guards.
#[cfg(feature = "managed-policy")]
pub fn compile_managed(
    sql: &str,
    scopes: &[Scope],
    engine: Engine,
    native: &ColumnAccess,
    forbidden: &[String],
    managed: &sqlguard_policy::managed::ManagedSqlPolicy,
) -> Result<PolicyQuery, String> {
    let dialect = match engine {
        Engine::Postgres | Engine::PostgresWildcard => Dialect::Postgres,
        Engine::ClickHouse => Dialect::ClickHouse,
    };
    compile_plan(
        sql,
        scopes,
        engine,
        native,
        forbidden,
        managed.mapping(),
        managed.plan(dialect).clone(),
    )
}

#[cfg(feature = "managed-policy")]
pub use crate::remote::validate_wildcard_remote;

/// Simplify only the generated policy and only with the native schema held by the caller.
#[cfg(feature = "managed-policy")]
pub fn compile_managed_wildcard(
    sql: &str,
    scopes: &[Scope],
    engine: Engine,
    native: &ColumnAccess,
    forbidden: &[String],
    managed: &sqlguard_policy::managed::ManagedSqlPolicy,
    non_null: &std::collections::BTreeSet<String>,
) -> Result<PolicyQuery, String> {
    if !matches!(engine, Engine::Postgres)
        || non_null
            .iter()
            .any(|name| !managed.mapping().values().any(|column| column == name))
    {
        return Err(
            "Wildcard compilation requires PostgreSQL and mapped native schema evidence".into(),
        );
    }
    let mut policy = managed.plan(Dialect::Postgres).clone();
    policy.allow_sql = simplify_allow(&policy.allow_sql, non_null)?;
    compile_plan(
        sql,
        scopes,
        Engine::PostgresWildcard,
        native,
        forbidden,
        managed.mapping(),
        policy,
    )
}

#[cfg(feature = "managed-policy")]
fn simplify_allow(
    allow: &str,
    non_null: &std::collections::BTreeSet<String>,
) -> Result<String, String> {
    use sqlparser::ast::*;
    use std::ops::ControlFlow;
    let mut query = crate::parse(&format!("SELECT 1 WHERE {allow}"), Engine::Postgres)?;
    let SetExpr::Select(select) = query.body.as_mut() else {
        return Err("Invalid generated predicate".into());
    };
    let expr = select
        .selection
        .as_mut()
        .ok_or("Missing generated predicate")?;
    fn operand(expr: &Expr, non_null: &std::collections::BTreeSet<String>) -> bool {
        match expr {
            Expr::Nested(e) => operand(e, non_null),
            Expr::Value(v) => matches!(
                v.value,
                Value::SingleQuotedString(_) | Value::EscapedStringLiteral(_)
            ),
            Expr::Identifier(i) => non_null.contains(&i.value),
            _ => false,
        }
    }
    let _ = visit_expressions_mut(expr, |e| {
        if let Expr::Function(f) = e
            && f.name.to_string().eq_ignore_ascii_case("coalesce")
            && let FunctionArguments::List(args) = &f.args
            && let [
                FunctionArg::Unnamed(FunctionArgExpr::Expr(
                    eq @ Expr::BinaryOp {
                        left,
                        op: BinaryOperator::Eq,
                        right,
                    },
                )),
                FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Value(fallback))),
            ] = args.args.as_slice()
            && matches!(fallback.value, Value::Boolean(false))
            && operand(left, non_null)
            && operand(right, non_null)
        {
            *e = Expr::Nested(Box::new(eq.clone()));
        }
        ControlFlow::<()>::Continue(())
    });
    Ok(crate::render_sql(expr, Engine::Postgres))
}

fn compile_plan(
    sql: &str,
    scopes: &[Scope],
    engine: Engine,
    native: &ColumnAccess,
    forbidden: &[String],
    mapping: &BTreeMap<String, String>,
    mut policy: SqlPlan,
) -> Result<PolicyQuery, String> {
    if mapping
        .values()
        .any(|column| !native.available.contains(column) || !native.allowed.contains(column))
    {
        return Err("Policy attribute unavailable to the native reader".into());
    }
    let access = Requirements {
        forbidden_columns: forbidden.to_vec(),
        ..Requirements::none()
    }
    .columns(native)?;
    let scope = crate::predicate(scopes)?;
    let rights = format!("({scope}) AND ({})", policy.allow_sql);
    let query = crate::compile_scoped(sql, &rights, engine, &access)?;
    // The probe covers all records in the native ceiling/scope/time domain. In
    // particular, do not apply policy.allow_sql or any analyst predicate here.
    let error_probe_sql = format!(
        "SELECT 1 AS __soc_policy_error FROM logs.events_ice_v WHERE ({scope}) AND ({}) AND ({}) LIMIT 1",
        crate::time_bounds(engine),
        policy.error_sql
    );
    policy.runtime_obligations.extend([
        "error_probe_covers_scope_time_before_analyst_operations",
        "error_probe_same_data_and_authority_as_query",
    ]);
    Ok(PolicyQuery {
        query,
        policy,
        error_probe_sql,
    })
}
