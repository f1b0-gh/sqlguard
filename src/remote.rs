//! Conservative structural qualification of the pinned FDW's remote SELECT.
//! This proves a bounded row/time implication for supported predicate forms,
//! not optimizer evaluation order, function safety or plan/execution identity.
use super::{Engine, Requirements, Result, Scope, parse, predicate};
use sqlparser::ast::*;
use std::{collections::BTreeSet, ops::ControlFlow};

const FALSE: u8 = 1;
const TRUE: u8 = 2;
const NULL: u8 = 4;
const UNKNOWN: u8 = FALSE | TRUE | NULL;

#[cfg(feature = "policy-compiler")]
#[path = "remote_policy.rs"]
mod policy;
#[cfg(feature = "managed-policy")]
pub use policy::{validate_remote_with_managed_policy_under_schema, validate_wildcard_remote};
#[cfg(feature = "policy-compiler")]
pub use policy::{validate_remote_with_policy, validate_remote_with_policy_under_schema};

pub fn validate_remote(sql: &str, scopes: &[Scope], from: &str, to: &str) -> Result<()> {
    validate_remote_with_requirements(sql, scopes, from, to, &Requirements::none())
}

pub fn validate_remote_with_requirements(
    sql: &str,
    scopes: &[Scope],
    from: &str,
    to: &str,
    requirements: &Requirements,
) -> Result<()> {
    validate_source(sql, scopes, from, to, requirements, false)
}

// The wildcard caller has already checked the native throw-on-overflow scan envelope.
// Its concrete time inputs here are canonical function calls built from trusted UTC bounds.
fn validate_source(
    sql: &str,
    scopes: &[Scope],
    from: &str,
    to: &str,
    requirements: &Requirements,
    wildcard: bool,
) -> Result<()> {
    requirements.validate()?;
    predicate(scopes)?;
    if sql.len() > 65536 {
        return Err("Remote statement exceeds admission budget".into());
    }
    if sql.contains('\\') {
        return Err("Remote backslash decoding is outside the qualified SQL profile".into());
    }
    let query = parse(sql, Engine::ClickHouse)?;
    if query.with.is_some()
        || query.settings.is_some()
        || query.format_clause.is_some()
        || query.fetch.is_some()
        || query.for_clause.is_some()
        || !query.locks.is_empty()
        || !query.pipe_operators.is_empty()
    {
        return Err("Unsupported remote query clause".into());
    }
    let SetExpr::Select(select) = query.body.as_ref() else {
        return Err("Remote query must be a single SELECT".into());
    };
    if select
        .projection
        .iter()
        .any(|item| !matches!(item, SelectItem::UnnamedExpr(_)))
    {
        return Err(
            "Remote projections must be explicit expressions without aliases or wildcard modifiers"
                .into(),
        );
    }
    if select.from.len() != 1 || !select.from[0].joins.is_empty() {
        return Err("Remote query must have one log source".into());
    }
    let TableFactor::Table {
        name,
        args: None,
        alias: None,
        ..
    } = &select.from[0].relation
    else {
        return Err("Unsupported remote source".into());
    };
    let names: Vec<_> = name
        .0
        .iter()
        .map(|n| n.as_ident().map(|i| i.value.as_str()))
        .collect();
    if names != vec![Some("logs"), Some("events_ice_v")] {
        return Err("Unexpected remote relation".into());
    }
    match &query.limit_clause {
        Some(LimitClause::LimitOffset {
            limit: Some(Expr::Value(v)),
            offset: None,
            limit_by,
        }) if limit_by.is_empty()
            && matches!(&v.value,Value::Number(n,_) if n.parse::<u64>().is_ok_and(|n|n<=201)) => {}
        None if wildcard => {}
        None => return Err("Remote result cap missing".into()),
        _ => return Err("Remote result cap exceeds contract".into()),
    }
    let filter = select
        .selection
        .as_ref()
        .ok_or("Remote restriction missing")?;
    if wildcard {
        // The pinned FDW emits a flat column projection. Exclude table modifiers,
        // grouping, alternate value sources and expression projections.
        let mut columns = Vec::new();
        for item in &select.projection {
            let SelectItem::UnnamedExpr(Expr::Identifier(column)) = item else {
                return Err("Wildcard scan needs a column projection".into());
            };
            if !matches!(
                column.value.as_str(),
                "id" | "ts" | "owner" | "message" | "src_ip" | "host_group" | "tier"
            ) {
                return Err("Unknown wildcard scan column".into());
            }
            columns.push(column.to_string());
        }
        let mut simple = format!(
            "SELECT {} FROM logs.events_ice_v WHERE {filter}",
            columns.join(", ")
        );
        if let Some(order) = &query.order_by {
            let OrderByKind::Expressions(items) = &order.kind else {
                return Err("Unexpected wildcard scan ordering".into());
            };
            if query.limit_clause.is_none() || order.interpolate.is_some() || items.iter().any(|item| {
                !matches!(&item.expr, Expr::Identifier(column) if columns.contains(&column.to_string())) || item.with_fill.is_some() || matches!(item.options.sort,Some(OrderBySort::Using(_)))
            }) {return Err("Unexpected wildcard scan ordering".into());}
            simple.push(' ');
            simple.push_str(&order.to_string());
        }
        if let Some(limit) = &query.limit_clause {
            simple.push_str(&limit.to_string());
        }
        if query.to_string() != simple {
            return Err("Unsupported wildcard remote SELECT shape".into());
        }
    }
    struct Inspect {
        wildcard: bool,
        queries: usize,
        nodes: usize,
        strings: BTreeSet<String>,
    }
    impl Visitor for Inspect {
        type Break = String;
        fn pre_visit_query(&mut self, _: &Query) -> ControlFlow<String> {
            self.queries += 1;
            if self.queries > 1 {
                ControlFlow::Break("Remote expression subqueries are unsupported".into())
            } else {
                ControlFlow::Continue(())
            }
        }
        fn pre_visit_expr(&mut self, e: &Expr) -> ControlFlow<String> {
            if self.wildcard && !wildcard_expression(e) {
                return ControlFlow::Break("Unsupported wildcard scan expression".into());
            }
            if matches!(e, Expr::Named { .. }) {
                return ControlFlow::Break("Remote expression aliases are unsupported".into());
            }
            self.nodes += 1;
            if let Expr::Value(v) = e
                && let Value::SingleQuotedString(s) = &v.value
            {
                self.strings.insert(s.clone());
            }
            if self.nodes > 512 || self.strings.len() > 32 {
                ControlFlow::Break("Remote predicate exceeds admission complexity budget".into())
            } else {
                ControlFlow::Continue(())
            }
        }
    }
    let mut inspect = Inspect {
        wildcard,
        queries: 0,
        nodes: 0,
        strings: BTreeSet::new(),
    };
    if let ControlFlow::Break(error) = query.visit(&mut inspect) {
        return Err(error);
    }
    for scope in scopes {
        inspect.strings.insert(scope.host_group.clone());
        inspect.strings.insert(scope.tier.clone());
    }
    for condition in &requirements.rows {
        inspect.strings.insert(condition.value().into());
    }
    // host_group and tier are independently assigned, including when both
    // are unnamed values and a cross-field comparison distinguishes them.
    let values = string_domain(inspect.strings, 2);
    for group in &values {
        for tier in &values {
            for lower in [false, true] {
                for upper in [false, true] {
                    let allowed = scopes.iter().any(|s| {
                        group.as_ref() == Some(&s.host_group) && tier.as_ref() == Some(&s.tier)
                    });
                    if allowed && lower && upper {
                        continue;
                    }
                    let row = Row {
                        group: group.as_deref(),
                        tier: tier.as_deref(),
                        lower,
                        upper,
                        from,
                        to,
                        extra: None,
                        assignments: None,
                        unknown_scope: false,
                        wildcard,
                    };
                    if eval(filter, &row) & TRUE != 0 {
                        return Err("Remote predicate does not establish the authorized scope and time bounds".into());
                    }
                }
            }
        }
    }
    // Check each extra conjunct independently. Other columns/time conditions
    // are unconstrained (or maximally permissive), so they cannot accidentally
    // prove a missing owner/IP restriction. No Cartesian explosion of fields.
    for condition in &requirements.rows {
        for value in &values {
            if condition.permits(value.as_deref()) {
                continue;
            }
            let row = Row {
                group: None,
                tier: None,
                lower: true,
                upper: true,
                from,
                to,
                extra: Some((condition.field().column(), value.as_deref())),
                assignments: None,
                unknown_scope: true,
                wildcard,
            };
            if eval(filter, &row) & TRUE != 0 {
                return Err(
                    "Remote predicate does not establish every required row restriction".into(),
                );
            }
        }
    }
    Ok(())
}

/// Equality can distinguish every literal and every pair of distinct
/// variables. Include one fresh representative per variable, as well as NULL.
fn string_domain(mut literals: BTreeSet<String>, variables: usize) -> Vec<Option<String>> {
    let mut fresh = "__soc_unmentioned".to_owned();
    for _ in 0..variables {
        while literals.contains(&fresh) {
            fresh.push('_');
        }
        literals.insert(fresh.clone());
    }
    std::iter::once(None)
        .chain(literals.into_iter().map(Some))
        .collect()
}

// Only scalar expressions emitted by the fixed FDW profile are admitted.
// In particular, IN table and functions reading external tables are data sources.
fn wildcard_expression(expr: &Expr) -> bool {
    match expr {
        Expr::Identifier(id) => matches!(
            id.value.as_str(),
            "id" | "ts" | "owner" | "message" | "src_ip" | "host_group" | "tier"
        ),
        Expr::Value(v) => matches!(
            v.value,
            Value::SingleQuotedString(_) | Value::Number(..) | Value::Boolean(_) | Value::Null
        ),
        Expr::Nested(_) | Expr::Like { .. } | Expr::IsNull(_) | Expr::IsNotNull(_) => true,
        Expr::UnaryOp { op, .. } => matches!(op, UnaryOperator::Not | UnaryOperator::Minus),
        Expr::BinaryOp { op, .. } => matches!(
            op,
            BinaryOperator::Eq
                | BinaryOperator::NotEq
                | BinaryOperator::Gt
                | BinaryOperator::GtEq
                | BinaryOperator::Lt
                | BinaryOperator::LtEq
                | BinaryOperator::And
                | BinaryOperator::Or
        ),
        Expr::Function(f) => {
            matches!(
                f.name.to_string().as_str(),
                "fromUnixTimestamp64Micro"
                    | "like"
                    | "match"
                    | "isNull"
                    | "isNotNull"
                    | "lower"
                    | "decodeURLComponent"
                    | "replaceAll"
            ) && !f.uses_odbc_syntax
                && matches!(f.parameters, FunctionArguments::None)
                && f.within_group.is_empty()
                && f.filter.is_none()
                && f.null_treatment.is_none()
                && f.over.is_none()
                && matches!(&f.args, FunctionArguments::List(args) if args.duplicate_treatment.is_none() && args.clauses.is_empty() && args.args.iter().all(|a|matches!(a,FunctionArg::Unnamed(FunctionArgExpr::Expr(_)))))
        }
        _ => false,
    }
}

struct Row<'a> {
    group: Option<&'a str>,
    tier: Option<&'a str>,
    lower: bool,
    upper: bool,
    from: &'a str,
    to: &'a str,
    extra: Option<(&'a str, Option<&'a str>)>,
    assignments: Option<&'a std::collections::BTreeMap<String, Option<String>>>,
    unknown_scope: bool,
    wildcard: bool,
}
fn unwrap(e: &Expr) -> &Expr {
    if let Expr::Nested(e) = e {
        unwrap(e)
    } else {
        e
    }
}
fn field(e: &Expr, n: &str) -> bool {
    matches!(unwrap(e),Expr::Identifier(i) if i.value==n)
}
fn scalar<'a>(e: &'a Expr, row: &Row<'a>) -> Option<Option<&'a str>> {
    if let Expr::Identifier(i) = unwrap(e)
        && let Some(value) = row.assignments.and_then(|values| values.get(&i.value))
    {
        return Some(value.as_deref());
    }
    match unwrap(e) {
        Expr::Identifier(i) if i.value == "host_group" => {
            if row.unknown_scope {
                None
            } else {
                Some(row.group)
            }
        }
        Expr::Identifier(i) if i.value == "tier" => {
            if row.unknown_scope {
                None
            } else {
                Some(row.tier)
            }
        }
        Expr::Identifier(i) if row.extra.is_some_and(|(name, _)| i.value == name) => {
            row.extra.map(|(_, value)| value)
        }
        Expr::Value(v) => match &v.value {
            Value::SingleQuotedString(s) => Some(Some(s)),
            Value::Null => Some(None),
            _ => None,
        },
        _ => None,
    }
}
fn timestamp(s: &str) -> &str {
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.')
    } else {
        s
    }
}
fn bound(e: &Expr, expected: &str, wildcard: bool) -> bool {
    if wildcard {
        return matches!(unwrap(e), Expr::Function(f) if f.to_string() == expected);
    }
    match unwrap(e) {
        Expr::Cast {
            kind: CastKind::Cast,
            expr,
            data_type,
            format: None,
        } if data_type.to_string() == "DateTime64(6, 'UTC')" => {
            matches!(unwrap(expr),Expr::Value(v) if matches!(&v.value,Value::SingleQuotedString(s) if timestamp(s)==timestamp(expected)))
        }
        // A generic plan's p1/p2 names do not certify their binding to PG $1/$2.
        // Admit concrete UTC bounds only; the API explicitly uses custom plans.
        _ => false,
    }
}
fn comparison(a: Option<Option<&str>>, b: Option<Option<&str>>, negate: bool) -> u8 {
    match (a, b) {
        (Some(None), Some(_)) | (Some(_), Some(None)) => NULL,
        (Some(Some(a)), Some(Some(b))) => {
            if (a == b) ^ negate {
                TRUE
            } else {
                FALSE
            }
        }
        _ => UNKNOWN,
    }
}
// ClickHouse IN can treat NULL membership as false (transform_null_in=0),
// unlike ordinary equality. Include both settings and SQL NULL propagation:
// a rejection must never depend on assuming NULL makes NOT IN unmatchable.
fn membership(a: Option<Option<&str>>, b: Option<Option<&str>>) -> u8 {
    match (a, b) {
        (Some(None), Some(None)) => UNKNOWN,
        (Some(None), Some(Some(_))) | (Some(Some(_)), Some(None)) => FALSE | NULL,
        _ => comparison(a, b, false),
    }
}
fn truth(b: bool) -> u8 {
    if b { TRUE } else { FALSE }
}
fn not(a: u8) -> u8 {
    ((a & FALSE) << 1) | ((a & TRUE) >> 1) | (a & NULL)
}
fn combine(a: u8, b: u8, and: bool) -> u8 {
    let mut result = 0;
    for x in [FALSE, TRUE, NULL] {
        for y in [FALSE, TRUE, NULL] {
            if a & x == 0 || b & y == 0 {
                continue;
            }
            result |= if and {
                if x == FALSE || y == FALSE {
                    FALSE
                } else if x == TRUE && y == TRUE {
                    TRUE
                } else {
                    NULL
                }
            } else if x == TRUE || y == TRUE {
                TRUE
            } else if x == FALSE && y == FALSE {
                FALSE
            } else {
                NULL
            };
        }
    }
    result
}
fn eval(e: &Expr, row: &Row<'_>) -> u8 {
    match unwrap(e) {
        Expr::Function(f)
            if f.name.to_string().eq_ignore_ascii_case("coalesce")
                && matches!(f.parameters, FunctionArguments::None)
                && f.filter.is_none()
                && f.over.is_none()
                && f.within_group.is_empty()
                && f.null_treatment.is_none() =>
        {
            if let FunctionArguments::List(list) = &f.args
                && list.clauses.is_empty()
                && list.duplicate_treatment.is_none()
                && let [
                    FunctionArg::Unnamed(FunctionArgExpr::Expr(a)),
                    FunctionArg::Unnamed(FunctionArgExpr::Expr(b)),
                ] = list.args.as_slice()
            {
                let first = eval(a, row);
                return (first & (TRUE | FALSE)) | if first & NULL != 0 { eval(b, row) } else { 0 };
            }
            UNKNOWN
        }
        Expr::Value(v) => match &v.value {
            Value::Boolean(b) => truth(*b),
            Value::Null => NULL,
            Value::Number(n, _) if n == "0" => FALSE,
            Value::Number(n, _) if n == "1" => TRUE,
            _ => UNKNOWN,
        },
        Expr::UnaryOp {
            op: UnaryOperator::Not,
            expr,
        } => not(eval(expr, row)),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => combine(eval(left, row), eval(right, row), true),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Or,
            right,
        } => combine(eval(left, row), eval(right, row), false),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Eq,
            right,
        } => comparison(scalar(left, row), scalar(right, row), false),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::NotEq,
            right,
        } => comparison(scalar(left, row), scalar(right, row), true),
        Expr::BinaryOp { left, op, right } => {
            if field(left, "ts")
                && *op == BinaryOperator::GtEq
                && bound(right, row.from, row.wildcard)
            {
                truth(row.lower)
            } else if field(left, "ts")
                && *op == BinaryOperator::Lt
                && bound(right, row.to, row.wildcard)
            {
                truth(row.upper)
            } else if field(right, "ts")
                && *op == BinaryOperator::LtEq
                && bound(left, row.from, row.wildcard)
            {
                truth(row.lower)
            } else if field(right, "ts")
                && *op == BinaryOperator::Gt
                && bound(left, row.to, row.wildcard)
            {
                truth(row.upper)
            } else {
                UNKNOWN
            }
        }
        Expr::IsNull(e) => scalar(e, row)
            .map(|s| truth(s.is_none()))
            .unwrap_or(UNKNOWN),
        Expr::IsNotNull(e) => scalar(e, row)
            .map(|s| truth(s.is_some()))
            .unwrap_or(UNKNOWN),
        Expr::In {
            expr,
            target: InTarget::List(items),
            negated,
            global: false,
        } => {
            let mut value = FALSE;
            for item in items {
                value = combine(
                    value,
                    membership(scalar(expr, row), scalar(item, row)),
                    false,
                );
            }
            if *negated { not(value) } else { value }
        }
        _ => UNKNOWN,
    }
}
