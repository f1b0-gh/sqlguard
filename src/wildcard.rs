// SPDX-License-Identifier: Apache-2.0
//! Search syntax only; policy, field resolution and native authorization remain
//! with the existing compiler and gateway. Generated functions are never admitted
//! as analyst-authored functions.
use super::{Engine, Result, name, parse};
use libwildcard::core::{
    View,
    verify::{self, Kind, Matcher},
};
use sqlparser::ast::*;
use std::ops::ControlFlow;

fn search_name(f: &Function, engine: Engine) -> Option<String> {
    let n = name(&f.name, engine).ok()?;
    ["wc_match", "wc_like", "wc_regex"]
        .contains(&n.as_str())
        .then_some(n)
}

struct Call<'a> {
    column: &'a Expr,
    pattern: &'a str,
    kind: Kind,
    view: View,
}

fn literal(e: &Expr) -> Result<&str> {
    if let Expr::Value(v) = e
        && let Value::SingleQuotedString(s) = &v.value
    {
        Ok(s)
    } else {
        Err("Search patterns and views must be string literals".into())
    }
}

fn call(f: &Function, engine: Engine) -> Result<Call<'_>> {
    let n = search_name(f, engine).ok_or("Unsupported search function")?;
    if matches!(engine, Engine::Postgres)
        || (matches!(engine, Engine::PostgresWildcard) && n != "wc_match")
        || f.uses_odbc_syntax
        || f.over.is_some()
        || f.filter.is_some()
        || f.null_treatment.is_some()
        || !f.within_group.is_empty()
        || !matches!(f.parameters, FunctionArguments::None)
    {
        return Err(
            "Search function is outside this engine profile or has unsupported modifiers".into(),
        );
    }
    let FunctionArguments::List(args) = &f.args else {
        return Err("Search arguments required".into());
    };
    if args.duplicate_treatment.is_some() || !args.clauses.is_empty() {
        return Err("Search argument modifiers are unsupported".into());
    }
    let args: Vec<&Expr> = args
        .args
        .iter()
        .map(|a| {
            if let FunctionArg::Unnamed(FunctionArgExpr::Expr(e)) = a {
                Ok(e)
            } else {
                Err("Search arguments must be positional expressions".to_owned())
            }
        })
        .collect::<Result<_>>()?;
    let regex = n == "wc_regex";
    if !(2..=if regex { 4 } else { 3 }).contains(&args.len()) {
        return Err("Invalid search argument count".into());
    }
    if !matches!(args[0], Expr::Identifier(_) | Expr::CompoundIdentifier(_)) {
        return Err("Search input must be a column reference".into());
    }
    let pattern = literal(args[1])?;
    if pattern.len() > 4096 || pattern.contains('\0') {
        return Err("Search pattern exceeds its supported byte domain".into());
    }
    let kind = match n.as_str() {
        "wc_match" => Kind::Wildcard,
        "wc_like" => Kind::Like,
        _ => {
            let ci = match args.get(2) {
                None => false,
                Some(Expr::Value(v)) => match v.value {
                    Value::Boolean(b) => b,
                    _ => return Err("Regex case flag must be a Boolean literal".into()),
                },
                _ => return Err("Regex case flag must be a Boolean literal".into()),
            };
            Kind::Regex {
                case_insensitive: ci,
            }
        }
    };
    let view = args
        .get(if regex { 3 } else { 2 })
        .map(|e| literal(e))
        .transpose()?
        .unwrap_or("raw")
        .parse::<View>()
        .map_err(|_| "Unknown search view")?;
    if matches!(engine, Engine::PostgresWildcard) && view != View::Raw {
        return Err("The qualified PostgreSQL matcher requires the raw view".into());
    }
    Ok(Call {
        column: args[0],
        pattern,
        kind,
        view,
    })
}

pub(super) fn admitted(f: &Function, engine: Engine) -> bool {
    call(f, engine).is_ok()
}

/// Check compile cost once, before connection acquisition or repeated AST walks.
pub(super) fn validate(query: &Query, engine: Engine) -> Result<()> {
    struct Check {
        engine: Engine,
        count: usize,
    }
    impl Visitor for Check {
        type Break = String;
        fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<String> {
            if let Expr::Function(f) = expr
                && search_name(f, self.engine).is_some()
            {
                self.count += 1;
                if self.count > 16 {
                    return ControlFlow::Break("At most 16 search predicates are supported".into());
                }
                let result = call(f, self.engine).and_then(|c| {
                    Matcher::new(c.kind, c.pattern, c.view)
                        .map(|_| ())
                        .map_err(|_| "Invalid or oversized search pattern".into())
                });
                if let Err(e) = result {
                    return ControlFlow::Break(e);
                }
            }
            ControlFlow::Continue(())
        }
    }
    match query.visit(&mut Check { engine, count: 0 }) {
        ControlFlow::Continue(()) => Ok(()),
        ControlFlow::Break(e) => Err(e),
    }
}

pub(super) fn expression(sql: &str) -> Result<Expr> {
    let q = parse(&format!("SELECT {sql}"), Engine::ClickHouse)?;
    let SetExpr::Select(mut select) = *q.body else {
        return Err("Invalid generated search expression".into());
    };
    match select.projection.remove(0) {
        SelectItem::UnnamedExpr(e) => Ok(e),
        _ => Err("Invalid generated search expression".into()),
    }
}

fn lower(f: &Function, engine: Engine) -> Result<Expr> {
    let c = call(f, engine)?;
    if matches!(engine, Engine::PostgresWildcard) {
        // Bind exactly the qualified extension function, including its optional
        // view argument. Unknown literal types could otherwise select overloads.
        let mut generated = f.clone();
        generated.name = ObjectName::from(vec![Ident::new("public"), Ident::new("wc_match")]);
        let FunctionArguments::List(args) = &mut generated.args else {
            return Err("Search arguments required".into());
        };
        let text_type = DataType::Custom(
            ObjectName::from(vec![Ident::new("pg_catalog"), Ident::new("text")]),
            Vec::new(),
        );
        args.args = [
            c.column.clone(),
            Expr::Value(Value::SingleQuotedString(c.pattern.into()).into()),
            Expr::Value(Value::SingleQuotedString("raw".into()).into()),
        ]
        .into_iter()
        .map(|arg| {
            FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Cast {
                kind: CastKind::Cast,
                expr: Box::new(arg),
                data_type: text_type.clone(),
                format: None,
            }))
        })
        .collect();
        return Ok(Expr::Function(generated));
    }
    // The caller already resolved/authorized this identifier. Its AST rendering
    // preserves quoting; no analyst expression or SQL fragment is interpolated.
    let view = libwildcard::antalya::view_expr(&c.column.to_string(), c.view);
    match c.kind {
        Kind::Wildcard | Kind::Like => {
            let pattern = libwildcard::antalya::like_pattern(&verify::pieces_for(
                c.kind,
                c.pattern.as_bytes(),
                c.view,
            ));
            let mut expr = expression(&format!("{view} LIKE ''"))?;
            if let Expr::Like { pattern: p, .. } = &mut expr {
                **p = Expr::Value(Value::SingleQuotedString(pattern).into());
            } else {
                return Err("Invalid generated LIKE expression".into());
            }
            Ok(expr)
        }
        Kind::Regex { case_insensitive } => {
            let pattern = if case_insensitive {
                format!("(?i){}", c.pattern)
            } else {
                c.pattern.into()
            };
            let mut expr = expression(&format!("match({view}, '')"))?;
            if let Expr::Function(f) = &mut expr
                && let FunctionArguments::List(args) = &mut f.args
            {
                args.args[1] = FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Value(
                    Value::SingleQuotedString(pattern).into(),
                )));
            } else {
                return Err("Invalid generated regex expression".into());
            }
            Ok(expr)
        }
    }
}

/// Invoke only after all analyst SQL admission, before the existing final
/// ClickHouse literal serializer. Generated escaping must happen exactly once.
pub(super) fn rewrite(query: &mut Query, engine: Engine) -> Result<()> {
    struct Rewrite(Engine);
    impl VisitorMut for Rewrite {
        type Break = String;
        fn post_visit_expr(&mut self, expr: &mut Expr) -> ControlFlow<String> {
            if let Expr::Function(f) = expr
                && search_name(f, self.0).is_some()
            {
                match lower(f, self.0) {
                    Ok(e) => *expr = e,
                    Err(e) => return ControlFlow::Break(e),
                }
            }
            ControlFlow::Continue(())
        }
    }
    match query.visit(&mut Rewrite(engine)) {
        ControlFlow::Continue(()) => Ok(()),
        ControlFlow::Break(e) => Err(e),
    }
}

/// The same unambiguous source/alias requirements apply to every index level.
fn pattern_selection(query: &Query) -> Option<(&Expr, &str)> {
    if query.with.is_some() {
        return None;
    }
    let SetExpr::Select(select) = query.body.as_ref() else {
        return None;
    };
    if select.from.len() != 1 || !select.from[0].joins.is_empty() {
        return None;
    }
    let TableFactor::Table { name: n, alias, .. } = &select.from[0].relation else {
        return None;
    };
    if name(n, Engine::ClickHouse).ok().as_deref() != Some("logs") {
        return None;
    }
    if select.projection.iter().any(|p|matches!(p,SelectItem::ExprWithAlias{alias,..} if alias.value.eq_ignore_ascii_case("message"))) {return None;}
    let qualifier = alias
        .as_ref()
        .map(|a| a.name.value.as_str())
        .unwrap_or("logs");
    Some((select.selection.as_ref()?, qualifier))
}

fn message_pattern(e: &Expr, qualifier: &str) -> Option<(Kind, String, View)> {
    let c = match e {
        Expr::Function(f) => call(f, Engine::ClickHouse).ok()?,
        Expr::Like {
            negated: false,
            any: false,
            expr,
            pattern,
            escape_char: None,
            ..
        } => {
            let pattern = literal(pattern).ok()?;
            // Index analysis must not reject an otherwise admitted native LIKE.
            // Unsupported patterns widen to a scan; the exact predicate stays.
            if pattern.len() > 4096 || pattern.contains('\0') {
                return None;
            }
            Call {
                column: expr,
                pattern,
                kind: Kind::Like,
                view: View::Raw,
            }
        }
        _ => return None,
    };
    let message = match c.column {
        Expr::Identifier(id) => id.value == "message",
        Expr::CompoundIdentifier(ids) => {
            ids.len() == 2 && ids[0].value == qualifier && ids[1].value == "message"
        }
        _ => false,
    };
    message.then(|| (c.kind, c.pattern.into(), c.view))
}

/// A necessary condition only: unrestricted branches cannot prove exclusion.
pub(super) enum NecessaryPatterns {
    Unrestricted,
    Pattern(Kind, String, View),
    And(Box<Self>, Box<Self>),
    Or(Box<Self>, Box<Self>),
}

/// Bounded Boolean file analysis without DNF expansion or negative inference.
pub(super) fn necessary_file_patterns(query: &Query) -> NecessaryPatterns {
    use NecessaryPatterns::*;
    fn walk(e: &Expr, qualifier: &str, depth: usize, remaining: &mut usize) -> NecessaryPatterns {
        if depth >= 32 || *remaining == 0 {
            return Unrestricted;
        }
        *remaining -= 1;
        match e {
            Expr::Nested(e) => walk(e, qualifier, depth + 1, remaining),
            Expr::BinaryOp { left, op, right }
                if matches!(op, BinaryOperator::And | BinaryOperator::Or) =>
            {
                let left = Box::new(walk(left, qualifier, depth + 1, remaining));
                let right = Box::new(walk(right, qualifier, depth + 1, remaining));
                if *op == BinaryOperator::And {
                    And(left, right)
                } else {
                    Or(left, right)
                }
            }
            _ => message_pattern(e, qualifier)
                .map(|(kind, pattern, view)| Pattern(kind, pattern, view))
                .unwrap_or(Unrestricted),
        }
    }
    match pattern_selection(query) {
        Some((e, qualifier)) => walk(e, qualifier, 0, &mut 256),
        None => Unrestricted,
    }
}

/// Sparse identity guards still use only necessary positive conjuncts.
pub(super) fn necessary_patterns(query: &Query) -> Vec<(Kind, String, View)> {
    fn walk(e: &Expr, qualifier: &str, out: &mut Vec<(Kind, String, View)>) {
        match e {
            Expr::Nested(e) => walk(e, qualifier, out),
            Expr::BinaryOp {
                left,
                op: BinaryOperator::And,
                right,
            } => {
                walk(left, qualifier, out);
                walk(right, qualifier, out);
            }
            _ => {
                if let Some(pattern) = message_pattern(e, qualifier) {
                    out.push(pattern);
                }
            }
        }
    }
    let mut out = vec![];
    if let Some((e, qualifier)) = pattern_selection(query) {
        walk(e, qualifier, &mut out);
    }
    out
}
