//! Display only the admitted operations from the *executed* lowered business
//! predicate. Never copy a protected literal, function name, or opaque subtree.
use super::*;
use sqlparser::ast::*;

fn inner(mut expr: &Expr) -> &Expr {
    while let Expr::Nested(node) = expr {
        expr = node;
    }
    expr
}

fn literal(expr: &Expr) -> Option<&str> {
    if let Expr::Value(v) = inner(expr) {
        match &v.value {
            Value::SingleQuotedString(value) | Value::EscapedStringLiteral(value) => Some(value),
            _ => None,
        }
    } else {
        None
    }
}

fn constant(value: bool) -> String {
    if value { "TRUE" } else { "FALSE" }.into()
}

fn boolean(left: String, op: &BinaryOperator, right: String) -> Option<String> {
    let (identity, absorbing) = match op {
        BinaryOperator::And => ("TRUE", "FALSE"),
        BinaryOperator::Or => ("FALSE", "TRUE"),
        _ => return None,
    };
    Some(if left == absorbing || right == absorbing {
        absorbing.into()
    } else if left == identity {
        right
    } else if right == identity || left == right {
        left
    } else {
        format!("({left}) {op} ({right})")
    })
}

struct Mask<'a> {
    column: Option<&'a str>,
    value: Option<String>,
    hidden_checks: Vec<(String, bool)>,
}

impl Mask<'_> {
    fn column(&self, expr: &Expr) -> Option<String> {
        let Expr::Identifier(id) = inner(expr) else {
            return None;
        };
        let column = ident(id, Engine::Postgres).ok()?;
        (Some(column.as_str()) == self.column).then(|| Ident::with_quote('"', column).to_string())
    }

    fn null_check(&mut self, expr: &Expr, is_null: bool) -> Option<String> {
        if let Some(column) = self.column(expr) {
            return Some(format!(
                "{column} IS {}NULL",
                if is_null { "" } else { "NOT " }
            ));
        }
        // Totality guards can check another mapped field alongside the row
        // equality. Keep the guard in place without publishing that field.
        let Expr::Identifier(id) = inner(expr) else {
            return None;
        };
        let check = (ident(id, Engine::Postgres).ok()?, is_null);
        let index = if let Some(index) = self.hidden_checks.iter().position(|old| old == &check) {
            index
        } else {
            if self.hidden_checks.len() >= 256 {
                return None;
            }
            self.hidden_checks.push(check);
            self.hidden_checks.len() - 1
        };
        Some(format!("${}", 7 + index))
    }

    fn expression(&mut self, expr: &Expr) -> Option<String> {
        match inner(expr) {
            Expr::Value(v) if matches!(v.value, Value::Boolean(_)) => {
                Some(constant(matches!(v.value, Value::Boolean(true))))
            }
            Expr::BinaryOp {
                left,
                op: BinaryOperator::Eq,
                right,
            } => {
                if let (Some(a), Some(b)) = (literal(left), literal(right)) {
                    return Some(constant(a == b));
                }
                let (column, value, reverse) = if let Some(value) = literal(right) {
                    (self.column(left)?, value, false)
                } else {
                    (self.column(right)?, literal(left)?, true)
                };
                if self.value.as_deref().is_some_and(|old| old != value) {
                    return None;
                }
                self.value = Some(value.into());
                Some(if reverse {
                    format!("$4 = {column}")
                } else {
                    format!("{column} = $4")
                })
            }
            Expr::BinaryOp { left, op, right } => {
                let left = self.expression(left)?;
                boolean(left, op, self.expression(right)?)
            }
            Expr::UnaryOp {
                op: UnaryOperator::Not,
                expr,
            } => Some(match self.expression(expr)?.as_str() {
                "TRUE" => "FALSE".into(),
                "FALSE" => "TRUE".into(),
                value => format!("NOT ({value})"),
            }),
            Expr::IsNull(value) => self.null_check(value, true),
            Expr::IsNotNull(value) => self.null_check(value, false),
            Expr::Function(f)
                if f.name.to_string().eq_ignore_ascii_case("coalesce")
                    && !f.uses_odbc_syntax
                    && matches!(f.parameters, FunctionArguments::None)
                    && f.filter.is_none()
                    && f.null_treatment.is_none()
                    && f.over.is_none()
                    && f.within_group.is_empty() =>
            {
                let FunctionArguments::List(args) = &f.args else {
                    return None;
                };
                if args.duplicate_treatment.is_some() || !args.clauses.is_empty() {
                    return None;
                }
                let [
                    FunctionArg::Unnamed(FunctionArgExpr::Expr(test)),
                    FunctionArg::Unnamed(FunctionArgExpr::Expr(fallback)),
                ] = args.args.as_slice()
                else {
                    return None;
                };
                if self.expression(fallback)? != "FALSE" {
                    return None;
                }
                Some(match self.expression(test)?.as_str() {
                    "TRUE" => "TRUE".into(),
                    "FALSE" => "FALSE".into(),
                    test => format!("COALESCE({test}, FALSE)"),
                })
            }
            _ => None,
        }
    }
}

pub(super) fn predicate(sql: &str, visibility: &RowFilter) -> Option<String> {
    if sql.len() > 65_536 {
        return None;
    }
    let column = match visibility {
        RowFilter::Equals { column } => Some(column.as_str()),
        RowFilter::AllInSourceScope | RowFilter::NoRows => None,
        RowFilter::Protected => return None,
    };
    let parsed = parse(&format!("SELECT 1 WHERE {sql}"), Engine::Postgres).ok()?;
    let SetExpr::Select(select) = parsed.body.as_ref() else {
        return None;
    };
    let mut mask = Mask {
        column,
        value: None,
        hidden_checks: Vec::new(),
    };
    let result = mask.expression(select.selection.as_ref()?)?;
    match visibility {
        RowFilter::Equals { .. } if mask.value.is_some() => Some(result),
        RowFilter::AllInSourceScope if result == "TRUE" => Some(result),
        RowFilter::NoRows if result == "FALSE" => Some(result),
        _ => None,
    }
}
