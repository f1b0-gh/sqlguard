//! SOC SQL adapter. Consumers must enforce every runtime obligation and refuse
//! the whole query on any record error; allow_sql alone is not authorization.
use lo_pdp::compiler::{Effect, Expr, Program, Term};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
pub mod coverage;
#[cfg(feature = "managed")]
pub mod managed;
#[derive(Clone, Copy)]
pub enum Dialect {
    Postgres,
    ClickHouse,
}
#[derive(Clone, Debug, Serialize)]
pub struct SqlPlan {
    pub allow_sql: String,
    pub error_sql: String,
    pub required_fields: Vec<FieldMapping>,
    pub runtime_obligations: Vec<&'static str>,
}
#[derive(Clone, Debug, Serialize)]
pub struct FieldMapping {
    pub attribute: String,
    pub column: String,
    pub required: bool,
}

/// Why a policy program could not be represented in the target SQL dialect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum LowerError {
    #[error("Unmapped attribute")]
    UnmappedAttribute,
    #[error("Literal contains unsupported control characters")]
    UnsupportedLiteral,
    #[error("Mapping must cover exactly the resource schema")]
    IncompleteMapping,
    #[error("Unsupported or ambiguous physical field mapping")]
    InvalidMapping,
    #[error("SQL lowering exceeds budget")]
    BudgetExceeded,
}

type Result<T> = std::result::Result<T, LowerError>;

fn bound(s: String) -> Result<String> {
    if s.len() > 65536 {
        Err(LowerError::BudgetExceeded)
    } else {
        Ok(s)
    }
}
fn and(a: &str, b: &str) -> Result<String> {
    bound(format!("({a}) AND ({b})"))
}
fn or(a: &str, b: &str) -> Result<String> {
    bound(format!("({a}) OR ({b})"))
}
fn not(a: &str) -> Result<String> {
    bound(format!("NOT ({a})"))
}
struct Pair {
    value: String,
    error: String,
}
struct Lowerer<'a> {
    mapping: &'a BTreeMap<String, String>,
    dialect: Dialect,
}
impl Lowerer<'_> {
    fn column(&self, name: &str) -> Result<String> {
        let value = self
            .mapping
            .get(name)
            .ok_or(LowerError::UnmappedAttribute)?;
        Ok(match self.dialect {
            Dialect::Postgres => format!("\"{value}\""),
            Dialect::ClickHouse => format!("`{value}`"),
        })
    }
    fn literal(&self, value: &str) -> Result<String> {
        if value
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            return Err(LowerError::UnsupportedLiteral);
        }
        let escaped = value
            .replace('\\', "\\\\")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
            .replace('\t', "\\t");
        Ok(match self.dialect {
            Dialect::Postgres => format!("E'{}'", escaped.replace('\'', "''")),
            Dialect::ClickHouse => format!("'{}'", escaped.replace('\'', "\\'")),
        })
    }
    fn term(&self, t: &Term) -> Result<Pair> {
        Ok(match t {
            Term::Absent => Pair {
                value: "NULL".into(),
                error: "TRUE".into(),
            },
            Term::Literal { value } => Pair {
                value: self.literal(value)?,
                error: "FALSE".into(),
            },
            Term::Attribute { name } => {
                let value = self.column(name)?;
                Pair {
                    error: format!("{value} IS NULL"),
                    value,
                }
            }
        })
    }
    fn expression(&self, e: &Expr) -> Result<Pair> {
        Ok(match e {
            Expr::Bool { value } => Pair {
                value: if *value { "TRUE" } else { "FALSE" }.into(),
                error: "FALSE".into(),
            },
            Expr::Has { attribute } => Pair {
                value: format!("{} IS NOT NULL", self.column(attribute)?),
                error: "FALSE".into(),
            },
            Expr::Eq { left, right } => {
                let l = self.term(left)?;
                let r = self.term(right)?;
                Pair {
                    value: bound(format!("COALESCE(({}) = ({}), FALSE)", l.value, r.value))?,
                    error: or(&l.error, &r.error)?,
                }
            }
            Expr::Not { arg } => {
                let a = self.expression(arg)?;
                Pair {
                    value: not(&a.value)?,
                    error: a.error,
                }
            }
            Expr::And { left, right } => {
                let l = self.expression(left)?;
                let r = self.expression(right)?;
                Pair {
                    value: and(&l.value, &r.value)?,
                    error: or(&l.error, &and(&l.value, &r.error)?)?,
                }
            }
            Expr::Or { left, right } => {
                let l = self.expression(left)?;
                let r = self.expression(right)?;
                Pair {
                    value: or(&l.value, &r.value)?,
                    error: or(&l.error, &and(&not(&l.value)?, &r.error)?)?,
                }
            }
        })
    }
}

/// Lower a policy while distinguishing unsupported inputs from SQL size limits.
pub fn lower(
    program: &Program,
    mapping: &BTreeMap<String, String>,
    dialect: Dialect,
) -> Result<SqlPlan> {
    if !mapping.keys().eq(program.fields().keys()) {
        return Err(LowerError::IncompleteMapping);
    }
    let mut physical = BTreeSet::new();
    for name in mapping.values() {
        if name.is_empty()
            || name.len() > 63
            || !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            || !physical.insert(name)
        {
            return Err(LowerError::InvalidMapping);
        }
    }
    let lowerer = Lowerer { mapping, dialect };
    let (mut permit, mut forbid, mut errors) =
        ("FALSE".to_owned(), "FALSE".to_owned(), "FALSE".to_owned());
    let mut required_fields = Vec::new();
    for (name, field) in program.fields() {
        if field.required {
            errors = or(&errors, &format!("{} IS NULL", lowerer.column(name)?))?;
        }
        required_fields.push(FieldMapping {
            attribute: name.clone(),
            column: mapping[name].clone(),
            required: field.required,
        });
    }
    for p in program.policies() {
        // Translation already accounts for all policies. A false fixed scope
        // short-circuits its body in Cedar and therefore cannot contribute an error.
        if !p.scope_matches {
            continue;
        }
        let pair = lowerer.expression(&p.condition)?;
        errors = or(&errors, &pair.error)?;
        match p.effect {
            Effect::Permit => permit = or(&permit, &pair.value)?,
            Effect::Forbid => forbid = or(&forbid, &pair.value)?,
        }
    }
    let allow_sql = and(&and(&permit, &not(&forbid)?)?, &not(&errors)?)?;
    Ok(SqlPlan {
        allow_sql,
        error_sql: errors,
        required_fields,
        runtime_obligations: vec![
            "native_string_schema_and_deterministic_comparison",
            "null_means_missing_attribute",
            "reject_query_on_record_error",
            "trusted_complete_policy_selection_and_current_authority",
            "independent_field_authorization_and_native_access_ceiling",
        ],
    })
}
