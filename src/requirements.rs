//! Versioned compiler inputs supplied by trusted enforcement code. These are
//! restrictions, not a policy language, PDP, grant issuer or GNAP adapter.
//! V1 is a conjunction over string-valued fixture owner/source-IP attributes.
//! Missing/NULL values never satisfy a restriction, including not-equal.
use super::{ColumnAccess, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Requirements {
    pub version: u8,
    pub rows: Vec<RowRequirement>,
    pub forbidden_columns: Vec<String>,
    pub unsupported_requirements: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RowField {
    Owner,
    SourceIp,
}
impl RowField {
    pub fn column(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::SourceIp => "src_ip",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum RowRequirement {
    Equal { field: RowField, value: String },
    NotEqual { field: RowField, value: String },
}
impl RowRequirement {
    pub fn field(&self) -> RowField {
        match self {
            Self::Equal { field, .. } | Self::NotEqual { field, .. } => *field,
        }
    }
    pub fn value(&self) -> &str {
        match self {
            Self::Equal { value, .. } | Self::NotEqual { value, .. } => value,
        }
    }
    pub fn permits(&self, value: Option<&str>) -> bool {
        let Some(value) = value else {
            return false;
        };
        match self {
            Self::Equal {
                value: expected, ..
            } => value == expected,
            Self::NotEqual { value: denied, .. } => value != denied,
        }
    }
}

impl Requirements {
    pub fn none() -> Self {
        Self {
            version: 1,
            rows: vec![],
            forbidden_columns: vec![],
            unsupported_requirements: vec![],
        }
    }
    pub fn validate(&self) -> Result<()> {
        if self.version != 1 || !self.unsupported_requirements.is_empty() {
            return Err("Policy requires unsupported enforcement capabilities".into());
        }
        if self.rows.len() > 8 || self.forbidden_columns.len() > 128 {
            return Err("Policy requirements exceed admission budget".into());
        }
        for row in &self.rows {
            // A deliberately narrow shared literal profile, not SQL escaping or
            // general IP/CIDR semantics. In particular reject quotes/backslashes.
            if row.value().len() > 128
                || !row
                    .value()
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._@:- ".contains(&c))
            {
                return Err("Policy value outside the qualified string profile".into());
            }
        }
        Ok(())
    }
    pub fn predicate(&self) -> Result<String> {
        self.validate()?;
        let terms = self
            .rows
            .iter()
            .map(|row| {
                let column = row.field().column();
                let op = match row {
                    RowRequirement::Equal { .. } => "=",
                    RowRequirement::NotEqual { .. } => "<>",
                };
                format!("({column} IS NOT NULL AND {column} {op} '{}')", row.value())
            })
            .collect::<Vec<_>>();
        Ok(if terms.is_empty() {
            "true".into()
        } else {
            terms.join(" AND ")
        })
    }
    pub fn columns(&self, native: &ColumnAccess) -> Result<ColumnAccess> {
        self.validate()?;
        for row in &self.rows {
            if !native.available.iter().any(|c| c == row.field().column())
                || !native.allowed.iter().any(|c| c == row.field().column())
            {
                return Err(
                    "Required policy attribute is not available to this native reader".into(),
                );
            }
        }
        if self
            .forbidden_columns
            .iter()
            .any(|field| !native.available.contains(field))
        {
            return Err("Policy names a field outside the authoritative schema".into());
        }
        Ok(ColumnAccess {
            available: native.available.clone(),
            allowed: native
                .allowed
                .iter()
                .filter(|field| !self.forbidden_columns.contains(field))
                .cloned()
                .collect(),
        })
    }
}
