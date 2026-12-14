//! SOC interpretation of LO's pinned host mapping and complete selection.
//! Plans remain diagnostics until the host holds the original selection fence
//! and independently authorizes the caller, native cohort and output delivery.
use crate::{Dialect, FieldMapping, SqlPlan, and, lower, or};
use lo_pdp_sdk::{CompilerMapping, PreparedCompilation};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
};

mod alerts;
pub use alerts::ManagedAlertPolicy;

#[derive(Debug)]
pub enum Error {
    MappingBinding,
    UnsupportedHostBinding,
    InconsistentFields,
    Lowering(String),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MappingBinding => f.write_str("Selection and native mapping do not match"),
            Self::UnsupportedHostBinding => f.write_str("Unsupported SOC native mapping contract"),
            Self::InconsistentFields => {
                f.write_str("Mandatory layers disagree on field obligations")
            }
            Self::Lowering(message) => f.write_str(message),
        }
    }
}
impl std::error::Error for Error {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    version: u32,
    relation: String,
    semantics: String,
    attributes: BTreeMap<String, String>,
    field_policy_digest: Option<String>,
}

fn binding(
    selection: &PreparedCompilation,
    mapping: &CompilerMapping,
    relation: &str,
    semantics: &str,
) -> Result<Binding, Error> {
    if selection.mapping_digest() != mapping.digest()
        || selection.request().resource_type != mapping.resource_type()
    {
        return Err(Error::MappingBinding);
    }
    let binding: Binding = serde_json::from_value(mapping.host_binding().clone())
        .map_err(|_| Error::UnsupportedHostBinding)?;
    let field_binding = match binding.version {
        1 => mapping.host_binding().get("field_policy_digest").is_none(),
        2 => binding.field_policy_digest.as_ref().is_some_and(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }),
        _ => false,
    };
    if !field_binding || binding.relation != relation || binding.semantics != semantics {
        return Err(Error::UnsupportedHostBinding);
    }
    Ok(binding)
}

/// No constructor accepts a caller-selected subset of required layers or a
/// separate column map. The source owner, request and original expiry survive
/// lowering; generated SQL alone cannot establish their continued validity.
pub struct ManagedSqlPolicy {
    selection: Arc<PreparedCompilation>,
    binding: Binding,
    mapping_document: Vec<u8>,
    postgres: SqlPlan,
    clickhouse: SqlPlan,
}
impl ManagedSqlPolicy {
    pub fn new(selection: PreparedCompilation, mapping: &CompilerMapping) -> Result<Self, Error> {
        Self::from_shared(Arc::new(selection), mapping)
    }
    /// Share the original owner with request delivery; no copied metadata or
    /// generated SQL can construct or replace a PreparedCompilation.
    pub fn from_shared(
        selection: Arc<PreparedCompilation>,
        mapping: &CompilerMapping,
    ) -> Result<Self, Error> {
        let binding = binding(&selection, mapping, "logs.events_ice_v", "soc-log-text-v1")?;
        let postgres = compose(&selection, &binding.attributes, Dialect::Postgres)?;
        let clickhouse = compose(&selection, &binding.attributes, Dialect::ClickHouse)?;
        Ok(Self {
            selection,
            binding,
            mapping_document: mapping.host_document().to_vec(),
            postgres,
            clickhouse,
        })
    }
    pub fn selection(&self) -> &PreparedCompilation {
        &self.selection
    }
    pub fn mapping(&self) -> &BTreeMap<String, String> {
        &self.binding.attributes
    }
    /// Original accepted host input whose canonical digest matched this
    /// selection. Retain only in protected history; it grants no current access.
    pub fn mapping_document(&self) -> &[u8] {
        &self.mapping_document
    }
    pub fn relation(&self) -> &str {
        &self.binding.relation
    }
    /// Version 2 pins the SOC field policy/catalogue in the mapping committed
    /// by every mandatory deployment contract. Version 1 has no such binding.
    pub fn field_policy_digest(&self) -> Option<&str> {
        self.binding.field_policy_digest.as_deref()
    }
    pub fn plan(&self, dialect: Dialect) -> &SqlPlan {
        match dialect {
            Dialect::Postgres => &self.postgres,
            Dialect::ClickHouse => &self.clickhouse,
        }
    }
}

fn compose(
    selection: &PreparedCompilation,
    mapping: &BTreeMap<String, String>,
    dialect: Dialect,
) -> Result<SqlPlan, Error> {
    let mut allow = String::from("TRUE");
    let mut errors = String::from("FALSE");
    let mut fields: BTreeMap<String, FieldMapping> = BTreeMap::new();
    let mut obligations = BTreeSet::new();
    // A future source API must not turn an empty inventory into unrestricted SQL.
    if selection.layers().is_empty() {
        return Err(Error::InconsistentFields);
    }
    for layer in selection.layers() {
        let plan = lower(layer.program(), mapping, dialect).map_err(Error::Lowering)?;
        allow = and(&allow, &plan.allow_sql).map_err(Error::Lowering)?;
        // Evaluate each layer's error domain, including when another layer denies.
        errors = or(&errors, &plan.error_sql).map_err(Error::Lowering)?;
        if allow.len() + errors.len() > 65536 {
            return Err(Error::Lowering(
                "Combined SQL lowering exceeds budget".into(),
            ));
        }
        for field in plan.required_fields {
            if let Some(previous) = fields.get(&field.attribute) {
                if previous.column != field.column || previous.required != field.required {
                    return Err(Error::InconsistentFields);
                }
            } else {
                fields.insert(field.attribute.clone(), field);
            }
        }
        obligations.extend(plan.runtime_obligations);
    }
    obligations.extend([
        "all_mandatory_layers_intersected",
        "original_managed_selection_fence_and_identity_validity",
        "pinned_native_mapping_matches_execution_schema_and_profile",
    ]);
    Ok(SqlPlan {
        allow_sql: allow,
        error_sql: errors,
        required_fields: fields.into_values().collect(),
        runtime_obligations: obligations.into_iter().collect(),
    })
}
