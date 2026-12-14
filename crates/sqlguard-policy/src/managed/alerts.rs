//! Fixed alert-relation business contract. This type cannot be passed to the
//! log-query compiler and supplies no ClickHouse or remote-alert profile.
use super::{Dialect, Error, SqlPlan, binding, compose};
use lo_pdp_sdk::{CompilerMapping, PreparedCompilation};

/// Complete original business selection for PostgreSQL public.alerts. Generated
/// SQL is diagnostic until the reader qualifies native text/NULL semantics and
/// schema totality, applies the pinned field policy, and holds independent
/// current caller, participant, business-selection and output guards.
pub struct ManagedAlertPolicy {
    selection: PreparedCompilation,
    mapping_document: Vec<u8>,
    field_policy_digest: String,
    postgres: SqlPlan,
}

impl ManagedAlertPolicy {
    pub fn new(selection: PreparedCompilation, mapping: &CompilerMapping) -> Result<Self, Error> {
        let binding = binding(&selection, mapping, "public.alerts", "soc-alert-text-v1")?;
        // Alert support has no legacy unbound-field profile. The caller must
        // match the actual field configuration to this independently pinned
        // digest before selecting, filtering, sorting or projecting columns.
        let field_policy_digest = binding
            .field_policy_digest
            .ok_or(Error::UnsupportedHostBinding)?;
        let postgres = compose(&selection, &binding.attributes, Dialect::Postgres)?;
        Ok(Self {
            selection,
            mapping_document: mapping.host_document().to_vec(),
            field_policy_digest,
            postgres,
        })
    }

    pub fn selection(&self) -> &PreparedCompilation {
        &self.selection
    }

    /// Original canonical host input; historical bytes cannot authorize reads.
    pub fn mapping_document(&self) -> &[u8] {
        &self.mapping_document
    }

    pub fn field_policy_digest(&self) -> &str {
        &self.field_policy_digest
    }

    pub fn plan(&self) -> &SqlPlan {
        &self.postgres
    }
}
