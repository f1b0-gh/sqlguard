// SPDX-License-Identifier: Apache-2.0
//! Sparse guards only narrow independently scoped source branches.
use super::*;
use libwildcard::puffin::identity::{Binding, IdentityIndex};
impl SearchIndex {
    /// Trusted startup artifact; catalog/provenance verification is still required.
    pub fn with_identities(mut self, bytes: &[u8]) -> Result<Self> {
        if self.segmented {
            return Err(Unsupported::SegmentedSidecars.into());
        }
        let index =
            IdentityIndex::read(bytes).map_err(|source| Unsupported::IdentitySidecar { source })?;
        let b = index.binding();
        let footer =
            puffin::read_footer(bytes).map_err(|source| Unsupported::IdentityFooter { source })?;
        if b.table_uuid != self.generation
            || b.column != "message"
            || b.column_field_id != self.column_field_id
            || b.guard != "event_id"
            || footer.blobs[0].snapshot_id != self.snapshot_id
            || index.files().iter().any(|f| {
                !f.path().starts_with("s3://warehouse/")
                    || f.path().len() > 4096
                    || f.path().chars().any(char::is_control)
            })
        {
            return Err(Unsupported::IdentityBinding.into());
        }
        self.identity_sequence = Some(footer.blobs[0].sequence_number);
        self.identities = Some(index);
        Ok(self)
    }
    pub fn identity_binding(&self) -> Option<&Binding> {
        self.identities.as_ref().map(IdentityIndex::binding)
    }
}

pub(super) fn compile(
    sql: &str,
    scopes: &[Scope],
    native: &ColumnAccess,
    requirements: &Requirements,
    index: &SearchIndex,
) -> Result<Option<(Compiled, SearchOptimization)>> {
    if index.segmented {
        return super::segments::compile(sql, scopes, native, requirements, index);
    }
    let Some(identities) = &index.identities else {
        return Ok(None);
    };
    let access = requirements.columns(native)?;
    // A forbidden guard is not silently read by this optional optimization.
    if !access.allowed.iter().any(|c| c == "event_id") {
        return Ok(None);
    }
    let indexed_files = index
        .index
        .files
        .iter()
        .map(|f| f.path.as_str())
        .chain(identities.files().iter().map(|f| f.path()))
        .collect::<BTreeSet<_>>()
        .len();
    let query = input_query(sql, Engine::ClickHouse)?;
    let impossible = file_exclusions(index, &query)?;
    for (kind, pattern, view) in wildcard::necessary_patterns(&query) {
        let plan = identities
            .plan(identities.binding(), kind, &pattern, view)
            .map_err(|source| Unsupported::IdentityPlan { source })?;
        if plan.full_scan {
            continue;
        }
        let generation = libwildcard::antalya::quote(&index.generation);
        // File-level exclusions can be stronger than sparse postings (notably
        // absent grams). Keep both, including paths absent from this sidecar.
        let known: BTreeSet<_> = plan
            .files
            .iter()
            .map(|f| f.path.clone())
            .chain(impossible.iter().cloned())
            .collect();
        let known = known
            .iter()
            .map(|p| libwildcard::antalya::quote(p))
            .collect::<Vec<_>>()
            .join(", ");
        let mut excluded = impossible.clone();
        let mut branches = vec![];
        for file in &plan.files {
            if impossible.contains(&file.path) {
                continue;
            }
            if file.values.as_ref().is_some_and(Vec::is_empty) {
                excluded.insert(file.path.clone());
                continue;
            }
            // The shared intermediate SQL parser does not round-trip arbitrary
            // ClickHouse backslash escapes (notably NUL). Keep byte values in
            // constant-foldable hex functions through that AST boundary.
            let guard = match &file.values {
                None => "1".to_owned(),
                Some(values) => {
                    let literals = values
                        .iter()
                        .map(|value| {
                            let hex = value
                                .as_bytes()
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<String>();
                            format!("unhex({})", libwildcard::antalya::quote(&hex))
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!(
                        "{} IN ({literals})",
                        libwildcard::antalya::ident("event_id")
                            .map_err(|source| Unsupported::GuardColumn { source })?
                    )
                }
            };
            branches.push(Some(wildcard::expression(&format!(
                "__soc_generation = {generation} AND __soc_path = {} AND ({guard})",
                libwildcard::antalya::quote(&file.path)
            ))?));
        }
        branches.push(Some(wildcard::expression(&format!(
            "__soc_generation <> {generation} OR __soc_path NOT IN ({known})"
        ))?));
        let rights = if requirements.rows.is_empty() {
            predicate(scopes)?
        } else {
            format!(
                "({}) AND ({})",
                predicate(scopes)?,
                requirements.predicate()?
            )
        };
        let compiled = compile_scoped_branches(
            sql,
            &rights,
            Engine::ClickHouse,
            &access,
            "logs.events_search_v",
            &branches,
        )?;
        if compiled.sql.len() > 200_000 {
            return Ok(None);
        }
        return Ok(Some((
            compiled,
            SearchOptimization {
                indexed_files,
                excluded_files: excluded.len(),
                snapshot_id: Some(index.snapshot_id),
                status: "sparse_identity_candidates",
                unknown_files: "read without pruning",
            },
        )));
    }
    Ok(None)
}
