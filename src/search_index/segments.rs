// SPDX-License-Identifier: Apache-2.0
//! Bounded complete segments and two disjoint sparse source branches.
use super::*;
use libwildcard::puffin::{
    identity::MAX_PLAN_IDS,
    segments::{MAX_FILES_PER_SEGMENT, MAX_PATH_BYTES, MAX_SEGMENTS},
};
impl SearchIndex {
    /// Assemble validated segments. The caller must preflight aggregate byte
    /// budgets before decoding, and authenticate catalog/profile/provenance.
    pub fn from_segments(mut segments: Vec<Self>) -> Result<Self> {
        if segments.len() > MAX_SEGMENTS {
            return Err(Budget::Segments.into());
        }
        if segments.is_empty() {
            return Err(Unsupported::SegmentCount.into());
        }
        let first = &segments[0];
        let mut paths = BTreeSet::new();
        let mut path_bytes = 0usize;
        for segment in &segments {
            if segment.index.files.len() > MAX_FILES_PER_SEGMENT {
                return Err(Budget::FilesPerSegment.into());
            }
            if segment.segmented
                || !segment.segments.is_empty()
                || segment.index.files.is_empty()
                || segment.generation != first.generation
                || segment.snapshot_id != first.snapshot_id
                || segment.column_field_id != first.column_field_id
                || segment.sequence_number < 0
                || segment.sequence_number != first.sequence_number
                || segment.group_sequence != Some(segment.sequence_number)
                || segment.identity_sequence != Some(segment.sequence_number)
                || segment.group_binding() != first.group_binding()
                || segment.identity_binding() != first.identity_binding()
            {
                return Err(Unsupported::SegmentBinding.into());
            }
            let groups = segment
                .groups
                .as_ref()
                .ok_or(Unsupported::MissingSegmentGroups)?;
            let identities = segment
                .identities
                .as_ref()
                .ok_or(Unsupported::MissingSegmentIdentities)?;
            let own: BTreeSet<_> = segment
                .index
                .files
                .iter()
                .map(|f| f.path.as_str())
                .collect();
            if own != groups.files().iter().map(|f| f.path.as_str()).collect()
                || own != identities.files().iter().map(|f| f.path()).collect()
            {
                return Err(Unsupported::SegmentInventory.into());
            }
            for path in own {
                path_bytes += path.len();
                if path_bytes > MAX_PATH_BYTES {
                    return Err(Budget::SegmentPathBytes.into());
                }
                if !paths.insert(path) {
                    return Err(Unsupported::SegmentOverlap.into());
                }
            }
        }
        let mut first = segments.remove(0);
        first.segmented = true;
        first.segments = segments;
        Ok(first)
    }
    pub(super) fn all_segments(&self) -> impl Iterator<Item = &Self> {
        std::iter::once(self).chain(self.segments.iter())
    }
    pub(super) fn file_count(&self) -> usize {
        self.all_segments().map(|s| s.index.files.len()).sum()
    }
}
fn paths_sql(paths: &BTreeSet<String>) -> String {
    paths
        .iter()
        .map(|p| libwildcard::antalya::quote(p))
        .collect::<Vec<_>>()
        .join(", ")
}
pub(super) fn compile(
    sql: &str,
    scopes: &[Scope],
    native: &ColumnAccess,
    requirements: &Requirements,
    index: &SearchIndex,
) -> Result<Option<(Compiled, SearchOptimization)>> {
    let access = requirements.columns(native)?;
    if !access.allowed.iter().any(|c| c == "event_id") {
        return Ok(None);
    }
    let query = input_query(sql, Engine::ClickHouse)?;
    let impossible = file_exclusions(index, &query)?;
    for (kind, pattern, view) in wildcard::necessary_patterns(&query) {
        let mut excluded = impossible.clone();
        let mut guarded = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for segment in index.all_segments() {
            let identities = segment
                .identities
                .as_ref()
                .ok_or(Unsupported::MissingSegmentIdentities)?;
            let plan = identities
                .plan(identities.binding(), kind, &pattern, view)
                .map_err(|source| Unsupported::SegmentIdentityPlan { source })?;
            if plan.full_scan {
                continue;
            }
            for file in plan.files {
                if excluded.contains(&file.path) {
                    continue;
                }
                let Some(values) = file.values else {
                    continue;
                };
                if values.is_empty() {
                    excluded.insert(file.path);
                    continue;
                }
                let added = values.iter().filter(|v| !ids.contains(*v)).count();
                // Never truncate a file's complete candidate set. Budgeted-out
                // files stay outside both lists and are read by branch two.
                if ids.len() + added > MAX_PLAN_IDS {
                    continue;
                }
                ids.extend(values);
                guarded.insert(file.path);
            }
        }
        if guarded.is_empty() {
            continue;
        }
        let known: BTreeSet<_> = guarded.union(&excluded).cloned().collect();
        let generation = libwildcard::antalya::quote(&index.generation);
        let literals = ids
            .iter()
            .map(|v| {
                let hex = v
                    .as_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>();
                format!("unhex({})", libwildcard::antalya::quote(&hex))
            })
            .collect::<Vec<_>>()
            .join(", ");
        let guard_column = libwildcard::antalya::ident("event_id")
            .map_err(|source| Unsupported::GuardColumn { source })?;
        let branches = [
            Some(wildcard::expression(&format!(
                "__soc_generation = {generation} AND __soc_path IN ({}) AND {guard_column} IN ({literals})",
                paths_sql(&guarded)
            ))?),
            Some(wildcard::expression(&format!(
                "__soc_generation <> {generation} OR __soc_path NOT IN ({})",
                paths_sql(&known)
            ))?),
        ];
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
                indexed_files: index.file_count(),
                excluded_files: excluded.len(),
                snapshot_id: Some(index.snapshot_id),
                status: "segmented_sparse_identity_candidates",
                unknown_files: "read without pruning",
            },
        )));
    }
    Ok(None)
}
