// SPDX-License-Identifier: Apache-2.0
//! A fixture-local optimization, never an authorization source. Exclusion keeps
//! paths appended since indexing; a view-generation guard prevents cross-table use.
use super::*;
mod boolean_groups;
mod identities;
mod segments;
pub use libwildcard::puffin::segments as segment_limits;
use libwildcard::puffin::{
    ngram::{BLOB_TYPE, NgramIndex},
    puffin,
};
use std::collections::BTreeSet;

pub struct SearchIndex {
    index: NgramIndex,
    segmented: bool,
    segments: Vec<SearchIndex>,
    sequence_number: i64,
    group_sequence: Option<i64>,
    identity_sequence: Option<i64>,
    generation: String,
    snapshot_id: i64,
    column_field_id: i32,
    groups: Option<libwildcard::puffin::rowgroup::GroupIndex>,
    identities: Option<libwildcard::puffin::identity::IdentityIndex>,
}

#[derive(Debug, Serialize)]
pub struct SearchOptimization {
    pub indexed_files: usize,
    pub excluded_files: usize,
    pub snapshot_id: Option<i64>,
    pub status: &'static str,
    pub unknown_files: &'static str,
}

impl SearchIndex {
    pub fn from_puffin(bytes: &[u8], generation: &str) -> Result<Self> {
        if bytes.len() > 16 * 1024 * 1024 || generation.len() > 128 {
            return Err(Budget::IndexEnvelope.into());
        }
        if generation.is_empty()
            || !generation
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Unsupported::IndexEnvelope.into());
        }
        let meta =
            puffin::read_footer(bytes).map_err(|source| Unsupported::IndexFooter { source })?;
        if meta.blobs.len() != 1 {
            return Err(Unsupported::IndexBlobCount.into());
        }
        let blob = &meta.blobs[0];
        if blob.blob_type != BLOB_TYPE
            || blob.properties.get("column").map(String::as_str) != Some("message")
            || blob.fields.len() != 1
            || blob.fields[0] <= 0
            || blob.snapshot_id <= 0
        {
            return Err(Unsupported::IndexMetadata.into());
        }
        let data = puffin::read_blob_limited(bytes, blob, 64 * 1024 * 1024)
            .map_err(|source| Unsupported::IndexBlob { source })?;
        let index =
            NgramIndex::decode(&data).map_err(|source| Unsupported::IndexPostings { source })?;
        let mut paths = BTreeSet::new();
        let total: usize = index.files.iter().map(|f| f.path.len()).sum();
        if index.files.len() > 256
            || total > 65536
            || index.files.iter().any(|f| f.path.len() > 4096)
        {
            return Err(Budget::IndexInventory.into());
        }
        if index.files.iter().any(|f| {
            !f.path.starts_with("s3://warehouse/")
                || f.path.chars().any(char::is_control)
                || !paths.insert(f.path.as_str())
        }) {
            return Err(Unsupported::IndexPath.into());
        }
        Ok(Self {
            index,
            segmented: false,
            segments: Vec::new(),
            sequence_number: blob.sequence_number,
            group_sequence: None,
            identity_sequence: None,
            generation: generation.into(),
            snapshot_id: blob.snapshot_id,
            column_field_id: blob.fields[0],
            groups: None,
            identities: None,
        })
    }
    pub fn snapshot_id(&self) -> i64 {
        self.snapshot_id
    }
    pub fn indexed_files(&self) -> usize {
        self.file_count()
    }
    pub fn generation(&self) -> &str {
        &self.generation
    }

    /// Trusted startup sidecar. Binding to the current catalog and snapshot is
    /// an independent caller obligation before enabling grouped compilation.
    pub fn with_groups(mut self, bytes: &[u8]) -> Result<Self> {
        if self.segmented {
            return Err(Unsupported::SegmentedSidecars.into());
        }
        use libwildcard::puffin::rowgroup::{GroupIndex, GuardType};
        let index =
            GroupIndex::read(bytes).map_err(|source| Unsupported::GroupSidecar { source })?;
        let binding = index.binding();
        let meta =
            puffin::read_footer(bytes).map_err(|source| Unsupported::GroupFooter { source })?;
        if binding.table_uuid != self.generation
            || binding.column != "message"
            || binding.column_field_id != self.column_field_id
            || binding.guard != "ts"
            || binding.guard_type != GuardType::TimestampUsUtc
            || meta.blobs[0].snapshot_id != self.snapshot_id
            || index.files().iter().any(|file| {
                !file.path.starts_with("s3://warehouse/")
                    || file.path.len() > 4096
                    || file.path.chars().any(char::is_control)
            })
        {
            return Err(Unsupported::GroupBinding.into());
        }
        self.group_sequence = Some(meta.blobs[0].sequence_number);
        self.groups = Some(index);
        Ok(self)
    }

    pub fn group_binding(&self) -> Option<&libwildcard::puffin::rowgroup::Binding> {
        self.groups.as_ref().map(|index| index.binding())
    }
}

fn file_exclusions(index: &SearchIndex, query: &Query) -> Result<BTreeSet<String>> {
    fn impossible(
        condition: &wildcard::NecessaryPatterns,
        index: &NgramIndex,
    ) -> Result<BTreeSet<String>> {
        use wildcard::NecessaryPatterns::*;
        match condition {
            Unrestricted => Ok(BTreeSet::new()),
            And(left, right) => {
                let mut excluded = impossible(left, index)?;
                excluded.extend(impossible(right, index)?);
                Ok(excluded)
            }
            Or(left, right) => {
                let mut excluded = impossible(left, index)?;
                let right = impossible(right, index)?;
                excluded.retain(|path| right.contains(path));
                Ok(excluded)
            }
            Pattern(kind, pattern, view) => {
                let candidates = index
                    .candidates(*kind, pattern, *view)
                    .map_err(|source| Unsupported::IndexPlan { source })?;
                if !candidates.used_index {
                    return Ok(BTreeSet::new());
                }
                let keep: BTreeSet<_> = candidates.files.iter().map(|f| f.path.as_str()).collect();
                Ok(index
                    .files
                    .iter()
                    .filter(|file| !keep.contains(file.path.as_str()))
                    .map(|file| file.path.clone())
                    .collect())
            }
        }
    }
    let condition = wildcard::necessary_file_patterns(query);
    let mut excluded = BTreeSet::new();
    for segment in index.all_segments() {
        excluded.extend(impossible(&condition, &segment.index)?);
    }
    Ok(excluded)
}

pub fn compile_with_search_index(
    sql: &str,
    scopes: &[Scope],
    native: &ColumnAccess,
    requirements: &Requirements,
    index: Option<&SearchIndex>,
) -> Result<(Compiled, SearchOptimization)> {
    // Compile/admit the complete query before optimization. Unsupported SQL is
    // still rejected, and callers never supply a free-form physical predicate.
    let baseline =
        compile_with_requirements(sql, scopes, Engine::ClickHouse, native, requirements)?;
    let mut info = SearchOptimization {
        indexed_files: 0,
        excluded_files: 0,
        snapshot_id: None,
        status: "not_configured",
        unknown_files: "read without pruning",
    };
    let Some(index) = index else {
        return Ok((baseline, info));
    };
    info.indexed_files = index.file_count();
    info.snapshot_id = Some(index.snapshot_id);
    info.status = "no_safe_exclusion";
    let query = input_query(sql, Engine::ClickHouse)?;
    let excluded = file_exclusions(index, &query)?;
    if excluded.is_empty() {
        return Ok((baseline, info));
    }
    // Literal quoting is parsed back to AST values and final ClickHouse escaping
    // happens once in compile_scoped_source, just like all other trusted values.
    let excluded_sql = excluded
        .iter()
        .map(|p| libwildcard::antalya::quote(p))
        .collect::<Vec<_>>()
        .join(", ");
    let generation = libwildcard::antalya::quote(&index.generation);
    let extra = wildcard::expression(&format!(
        "(__soc_generation <> {generation} OR __soc_path NOT IN ({excluded_sql}))"
    ))?;
    let access = requirements.columns(native)?;
    let rights = if requirements.rows.is_empty() {
        predicate(scopes)?
    } else {
        format!(
            "({}) AND ({})",
            predicate(scopes)?,
            requirements.predicate()?
        )
    };
    let compiled = compile_scoped_source(
        sql,
        &rights,
        Engine::ClickHouse,
        &access,
        "logs.events_search_v",
        Some(extra),
    )?;
    info.excluded_files = excluded.len();
    info.status = "known_impossible_files_excluded";
    Ok((compiled, info))
}

/// Requires a fresh catalog/schema/native-source binding and the SAME positive
/// Iceberg snapshot setting on every branch of the exact HTTP request. The
/// snapshot is selected at query time, never taken from the index's build ID.
pub fn compile_with_pinned_search_index(
    sql: &str,
    scopes: &[Scope],
    native: &ColumnAccess,
    requirements: &Requirements,
    index: Option<&SearchIndex>,
) -> Result<(Compiled, SearchOptimization)> {
    let baseline = compile_with_search_index(sql, scopes, native, requirements, index)?;
    let Some(index) = index else {
        return Ok(baseline);
    };
    if !scopes.iter().any(|scope| scope.tier == "cold") {
        return Ok(baseline);
    }
    if let Some(compiled) = identities::compile(sql, scopes, native, requirements, index)? {
        return Ok(compiled);
    }
    if !index.all_segments().any(|segment| segment.groups.is_some()) {
        return Ok(baseline);
    }
    let access = requirements.columns(native)?;
    if !access.allowed.iter().any(|column| column == "ts") {
        return Ok(baseline);
    }
    let query = input_query(sql, Engine::ClickHouse)?;
    let proofs = boolean_groups::plan(index, &query)?;
    if proofs.is_empty()
        || (proofs.values().all(Vec::is_empty) && proofs.len() == baseline.1.excluded_files)
    {
        return Ok(baseline);
    }
    let generation = libwildcard::antalya::quote(&index.generation);
    let known = proofs
        .keys()
        .map(|path| libwildcard::antalya::quote(path))
        .collect::<Vec<_>>()
        .join(", ");
    let mut branches = Vec::new();
    let mut excluded = 0;
    let mut grouped = std::collections::BTreeMap::<&[(i64, i64)], Vec<&str>>::new();
    // Selection budgets still count complete per-file proofs. Only emission is
    // shared: disjoint paths with identical ranges need one reader branch.
    for (path, ranges) in &proofs {
        if ranges.is_empty() {
            excluded += 1;
        } else {
            grouped.entry(ranges.as_slice()).or_default().push(path);
        }
    }
    for (ranges, paths) in grouped {
        let path_predicate = if let [path] = paths.as_slice() {
            format!("__soc_path = {}", libwildcard::antalya::quote(path))
        } else {
            let paths = paths
                .iter()
                .map(|path| libwildcard::antalya::quote(path))
                .collect::<Vec<_>>()
                .join(", ");
            format!("__soc_path IN ({paths})")
        };
        let guard = libwildcard::antalya::ranges::predicate(
            "ts",
            ranges,
            libwildcard::antalya::ranges::RangeType::TimestampUsUtc,
        )
        .map_err(|source| Unsupported::TimestampRange { source })?;
        branches.push(Some(wildcard::expression(&format!(
            "__soc_generation = {generation} AND {path_predicate} AND ({guard})"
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
        return Ok(baseline);
    }
    Ok((
        compiled,
        SearchOptimization {
            indexed_files: index
                .all_segments()
                .flat_map(|segment| {
                    segment
                        .index
                        .files
                        .iter()
                        .map(|file| file.path.as_str())
                        .chain(segment.groups.iter().flat_map(|groups| {
                            groups.files().iter().map(|file| file.path.as_str())
                        }))
                })
                .collect::<BTreeSet<_>>()
                .len(),
            excluded_files: excluded,
            snapshot_id: Some(index.snapshot_id),
            status: "row_group_ranges",
            unknown_files: "read without pruning",
        },
    ))
}
