// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "wildcard-search")]
use libwildcard::core::View;
use libwildcard::puffin::{IndexInfo, identity, ngram::NgramIndexBuilder, rowgroup, write_index};
use sqlguard::{ColumnAccess, Requirements, Scope, SearchIndex, compile_with_pinned_search_index};
const UUID: &str = "44685581-ee52-47a9-bb21-d8be03ddd947";
fn segment(start: usize, count: usize, snapshot: i64, mismatch: bool) -> SearchIndex {
    segment_variant(start, count, snapshot, mismatch, 0, false)
}
fn segment_variant(
    start: usize,
    count: usize,
    snapshot: i64,
    mismatch: bool,
    padding: usize,
    singleton: bool,
) -> SearchIndex {
    let long = padding > 0;
    let mut files = NgramIndexBuilder::new(&View::ALL, 8192);
    let mut grams = NgramIndexBuilder::new(&View::ALL, 8192);
    let mut ids = identity::Builder::new(
        identity::Binding {
            table_uuid: UUID.into(),
            column: "message".into(),
            guard: "event_id".into(),
            column_field_id: 10,
            guard_field_id: 2,
        },
        &View::ALL,
        8192,
    )
    .unwrap();
    let mut gf = vec![];
    let mut gs = vec![];
    for i in start..start + count {
        let path = format!(
            "s3://warehouse/{}{i}.parquet",
            if long {
                "'".repeat(padding)
            } else {
                String::new()
            }
        );
        let value = if long || i % 2 == 0 {
            b"powershell".as_slice()
        } else {
            b"ordinary".as_slice()
        };
        let f = files.add_file(&path);
        files.add_value(f, value);
        if !singleton {
            files.add_value(f, b"ordinary filler");
        }
        let g = grams.add_file(&(i - start).to_string());
        grams.add_value(g, value);
        if !singleton {
            grams.add_value(g, b"ordinary filler");
        }
        gf.push(rowgroup::DataFile {
            path: path.clone(),
            groups: 1,
        });
        gs.push(rowgroup::Group {
            file: (i - start) as u32,
            ordinal: 0,
            bounds: Some((100, 200)),
        });
        ids.start_file(&if mismatch {
            format!("s3://warehouse/other-{i}")
        } else {
            path
        })
        .unwrap();
        let guard = if long {
            format!("{}{}", "x".repeat(245), i % 128)
        } else {
            format!("id-{i}'\\\0")
        };
        ids.add_value(Some(value), Some(&guard)).unwrap();
        if !singleton {
            ids.add_value(Some(b"ordinary filler"), Some("negative"))
                .unwrap();
        }
    }
    let groups = rowgroup::GroupIndex::new(
        rowgroup::Binding {
            table_uuid: UUID.into(),
            column: "message".into(),
            guard: "ts".into(),
            column_field_id: 10,
            guard_field_id: 1,
            guard_type: rowgroup::GuardType::TimestampUsUtc,
        },
        gf,
        gs,
        grams.finish(),
        8192,
    )
    .unwrap();
    SearchIndex::from_puffin(
        &write_index(
            &files.finish(),
            &IndexInfo {
                column: "message".into(),
                field_id: 10,
                snapshot_id: snapshot,
                sequence_number: 1,
                max_value_bytes: 8192,
            },
        )
        .unwrap(),
        UUID,
    )
    .unwrap()
    .with_groups(&groups.write(snapshot, 1).unwrap())
    .unwrap()
    .with_identities(&ids.finish().write(snapshot, 1).unwrap())
    .unwrap()
}
fn access(guard: bool) -> ColumnAccess {
    let fields = ["message", "event_id", "host_group", "tier", "ts"]
        .map(String::from)
        .to_vec();
    ColumnAccess {
        available: fields.clone(),
        allowed: fields
            .into_iter()
            .filter(|s| guard || s != "event_id")
            .collect(),
    }
}
fn compile(
    index: &SearchIndex,
    guard: bool,
    pattern: &str,
) -> (sqlguard::Compiled, sqlguard::SearchOptimization) {
    compile_with_pinned_search_index(
        &format!("SELECT message FROM logs WHERE {pattern}"),
        &[Scope {
            host_group: "dmz".into(),
            tier: "cold".into(),
        }],
        &access(guard),
        &Requirements::none(),
        Some(index),
    )
    .unwrap()
}
#[test]
fn more_than_128_files_use_two_disjoint_scoped_branches() {
    let index =
        SearchIndex::from_segments((0..9).map(|s| segment(s * 16, 16, 42, false)).collect())
            .unwrap();
    let (q, p) = compile(&index, true, "wc_match(message,'*powershell*')");
    assert_eq!(p.indexed_files, 144);
    assert_eq!(p.excluded_files, 72);
    assert_eq!(p.status, "segmented_sparse_identity_candidates");
    assert_eq!(q.sql.matches("scope_from").count(), 2, "{}", q.sql);
    assert_eq!(q.sql.matches("host_group = 'dmz'").count(), 2);
    assert!(q.sql.contains("__soc_path IN"));
    assert!(q.sql.contains("__soc_path NOT IN"));
    assert!(q.sql.contains("__soc_generation <>"));
    assert!(q.sql.contains("unhex("));
    assert!(q.sql.contains("message LIKE '%powershell%'"));
    assert!(q.sql.len() < 200_000);
}
#[test]
fn invalid_segment_inventory_snapshot_overlap_count_and_nesting() {
    assert!(SearchIndex::from_segments(vec![]).is_err());
    assert!(SearchIndex::from_segments(vec![segment(0, 17, 42, false)]).is_err());
    assert!(SearchIndex::from_segments(vec![segment(0, 1, 42, true)]).is_err());
    assert!(
        SearchIndex::from_segments(vec![segment(0, 1, 42, false), segment(0, 1, 42, false)])
            .is_err()
    );
    assert!(
        SearchIndex::from_segments(vec![segment(0, 1, 42, false), segment(1, 1, 43, false)])
            .is_err()
    );
    assert!(
        SearchIndex::from_segments((0..65).map(|s| segment(s, 1, 42, false)).collect()).is_err()
    );
    let nested = SearchIndex::from_segments(vec![segment(0, 1, 42, false)]).unwrap();
    assert!(SearchIndex::from_segments(vec![nested]).is_err());
}
#[test]
fn denied_guard_or_boolean_fallback_keeps_all_segments() {
    let index =
        SearchIndex::from_segments(vec![segment(0, 16, 42, false), segment(16, 16, 42, false)])
            .unwrap();
    let (q, p) = compile(&index, false, "wc_match(message,'*powershell*')");
    assert_eq!(p.excluded_files, 16);
    assert_eq!(p.indexed_files, 32);
    assert!(!q.sql.contains("event_id IN"));
    assert!(!q.sql.contains("UNION ALL"));
    for pattern in [
        "wc_match(message,'*powershell*') OR host_group='dmz'",
        "NOT wc_match(message,'*powershell*')",
    ] {
        let (q, p) = compile(&index, true, pattern);
        assert_eq!(p.excluded_files, 0);
        assert!(!q.sql.contains("__soc_path"));
    }
}

#[test]
fn boolean_file_exclusion_covers_every_segment_without_identity_union() {
    let index =
        SearchIndex::from_segments(vec![segment(0, 16, 42, false), segment(16, 16, 42, false)])
            .unwrap();
    let (q, p) = compile(
        &index,
        true,
        "wc_match(message, '*powershell*') OR wc_regex(message, 'rundll32')",
    );
    assert_eq!(p.indexed_files, 32);
    assert_eq!(p.excluded_files, 16);
    assert_eq!(p.status, "known_impossible_files_excluded");
    assert!(q.sql.contains("s3://warehouse/1.parquet"));
    assert!(q.sql.contains("s3://warehouse/31.parquet"));
    assert!(!q.sql.contains("s3://warehouse/0.parquet"));
    assert!(!q.sql.contains("UNION ALL"));
    assert!(q.sql.contains("__soc_generation <>"));
    assert_eq!(q.sql.matches("scope_from").count(), 1);
    let (_, p) = compile(
        &index,
        true,
        "wc_match(message, '*powershell*') OR wc_regex(message, 'ordinary')",
    );
    assert_eq!(p.excluded_files, 0);
}
#[test]
fn guard_budget_does_not_remove_unselected_files() {
    let index =
        SearchIndex::from_segments((0..20).map(|s| segment(s * 16, 16, 42, false)).collect())
            .unwrap();
    let (q, p) = compile(&index, true, "wc_regex(message,'powershell')");
    assert_eq!(p.indexed_files, 320);
    assert_eq!(p.excluded_files, 160);
    // File 256 is a positive file past the global 128-ID budget, so it is
    // deliberately absent from both restricted lists and read by fallback.
    assert!(!q.sql.contains("s3://warehouse/256.parquet"));
    assert!(q.sql.contains("s3://warehouse/255.parquet"));
    assert_eq!(q.sql.matches("scope_from").count(), 2);
}

#[test]
fn sql_budget_falls_back_with_complete_inventory() {
    let index = SearchIndex::from_segments(
        (0..64)
            .map(|s| segment_variant(s * 16, 16, 42, false, 35, false))
            .collect(),
    )
    .unwrap();
    let (q, p) = compile(&index, true, "wc_match(message,'*powershell*')");
    assert_eq!(p.indexed_files, 1024);
    assert_eq!(p.excluded_files, 0);
    assert_eq!(p.status, "no_safe_exclusion", "SQL bytes {}", q.sql.len());
    assert!(!q.sql.contains("event_id IN"));
    assert!(q.sql.len() < 200_000);
}

#[test]
fn global_path_byte_budget_applies_across_segments() {
    assert!(
        SearchIndex::from_segments(
            (0..64)
                .map(|s| segment_variant(s * 16, 16, 42, false, 40, false))
                .collect()
        )
        .is_err()
    );
}

#[test]
fn singleton_segments_keep_file_pruning_without_identity_branches() {
    let index = SearchIndex::from_segments(
        (0..9)
            .map(|s| segment_variant(s * 16, 16, 42, false, 0, true))
            .collect(),
    )
    .unwrap();
    for predicate in [
        "wc_match(message,'*powershell*')",
        "wc_regex(message,'powershell')",
    ] {
        let (q, p) = compile(&index, true, predicate);
        assert_eq!(p.status, "known_impossible_files_excluded");
        assert_eq!(p.excluded_files, 72);
        assert!(!q.sql.contains("event_id IN"));
        assert!(!q.sql.contains("UNION ALL"));
        assert!(q.sql.contains("__soc_generation <>"));
        assert!(q.sql.contains("host_group = 'dmz'"));
    }
}

#[test]
fn singleton_group_segments_and_total_budget_widen_to_files() {
    let sql = "wc_match(message,'*powershell*') OR wc_regex(message,'ordinary')";
    let small =
        SearchIndex::from_segments(vec![segment(0, 2, 42, false), segment(2, 2, 42, false)])
            .unwrap();
    let (q, info) = compile(&small, true, sql);
    assert_ne!(info.status, "row_group_ranges");
    assert!(!q.sql.contains("BETWEEN"));
    let large =
        SearchIndex::from_segments(vec![segment(0, 16, 42, false), segment(16, 16, 42, false)])
            .unwrap();
    let (q, info) = compile(&large, true, sql);
    assert_ne!(info.status, "row_group_ranges");
    assert!(!q.sql.contains("BETWEEN"));
}
