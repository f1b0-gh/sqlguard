// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "wildcard-search")]
#[path = "support/segment_groups.rs"]
mod fixture;
use sqlguard::{Requirements, Scope, compile_with_pinned_search_index};
const EITHER: &str = "wc_match(message,'*powershell*') OR wc_regex(message,'cmd[.]exe')";
fn compile(
    files: usize,
    hits: usize,
    groups: usize,
    pattern: &str,
) -> (sqlguard::Compiled, sqlguard::SearchOptimization) {
    compile_with_pinned_search_index(
        &format!("SELECT host FROM logs WHERE {pattern} ORDER BY host"),
        &[Scope {
            host_group: "dmz".into(),
            tier: "cold".into(),
        }],
        &fixture::access(),
        &Requirements::none(),
        Some(&fixture::inventory(files, hits, groups)),
    )
    .unwrap()
}
#[test]
fn many_segments_keep_complete_guards_and_leave_late_files_unrestricted() {
    for count in [31, 32, 64, 130] {
        let (q, info) = compile(count, count, 2, EITHER);
        assert_eq!(info.status, "row_group_ranges", "{count}");
        assert_eq!(info.indexed_files, count);
        assert_eq!(q.sql.matches("BETWEEN").count(), 2);
        assert_eq!(q.sql.matches("UNION ALL").count(), 1);
        for file in 0..31 {
            assert_eq!(
                q.sql.matches(&format!("scale-{file:03}.parquet")).count(),
                2,
                "each complete guard path appears once in its branch and once in fallback"
            );
        }
        assert!(!q.sql.contains("scale-031.parquet"));
        assert!(q.sql.contains("__soc_generation <>"));
        assert!(q.sql.contains("__soc_path NOT IN"));
    }
}
#[test]
fn exclusions_do_not_spend_nonempty_guard_slots() {
    let (q, info) = compile(130, 2, 2, EITHER);
    assert_eq!(info.status, "row_group_ranges");
    assert_eq!(info.excluded_files, 128);
    assert_eq!(q.sql.matches("BETWEEN").count(), 2);
    assert_eq!(q.sql.matches("UNION ALL").count(), 1);
    assert!(q.sql.contains("scale-129.parquet"));
    let (q, info) = compile(
        130,
        130,
        2,
        "wc_match(message,'*powershell*') AND wc_regex(message,'cmd[.]exe')",
    );
    assert_eq!(info.excluded_files, 130);
    assert_eq!(info.status, "row_group_ranges");
    assert!(!q.sql.contains("BETWEEN"));
}
#[test]
fn range_budget_drops_whole_files_and_opaque_or_stays_unrestricted() {
    let (q, info) = compile(32, 32, 5, EITHER);
    assert_eq!(info.status, "row_group_ranges");
    assert_eq!(q.sql.matches("BETWEEN").count(), 5);
    assert_eq!(q.sql.matches("UNION ALL").count(), 1);
    assert!(q.sql.contains("scale-024.parquet"));
    assert!(!q.sql.contains("scale-025.parquet"));
    let (q, info) = compile(
        130,
        130,
        2,
        "wc_match(message,'*powershell*') OR host='web'",
    );
    assert_ne!(info.status, "row_group_ranges");
    assert!(!q.sql.contains("BETWEEN"));
}

#[test]
fn unequal_vectors_keep_distinct_branches_and_selection_budgets() {
    for (distinct, expected_branches) in [(false, 3), (true, 31)] {
        let index = fixture::inventory_with_offset(32, 32, 2, |file| {
            if distinct {
                file as i64 * 3
            } else {
                (file % 3) as i64 * 7
            }
        });
        let mut requirements = Requirements::none();
        requirements.rows.push(sqlguard::RowRequirement::Equal {
            field: sqlguard::RowField::Owner,
            value: "alice".into(),
        });
        let (compiled, info) = compile_with_pinned_search_index(
            &format!("SELECT host FROM logs WHERE {EITHER} ORDER BY host"),
            &[Scope {
                host_group: "dmz".into(),
                tier: "cold".into(),
            }],
            &fixture::access(),
            &requirements,
            Some(&index),
        )
        .unwrap();
        assert_eq!(info.status, "row_group_ranges");
        assert_eq!(compiled.sql.matches("UNION ALL").count(), expected_branches);
        assert_eq!(
            compiled.sql.matches("BETWEEN").count(),
            expected_branches * 2
        );
        for marker in [
            "host_group = 'dmz'",
            "owner = 'alice'",
            "scope_from",
            "scope_to",
        ] {
            assert_eq!(compiled.sql.matches(marker).count(), expected_branches + 1);
        }
        for file in 0..31 {
            assert_eq!(
                compiled
                    .sql
                    .matches(&format!("scale-{file:03}.parquet"))
                    .count(),
                2
            );
        }
        assert!(!compiled.sql.contains("scale-031.parquet"));
        assert!(compiled.sql.contains("__soc_generation <>"));
        assert!(compiled.sql.contains("__soc_path NOT IN"));
    }
}
