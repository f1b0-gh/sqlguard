// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "wildcard-search")]
use sqlguard::{
    Requirements, RowField, RowRequirement, compile_with_pinned_search_index,
    compile_with_search_index,
};
#[path = "support/search_groups.rs"]
mod fixture;
use fixture::*;
use sqlguard::Scope;
fn scopes() -> Vec<Scope> {
    vec![Scope {
        host_group: "dmz".into(),
        tier: "cold".into(),
    }]
}

#[test]
fn grouped_reads_require_explicit_snapshot_contract() {
    let (q, opt) = compile_with_search_index(
        "SELECT message FROM logs WHERE wc_match(message,'*powershell*')",
        &scopes(),
        &access(),
        &Requirements::none(),
        Some(&index()),
    )
    .unwrap();
    assert!(!q.sql.contains("fromUnixTimestamp64Micro"));
    assert_ne!(opt.status, "row_group_ranges");
}
#[test]
fn each_disjoint_branch_contains_policy_time_and_exact_query_remains_outside() {
    let mut req = Requirements::none();
    req.rows.push(RowRequirement::Equal {
        field: RowField::Owner,
        value: "alice".into(),
    });
    let (q, opt) = compile_with_pinned_search_index(
        "SELECT count(*) AS n FROM logs WHERE wc_regex(message,'powershell')",
        &scopes(),
        &access(),
        &req,
        Some(&index()),
    )
    .unwrap();
    assert_eq!(opt.status, "row_group_ranges");
    assert_eq!(q.sql.matches("host_group = 'dmz'").count(), 2, "{}", q.sql);
    assert_eq!(q.sql.matches("owner = 'alice'").count(), 2, "{}", q.sql);
    assert_eq!(q.sql.matches("scope_from").count(), 2, "{}", q.sql);
    assert!(q.sql.contains("UNION ALL"));
    assert!(
        q.sql.contains(
            ") AS __soc_source WHERE __soc_allowed LIMIT 18446744073709551615) AS __soc_rows"
        ),
        "{}",
        q.sql
    );
    assert!(q.sql.contains("__soc_path NOT IN"));
    assert!(q.sql.contains("__soc_generation <>"));
    assert!(
        q.sql
            .contains("fromUnixTimestamp64Micro(toInt64('200'), 'UTC')"),
        "{}",
        q.sql
    );
    assert!(q.sql.contains("match(message, 'powershell')"));
}
#[test]
fn unsupported_shapes_and_denied_columns_do_not_gain_access() {
    for sql in [
        "SELECT message FROM logs WHERE wc_match(message,'*powershell*') OR host='web'",
        "SELECT message FROM logs WHERE NOT wc_match(message,'*powershell*')",
        "SELECT message FROM logs WHERE wc_match(message,'*')",
        "SELECT a.message FROM logs a JOIN logs b ON a.host=b.host WHERE wc_match(a.message,'*powershell*')",
    ] {
        let (q, opt) = compile_with_pinned_search_index(
            sql,
            &scopes(),
            &access(),
            &Requirements::none(),
            Some(&index()),
        )
        .unwrap();
        assert_ne!(opt.status, "row_group_ranges");
        assert!(!q.sql.contains("__soc_path"));
    }
    let mut req = Requirements::none();
    req.forbidden_columns.push("message".into());
    assert!(
        compile_with_pinned_search_index(
            "SELECT message FROM logs WHERE wc_match(message,'*powershell*')",
            &scopes(),
            &access(),
            &req,
            Some(&index())
        )
        .is_err()
    );
}

#[test]
fn absent_group_bounds_scan_the_whole_file() {
    let (q, opt) = compile_with_pinned_search_index(
        "SELECT message FROM logs WHERE wc_match(message,'*powershell*')",
        &scopes(),
        &access(),
        &Requirements::none(),
        Some(&index_with(10, None, "s3://warehouse/a.parquet").unwrap()),
    )
    .unwrap();
    assert_ne!(opt.status, "row_group_ranges");
    assert!(!q.sql.contains("fromUnixTimestamp64Micro"));
}
#[test]
fn mismatched_message_field_is_rejected_at_attachment() {
    assert!(index_with(11, Some((200, 299)), "s3://warehouse/a.parquet").is_err());
}

#[test]
fn attachment_requires_same_uuid_snapshot_and_guard_profile() {
    use libwildcard::puffin::rowgroup::{Binding, GuardType};
    let changes: [fn(&mut Binding); 3] = [
        |b| b.table_uuid = "44685581-ee52-47a9-bb21-d8be03ddd948".into(),
        |b| b.guard = "other_ts".into(),
        |b| b.guard_type = GuardType::Int64,
    ];
    for update in changes {
        assert!(
            index_variant(10, Some((200, 299)), "s3://warehouse/a.parquet", update, 42).is_err()
        );
    }
    assert!(index_variant(10, Some((200, 299)), "s3://warehouse/a.parquet", |_| {}, 43).is_err());
}
#[test]
fn multiple_known_branches_keep_whole_file_fallback_and_merge_overlap() {
    let (q, opt) = compile_with_pinned_search_index(
        "SELECT count(*) FROM logs WHERE wc_match(message,'*powershell*')",
        &scopes(),
        &access(),
        &Requirements::none(),
        Some(&mixed_index()),
    )
    .unwrap();
    assert_eq!(opt.status, "row_group_ranges");
    assert_eq!(
        opt.indexed_files, 2,
        "both file and group inventories are accounted"
    );
    assert_eq!(q.sql.matches("scope_from").count(), 2);
    assert_eq!(q.sql.matches("BETWEEN").count(), 1);
    assert!(q.sql.contains("toInt64('240')"));
    // Unrestricted known files share the disjoint unknown-file fallback.
    assert!(!q.sql.contains("s3://warehouse/new.parquet"));
    assert!(q.sql.contains("__soc_path NOT IN"));
}

#[test]
fn branch_budget_overflow_returns_the_baseline_without_partial_exclusion() {
    let sql = "SELECT message FROM logs WHERE wc_match(message,'*powershell*')";
    let (expected, _) = compile_with_search_index(
        sql,
        &scopes(),
        &access(),
        &Requirements::none(),
        Some(&over_budget_index()),
    )
    .unwrap();
    let (actual, info) = compile_with_pinned_search_index(
        sql,
        &scopes(),
        &access(),
        &Requirements::none(),
        Some(&over_budget_index()),
    )
    .unwrap();
    assert_eq!(actual.sql, expected.sql);
    assert_ne!(info.status, "row_group_ranges");
}

#[test]
fn boolean_alternatives_union_ranges_and_unknown_branch_widens() {
    for (predicate, expect_range) in [
        (
            "wc_match(message,'*powershell*') OR wc_regex(message,'ordinary')",
            false,
        ),
        (
            "wc_match(message,'*powershell*') AND wc_regex(message,'ordinary')",
            true,
        ),
        ("wc_match(message,'*powershell*') OR host='web'", false),
        (
            "(wc_match(message,'*powershell*') OR host='web') AND wc_regex(message,'ordinary')",
            true,
        ),
    ] {
        let (q, info) = compile_with_pinned_search_index(
            &format!("SELECT message FROM logs WHERE {predicate}"),
            &scopes(),
            &access(),
            &Requirements::none(),
            Some(&index()),
        )
        .unwrap();
        assert_eq!(
            info.status == "row_group_ranges",
            expect_range,
            "{predicate}: {}",
            q.sql
        );
        if predicate.contains(" AND wc_regex") && !predicate.contains(" OR ") {
            assert!(
                !q.sql.contains("BETWEEN"),
                "disjoint necessary ranges exclude file: {}",
                q.sql
            );
        }
    }
}

#[test]
fn optional_group_guard_does_not_read_a_denied_timestamp_column() {
    let mut native = access();
    native.allowed.retain(|column| column != "ts");
    let sql = "SELECT message FROM logs WHERE wc_match(message,'*powershell*') OR wc_regex(message,'ordinary')";
    let (q, info) = compile_with_pinned_search_index(
        sql,
        &scopes(),
        &native,
        &Requirements::none(),
        Some(&index()),
    )
    .unwrap();
    assert_ne!(info.status, "row_group_ranges");
    assert!(!q.sql.contains("fromUnixTimestamp64Micro"));
}

#[test]
fn an_alternative_with_missing_bounds_cannot_narrow_the_file() {
    let (_, info) = compile_with_pinned_search_index(
        "SELECT message FROM logs WHERE wc_match(message,'*powershell*') OR wc_regex(message,'ordinary')",
        &scopes(), &access(), &Requirements::none(),
        Some(&index_with(10,None,"s3://warehouse/a.parquet").unwrap()),
    ).unwrap();
    assert_ne!(info.status, "row_group_ranges");
}

#[test]
fn segmented_group_or_keeps_the_file_with_unknown_timestamp_bounds() {
    let (q, info) = compile_with_pinned_search_index(
        "SELECT message FROM logs WHERE wc_match(message,'*powershell*') OR wc_regex(message,'absent')",
        &scopes(), &access(), &Requirements::none(), Some(&segmented_index()),
    ).unwrap();
    assert_eq!(info.status, "row_group_ranges");
    assert_eq!(q.sql.matches("scope_from").count(), 2);
    assert!(!q.sql.contains("s3://warehouse/new.parquet"));
    assert!(q.sql.contains("toInt64('200')"));
    assert!(q.sql.contains("toInt64('299')"));
}

#[test]
fn final_ranges_require_a_known_group_exclusion_opportunity() {
    let sql = "SELECT message FROM logs WHERE wc_match(message,'*powershell*') OR wc_regex(message,'ordinary')";
    for (bounds, expected_ranges) in [
        ([Some((100, 199)), Some((200, 299)), Some((400, 499))], 1),
        ([Some((100, 199)), Some((400, 499)), Some((250, 299))], 2),
        ([Some((100, 399)); 3], 0),
        ([Some((100, 199)), Some((200, 299)), None], 0),
    ] {
        let inventory = geometry_index(bounds);
        let (q, info) = compile_with_pinned_search_index(
            sql,
            &scopes(),
            &access(),
            &Requirements::none(),
            Some(&inventory),
        )
        .unwrap();
        assert_eq!(
            q.sql.matches("BETWEEN").count(),
            expected_ranges,
            "{bounds:?}: {}",
            q.sql
        );
        assert_eq!(info.status == "row_group_ranges", expected_ranges != 0);
        if expected_ranges == 0 {
            let (baseline, _) = compile_with_search_index(
                sql,
                &scopes(),
                &access(),
                &Requirements::none(),
                Some(&inventory),
            )
            .unwrap();
            assert_eq!(q.sql, baseline.sql);
        }
    }
}

#[test]
fn native_literal_like_enables_the_same_scoped_group_ranges() {
    for (native, explicit) in [
        (
            "message LIKE '%powershell%'",
            "wc_like(message,'%powershell%')",
        ),
        (
            "wc_match(message,'*absent-marker-zeta*') OR message LIKE '%powershell%'",
            "wc_match(message,'*absent-marker-zeta*') OR wc_like(message,'%powershell%')",
        ),
    ] {
        let run = |condition: &str| {
            compile_with_pinned_search_index(
                &format!("SELECT message FROM logs WHERE {condition}"),
                &scopes(),
                &access(),
                &Requirements::none(),
                Some(&index()),
            )
            .unwrap()
        };
        let (actual, opt) = run(native);
        let (reference, reference_opt) = run(explicit);
        assert_eq!(reference_opt.status, "row_group_ranges");
        assert_eq!(opt.status, "row_group_ranges", "{native}");
        assert_eq!(actual.sql, reference.sql, "{native}");
    }
}
