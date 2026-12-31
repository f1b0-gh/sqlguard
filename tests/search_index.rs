// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "wildcard-search")]
use libwildcard::core::View;
use libwildcard::puffin::{IndexInfo, ngram::NgramIndexBuilder, write_index};
use sqlguard::{ColumnAccess, Requirements, Scope, SearchIndex, compile_with_search_index};
fn index() -> SearchIndex {
    let mut b = NgramIndexBuilder::new(&View::ALL, 8192);
    let a = b.add_file("s3://warehouse/staging/a.parquet");
    b.add_value(a, b"powershell -enc AAA");
    let c = b.add_file("s3://warehouse/staging/c.parquet");
    b.add_value(c, b"ordinary event");
    let l = b.add_file("s3://warehouse/staging/long.parquet");
    b.add_value(l, &vec![b'x'; 8193]);
    let bytes = write_index(
        &b.finish(),
        &IndexInfo {
            column: "message".into(),
            field_id: 10,
            snapshot_id: 42,
            sequence_number: 1,
            max_value_bytes: 8192,
        },
    )
    .unwrap();
    SearchIndex::from_puffin(&bytes, "fixture-generation").unwrap()
}
fn compile(sql: &str) -> (sqlguard::Compiled, sqlguard::SearchOptimization) {
    let cols = vec![
        "message".into(),
        "host".into(),
        "host_group".into(),
        "tier".into(),
        "ts".into(),
    ];
    compile_with_search_index(
        sql,
        &[Scope {
            host_group: "dmz".into(),
            tier: "cold".into(),
        }],
        &ColumnAccess {
            allowed: cols.clone(),
            available: cols,
        },
        &Requirements::none(),
        Some(&index()),
    )
    .unwrap()
}
#[test]
fn excludes_only_known_impossible_files_and_retains_exact_predicate() {
    let (q, p) = compile("SELECT message FROM logs WHERE wc_match(message, '*powershell*')");
    assert_eq!(p.excluded_files, 1);
    assert!(
        q.sql
            .contains("__soc_path NOT IN ('s3://warehouse/staging/c.parquet')"),
        "{}",
        q.sql
    );
    assert!(q.sql.contains("__soc_generation <> 'fixture-generation'"));
    assert!(q.sql.contains("LIKE '%powershell%'"));
    assert!(!q.sql.contains("a.parquet"));
    assert!(!q.sql.contains("long.parquet"));
    assert!(q.sql.contains("scope_from"));
    assert!(q.sql.contains("host_group = 'dmz'"));
}
#[test]
fn unsupported_boolean_and_source_shapes_scan() {
    for q in [
        "SELECT message FROM logs WHERE wc_match(message,'*powershell*') OR host='other'",
        "SELECT message FROM logs WHERE NOT wc_match(message,'*powershell*')",
        "SELECT wc_match(message,'*powershell*') AS flag FROM logs",
        "WITH x AS (SELECT message FROM logs WHERE wc_match(message,'*powershell*')) SELECT * FROM x",
        "SELECT a.message FROM logs a JOIN logs b ON a.host=b.host WHERE wc_match(a.message,'*powershell*')",
        "SELECT message FROM logs WHERE wc_match(message,'*powershell*') UNION ALL SELECT message FROM logs",
        "SELECT message FROM logs WHERE wc_match(message,'*')",
    ] {
        let (q, p) = compile(q);
        assert_eq!(p.excluded_files, 0, "{}", q.sql);
        assert!(!q.sql.contains("__soc_path"));
    }
}
#[test]
fn conjunction_aliases_regex_and_views_are_safe() {
    for p in [
        "wc_regex(l.message, 'powershell')",
        "wc_match(l.message,'*PowerShell*','lower')",
        "wc_like(l.message,'%powershell%')",
    ] {
        let (_, opt) = compile(&format!(
            "SELECT l.message FROM logs l WHERE host='web' AND ({p})"
        ));
        assert_eq!(opt.excluded_files, 1);
    }
}
#[test]
fn malformed_sidecars_rejected() {
    use std::error::Error as _;
    let Err(err) = SearchIndex::from_puffin(b"bad", "fixture-generation") else {
        panic!("accepted malformed sidecar");
    };
    assert!(matches!(
        err,
        sqlguard::Error::Unsupported(sqlguard::Unsupported::IndexFooter { .. })
    ));
    assert!(
        err.source()
            .unwrap()
            .is::<libwildcard::puffin::codec::PuffinError>()
    );
}

#[test]
fn shadowing_alias_still_rejected() {
    let cols = vec![
        "message".into(),
        "host".into(),
        "host_group".into(),
        "tier".into(),
        "ts".into(),
    ];
    assert!(
        compile_with_search_index(
            "SELECT host AS message FROM logs WHERE wc_match(message,'*powershell*')",
            &[],
            &ColumnAccess {
                allowed: cols.clone(),
                available: cols
            },
            &Requirements::none(),
            Some(&index())
        )
        .is_err()
    );
}

#[test]
fn boolean_alternatives_exclude_only_files_impossible_in_every_branch() {
    for condition in [
        "wc_match(message, '*powershell*') OR wc_regex(message, 'rundll32')",
        "wc_like(message, '%PowerShell%', 'lower') OR wc_match(message, '*rundll32*')",
        "(host = 'web' AND wc_match(message, '*powershell*')) OR (wc_regex(message, 'rundll32') AND host = 'db')",
        "(wc_match(message, '*powershell*') OR wc_regex(message, 'rundll32')) AND host = 'web'",
    ] {
        let (q, p) = compile(&format!("SELECT message FROM logs WHERE {condition}"));
        assert_eq!(p.excluded_files, 1, "{condition}: {}", q.sql);
        assert!(
            q.sql
                .contains("__soc_path NOT IN ('s3://warehouse/staging/c.parquet')")
        );
        assert!(!q.sql.contains("long.parquet"));
        assert!(!q.sql.contains("a.parquet"));
        assert!(q.sql.contains("__soc_generation <> 'fixture-generation'"));
        assert!(q.sql.contains("scope_from") && q.sql.contains("host_group = 'dmz'"));
        assert!(q.sql.contains(" OR "));
    }
    let (_, p) = compile(
        "SELECT l.message FROM logs l WHERE wc_match(l.message, '*powershell*') OR wc_match(l.message, '*ordinary*')",
    );
    assert_eq!(
        p.excluded_files, 0,
        "each branch retains its own matching file"
    );
}

#[test]
fn boolean_unrestricted_alternatives_and_negations_cannot_exclude() {
    for condition in [
        "wc_match(message, '*powershell*') OR host = 'other'",
        "wc_match(message, '*powershell*') OR wc_match(host, '*rundll32*')",
        "wc_match(message, '*powershell*') OR wc_match(message, '*')",
        "wc_match(message, '*powershell*') OR NOT wc_regex(message, 'rundll32')",
        "NOT (wc_match(message, '*powershell*') OR wc_regex(message, 'rundll32'))",
        "wc_match(message, '*powershell*') OR message IS NULL",
        "wc_match(message, '*powershell*') OR true",
    ] {
        let (q, p) = compile(&format!("SELECT message FROM logs WHERE {condition}"));
        assert_eq!(p.excluded_files, 0, "{condition}: {}", q.sql);
        assert!(!q.sql.contains("__soc_path"));
    }
}

#[test]
fn boolean_conjunction_can_still_exclude_with_an_unrestricted_disjunct() {
    let (_, p) = compile(
        "SELECT message FROM logs WHERE (wc_regex(message, 'rundll32') OR host = 'web') AND wc_match(message, '*powershell*')",
    );
    assert_eq!(p.excluded_files, 1);
}

#[test]
fn deeply_nested_boolean_analysis_widens_without_rejecting_the_query() {
    let nested = format!(
        "wc_match(message, '*powershell*'){}",
        " AND host = 'web'".repeat(40)
    );
    let (_, p) = compile(&format!("SELECT message FROM logs WHERE {nested}"));
    assert_eq!(
        p.excluded_files, 0,
        "bounded traversal must widen, never guess"
    );
}

#[test]
fn wide_boolean_analysis_exhausts_its_node_budget_conservatively() {
    let mut layer = vec!["true".to_owned(); 128];
    while layer.len() > 1 {
        layer = layer
            .chunks(2)
            .map(|pair| format!("({} AND {})", pair[0], pair[1]))
            .collect();
    }
    let (_, p) = compile(&format!(
        "SELECT message FROM logs WHERE {} AND wc_match(message, '*powershell*')",
        layer[0]
    ));
    assert_eq!(p.excluded_files, 0);
}

#[test]
fn native_literal_like_uses_the_existing_safe_file_plan() {
    for (native, explicit) in [
        (
            "message LIKE '%powershell%'",
            "wc_like(message, '%powershell%')",
        ),
        (
            "host = 'web' AND message LIKE '%powershell%'",
            "host = 'web' AND wc_like(message, '%powershell%')",
        ),
        (
            "wc_match(message, '*absent-marker-zeta*') OR message LIKE '%powershell%'",
            "wc_match(message, '*absent-marker-zeta*') OR wc_like(message, '%powershell%')",
        ),
    ] {
        let (actual, opt) = compile(&format!("SELECT message FROM logs WHERE {native}"));
        let (reference, _) = compile(&format!("SELECT message FROM logs WHERE {explicit}"));
        // Only ordinary c.parquet is impossible; matching and oversized files stay.
        assert_eq!(opt.excluded_files, 1, "{native}: {}", actual.sql);
        assert_eq!(actual.sql, reference.sql, "{native}");
    }
    let (actual, opt) = compile("SELECT l.message FROM logs l WHERE l.message LIKE '%powershell%'");
    let (reference, _) =
        compile("SELECT l.message FROM logs l WHERE wc_like(l.message,'%powershell%')");
    assert_eq!(opt.excluded_files, 1);
    assert_eq!(actual.sql, reference.sql);
}

#[test]
fn native_like_does_not_make_unknown_or_negative_branches_prunable() {
    for condition in [
        "message NOT LIKE '%powershell%'",
        "NOT (message LIKE '%powershell%')",
        "message LIKE host",
        "host LIKE '%powershell%'",
        "message LIKE '%powershell%' OR host = 'other'",
        "message LIKE '%powershell%' OR message NOT LIKE '%event%'",
        "message LIKE '%'",
    ] {
        let (actual, opt) = compile(&format!("SELECT message FROM logs WHERE {condition}"));
        assert_eq!(opt.excluded_files, 0, "{condition}: {}", actual.sql);
        assert!(!actual.sql.contains("__soc_path"), "{condition}");
    }
}

#[test]
fn native_like_index_analysis_does_not_expand_its_literal_domain() {
    for condition in [
        "message LIKE '%powershell%' ESCAPE '!'".to_owned(),
        "message ILIKE '%PowerShell%'".to_owned(),
        "message LIKE NULL".to_owned(),
        format!("message LIKE '%{}%'", "x".repeat(4097)),
        "message LIKE '%power\0shell%'".to_owned(),
    ] {
        let (actual, opt) = compile(&format!("SELECT message FROM logs WHERE {condition}"));
        assert_eq!(opt.excluded_files, 0);
        assert!(!actual.sql.contains("__soc_path"));
    }
}
