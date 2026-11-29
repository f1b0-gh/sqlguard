// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "wildcard-search")]
use libwildcard::core::View;
use libwildcard::puffin::{
    IndexInfo,
    identity::{Binding, Builder},
    ngram::NgramIndexBuilder,
    write_index,
};
use sqlguard::{
    ColumnAccess, Requirements, Scope, SearchIndex, compile_with_pinned_search_index,
    compile_with_search_index,
};
const UUID: &str = "44685581-ee52-47a9-bb21-d8be03ddd947";
fn binding() -> Binding {
    Binding {
        table_uuid: UUID.into(),
        column: "message".into(),
        guard: "event_id".into(),
        column_field_id: 10,
        guard_field_id: 2,
    }
}
fn base() -> SearchIndex {
    let mut b = NgramIndexBuilder::new(&View::ALL, 8192);
    for (path, value) in [
        ("s3://warehouse/a.parquet", b"target".as_slice()),
        ("s3://warehouse/negative.parquet", b"ordinary".as_slice()),
    ] {
        let f = b.add_file(path);
        b.add_value(f, value);
        if path.ends_with("/a.parquet") {
            b.add_value(f, b"ordinary filler");
        }
    }
    SearchIndex::from_puffin(
        &write_index(
            &b.finish(),
            &IndexInfo {
                column: "message".into(),
                field_id: 10,
                snapshot_id: 42,
                sequence_number: 1,
                max_value_bytes: 8192,
            },
        )
        .unwrap(),
        UUID,
    )
    .unwrap()
}
fn sidecar(update: impl FnOnce(&mut Binding), snapshot: i64) -> Vec<u8> {
    let mut binding = binding();
    update(&mut binding);
    let mut b = Builder::new(binding, &View::ALL, 8192).unwrap();
    b.start_file("s3://warehouse/a.parquet").unwrap();
    b.add_value(Some(b"target"), Some("candidate'\\\0"))
        .unwrap();
    b.add_value(Some(b"ordinary filler"), Some("negative-in-a"))
        .unwrap();
    b.start_file("s3://warehouse/negative.parquet").unwrap();
    b.add_value(Some(b"ordinary"), Some("other")).unwrap();
    b.finish().write(snapshot, 1).unwrap()
}
fn access() -> ColumnAccess {
    let fields = ["message", "event_id", "host_group", "tier", "ts", "src_ip"]
        .map(String::from)
        .to_vec();
    ColumnAccess {
        available: fields.clone(),
        allowed: fields,
    }
}
fn scopes(tier: &str) -> Vec<Scope> {
    vec![Scope {
        host_group: "dmz".into(),
        tier: tier.into(),
    }]
}
#[test]
fn identities_require_pinned_cold_reads_and_keep_disjoint_scoped_sources() {
    let index = base().with_identities(&sidecar(|_| {}, 42)).unwrap();
    assert_eq!(index.identity_binding(), Some(&binding()));
    let sql = "SELECT event_id FROM logs WHERE wc_match(message,'*target*') ORDER BY event_id";
    let (ordinary, info) = compile_with_search_index(
        sql,
        &scopes("cold"),
        &access(),
        &Requirements::none(),
        Some(&index),
    )
    .unwrap();
    assert_ne!(info.status, "sparse_identity_candidates");
    assert!(!ordinary.sql.contains("candidate"));
    let (q, info) = compile_with_pinned_search_index(
        sql,
        &scopes("cold"),
        &access(),
        &Requirements::none(),
        Some(&index),
    )
    .unwrap();
    assert_eq!(info.status, "sparse_identity_candidates");
    assert_eq!(q.sql.matches("scope_from").count(), 2, "{}", q.sql);
    assert_eq!(q.sql.matches("host_group = 'dmz'").count(), 2);
    assert!(q.sql.contains("UNION ALL"));
    assert!(q.sql.contains("__soc_path NOT IN"));
    assert!(q.sql.contains("__soc_generation <>"));
    assert!(q.sql.contains("event_id IN"));
    assert!(q.sql.contains("message LIKE '%target%'"));
    assert_eq!(info.excluded_files, 1);
    let (_, hot) = compile_with_pinned_search_index(
        sql,
        &scopes("hot"),
        &access(),
        &Requirements::none(),
        Some(&index),
    )
    .unwrap();
    assert_ne!(hot.status, "sparse_identity_candidates");
}
#[test]
fn identity_binding_rejects_other_table_fields_guard_and_snapshot() {
    for update in [
        |b: &mut Binding| b.table_uuid = "44685581-ee52-47a9-bb21-d8be03ddd948".into(),
        |b: &mut Binding| b.column_field_id = 11,
        |b: &mut Binding| b.guard = "other".into(),
    ] {
        assert!(base().with_identities(&sidecar(update, 42)).is_err());
    }
    assert!(base().with_identities(&sidecar(|_| {}, 43)).is_err());
}
#[test]
fn denied_guard_or_nonnecessary_pattern_falls_back_without_leaking_candidates() {
    let index = base().with_identities(&sidecar(|_| {}, 42)).unwrap();
    for sql in [
        "SELECT message FROM logs WHERE wc_match(message,'*target*') OR host_group='dmz'",
        "SELECT message FROM logs WHERE NOT wc_match(message,'*target*')",
    ] {
        let (q, info) = compile_with_pinned_search_index(
            sql,
            &scopes("cold"),
            &access(),
            &Requirements::none(),
            Some(&index),
        )
        .unwrap();
        assert_ne!(info.status, "sparse_identity_candidates");
        assert!(!q.sql.contains("candidate"));
    }
    let mut a = access();
    a.allowed.retain(|c| c != "event_id");
    let (_, info) = compile_with_pinned_search_index(
        "SELECT message FROM logs WHERE wc_match(message,'*target*')",
        &scopes("cold"),
        &a,
        &Requirements::none(),
        Some(&index),
    )
    .unwrap();
    assert_ne!(info.status, "sparse_identity_candidates");
}

#[test]
fn native_like_uses_sparse_identities_only_for_necessary_positive_predicates() {
    let index = base().with_identities(&sidecar(|_| {}, 42)).unwrap();
    for (condition, expected) in [
        ("message LIKE '%target%'", true),
        ("message LIKE '%target%' AND host_group='dmz'", true),
        ("message LIKE '%target%' OR host_group='dmz'", false),
        ("message NOT LIKE '%target%'", false),
    ] {
        let (_, opt) = compile_with_pinned_search_index(
            &format!("SELECT event_id FROM logs WHERE {condition}"),
            &scopes("cold"),
            &access(),
            &Requirements::none(),
            Some(&index),
        )
        .unwrap();
        assert_eq!(
            opt.status == "sparse_identity_candidates",
            expected,
            "{condition}"
        );
    }
}
