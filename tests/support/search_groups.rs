// SPDX-License-Identifier: Apache-2.0
use libwildcard::core::View;
use libwildcard::puffin::{
    IndexInfo,
    ngram::NgramIndexBuilder,
    rowgroup::{Binding, DataFile, Group, GroupIndex, GuardType},
    write_index,
};
use sqlguard::{ColumnAccess, SearchIndex};
pub const GENERATION: &str = "44685581-ee52-47a9-bb21-d8be03ddd947";
pub fn index() -> SearchIndex {
    index_with(10, Some((200, 299)), "s3://warehouse/a.parquet").unwrap()
}
pub fn index_with(
    field_id: i32,
    bounds: Option<(i64, i64)>,
    path: &str,
) -> Result<SearchIndex, sqlguard::Error> {
    index_variant(field_id, bounds, path, |_| {}, 42)
}
pub fn index_variant(
    field_id: i32,
    bounds: Option<(i64, i64)>,
    path: &str,
    update: impl FnOnce(&mut Binding),
    snapshot: i64,
) -> Result<SearchIndex, sqlguard::Error> {
    let mut files = NgramIndexBuilder::new(&View::ALL, 8192);
    let f = files.add_file(path);
    files.add_value(f, b"powershell");
    files.add_value(f, b"ordinary");
    let mut groups = NgramIndexBuilder::new(&View::ALL, 8192);
    for (i, value) in [b"ordinary".as_slice(), b"powershell".as_slice()]
        .iter()
        .enumerate()
    {
        let g = groups.add_file(&i.to_string());
        groups.add_value(g, value);
    }
    let mut binding = Binding {
        table_uuid: GENERATION.into(),
        column: "message".into(),
        guard: "ts".into(),
        column_field_id: field_id,
        guard_field_id: 1,
        guard_type: GuardType::TimestampUsUtc,
    };
    update(&mut binding);
    let grouped = GroupIndex::new(
        binding,
        vec![DataFile {
            path: path.into(),
            groups: 2,
        }],
        vec![
            Group {
                file: 0,
                ordinal: 0,
                bounds: Some((100, 199)),
            },
            Group {
                file: 0,
                ordinal: 1,
                bounds,
            },
        ],
        groups.finish(),
        8192,
    )
    .unwrap()
    .write(snapshot, 1)
    .unwrap();
    let bytes = write_index(
        &files.finish(),
        &IndexInfo {
            column: "message".into(),
            field_id: 10,
            snapshot_id: 42,
            sequence_number: 1,
            max_value_bytes: 8192,
        },
    )
    .unwrap();
    SearchIndex::from_puffin(&bytes, GENERATION)
        .unwrap()
        .with_groups(&grouped)
}
pub fn access() -> ColumnAccess {
    let cols = ["message", "host", "host_group", "tier", "ts", "owner"]
        .map(str::to_owned)
        .to_vec();
    ColumnAccess {
        allowed: cols.clone(),
        available: cols,
    }
}

/// Overlapping selected groups in one file, and a selected whole-file fallback
/// in another. The native fixture supplies true hits for both physical paths.
pub fn mixed_index() -> SearchIndex {
    let base = index();
    let binding = base.group_binding().unwrap().clone();
    let mut grams = NgramIndexBuilder::new(&View::ALL, 8192);
    for (i, value) in [
        b"ordinary".as_slice(),
        b"powershell",
        b"powershell",
        b"powershell",
    ]
    .iter()
    .enumerate()
    {
        let id = grams.add_file(&i.to_string());
        grams.add_value(id, value);
    }
    let groups = GroupIndex::new(
        binding,
        vec![
            DataFile {
                path: "s3://warehouse/a.parquet".into(),
                groups: 3,
            },
            DataFile {
                path: "s3://warehouse/new.parquet".into(),
                groups: 1,
            },
        ],
        vec![
            Group {
                file: 0,
                ordinal: 0,
                bounds: Some((100, 199)),
            },
            Group {
                file: 0,
                ordinal: 1,
                bounds: Some((200, 225)),
            },
            Group {
                file: 0,
                ordinal: 2,
                bounds: Some((215, 240)),
            },
            Group {
                file: 1,
                ordinal: 0,
                bounds: None,
            },
        ],
        grams.finish(),
        8192,
    )
    .unwrap()
    .write(42, 1)
    .unwrap();
    base.with_groups(&groups).unwrap()
}

pub fn over_budget_index() -> SearchIndex {
    let base = index();
    let mut grams = NgramIndexBuilder::new(&View::ALL, 8192);
    let mut files = Vec::new();
    let mut groups = Vec::new();
    for id in 0..32 {
        let gram = grams.add_file(&id.to_string());
        grams.add_value(gram, b"powershell");
        files.push(DataFile {
            path: format!("s3://warehouse/budget-{id}.parquet"),
            groups: 1,
        });
        groups.push(Group {
            file: id,
            ordinal: 0,
            bounds: Some((200, 299)),
        });
    }
    let index = GroupIndex::new(
        base.group_binding().unwrap().clone(),
        files,
        groups,
        grams.finish(),
        8192,
    )
    .unwrap()
    .write(42, 1)
    .unwrap();
    base.with_groups(&index).unwrap()
}

/// Identity columns are unavailable in group qualifications; the complete
/// segments still carry all three sidecars required by their inventory contract.
pub fn segmented_index() -> SearchIndex {
    use libwildcard::puffin::identity;
    let mut segments = Vec::new();
    for (path, bounds) in [
        ("s3://warehouse/a.parquet", Some((200, 299))),
        ("s3://warehouse/new.parquet", None),
    ] {
        let mut ids = identity::Builder::new(
            identity::Binding {
                table_uuid: GENERATION.into(),
                column: "message".into(),
                guard: "event_id".into(),
                column_field_id: 10,
                guard_field_id: 2,
            },
            &View::ALL,
            8192,
        )
        .unwrap();
        ids.start_file(path).unwrap();
        ids.add_value(Some(b"powershell"), None).unwrap();
        ids.add_value(Some(b"ordinary"), None).unwrap();
        segments.push(
            index_with(10, bounds, path)
                .unwrap()
                .with_identities(&ids.finish().write(42, 1).unwrap())
                .unwrap(),
        );
    }
    SearchIndex::from_segments(segments).unwrap()
}

/// Three independent groups let qualifications distinguish a useful OR from
/// shuffled bounds that intersect every group. Raw values are unchanged.
pub fn geometry_index(bounds: [Option<(i64, i64)>; 3]) -> SearchIndex {
    let base = index();
    let path = "s3://warehouse/a.parquet";
    let mut files = NgramIndexBuilder::new(&View::ALL, 8192);
    let f = files.add_file(path);
    let mut grams = NgramIndexBuilder::new(&View::ALL, 8192);
    let mut groups = Vec::new();
    for (i, value) in [b"ordinary".as_slice(), b"powershell", b"noise"]
        .iter()
        .enumerate()
    {
        files.add_value(f, value);
        let g = grams.add_file(&i.to_string());
        grams.add_value(g, value);
        groups.push(Group {
            file: 0,
            ordinal: i as u32,
            bounds: bounds[i],
        });
    }
    let grouped = GroupIndex::new(
        base.group_binding().unwrap().clone(),
        vec![DataFile {
            path: path.into(),
            groups: 3,
        }],
        groups,
        grams.finish(),
        8192,
    )
    .unwrap()
    .write(42, 1)
    .unwrap();
    let bytes = write_index(
        &files.finish(),
        &IndexInfo {
            column: "message".into(),
            field_id: 10,
            snapshot_id: 42,
            sequence_number: 1,
            max_value_bytes: 8192,
        },
    )
    .unwrap();
    SearchIndex::from_puffin(&bytes, GENERATION)
        .unwrap()
        .with_groups(&grouped)
        .unwrap()
}
