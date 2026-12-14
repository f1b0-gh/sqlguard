// SPDX-License-Identifier: Apache-2.0
use libwildcard::core::View;
use libwildcard::puffin::{IndexInfo, identity, ngram::NgramIndexBuilder, rowgroup, write_index};
use sqlguard::SearchIndex;
pub const GENERATION: &str = "44685581-ee52-47a9-bb21-d8be03ddd947";

/// Complete <=16-file segments; every file has a negative group followed by
/// separated positive groups. Missing identity values force conservative fallback.
pub fn inventory(files: usize, hits: usize, selected_groups: usize) -> SearchIndex {
    inventory_with_offset(files, hits, selected_groups, |_| 0)
}

pub fn inventory_with_offset(
    files: usize,
    hits: usize,
    selected_groups: usize,
    offset: impl Fn(usize) -> i64,
) -> SearchIndex {
    inventory_with_layout(files, hits, selected_groups, offset, false)
}

pub fn inventory_with_layout(
    files: usize,
    hits: usize,
    selected_groups: usize,
    offset: impl Fn(usize) -> i64,
    quoted_paths: bool,
) -> SearchIndex {
    let mut segments = Vec::new();
    for start in (0..files).step_by(16) {
        let mut file_grams = NgramIndexBuilder::new(&View::ALL, 8192);
        let mut group_grams = NgramIndexBuilder::new(&View::ALL, 8192);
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
        let mut gf = Vec::new();
        let mut groups = Vec::new();
        for file in start..(start + 16).min(files) {
            let path = if quoted_paths {
                format!(r"s3://warehouse/scale-{file:03}-é'\.parquet")
            } else {
                format!("s3://warehouse/scale-{file:03}.parquet")
            };
            let f = file_grams.add_file(&path);
            ids.start_file(&path).unwrap();
            gf.push(rowgroup::DataFile {
                path,
                groups: (selected_groups + 1) as u32,
            });
            for ordinal in 0..=selected_groups {
                let value: &[u8] = if file >= hits || ordinal == 0 {
                    b"ordinary".as_slice()
                } else if ordinal % 2 == 1 {
                    b"powershell"
                } else {
                    b"cmd.exe"
                };
                file_grams.add_value(f, value);
                ids.add_value(Some(value), None).unwrap();
                let g = group_grams.add_file(&groups.len().to_string());
                group_grams.add_value(g, value);
                let lo = 100 + ordinal as i64 * 200 + offset(file);
                groups.push(rowgroup::Group {
                    file: (file - start) as u32,
                    ordinal: ordinal as u32,
                    bounds: Some((lo, lo + 99)),
                });
            }
        }
        let grouped = rowgroup::GroupIndex::new(
            rowgroup::Binding {
                table_uuid: GENERATION.into(),
                column: "message".into(),
                guard: "ts".into(),
                column_field_id: 10,
                guard_field_id: 1,
                guard_type: rowgroup::GuardType::TimestampUsUtc,
            },
            gf,
            groups,
            group_grams.finish(),
            8192,
        )
        .unwrap();
        let files = write_index(
            &file_grams.finish(),
            &IndexInfo {
                column: "message".into(),
                field_id: 10,
                snapshot_id: 42,
                sequence_number: 1,
                max_value_bytes: 8192,
            },
        )
        .unwrap();
        segments.push(
            SearchIndex::from_puffin(&files, GENERATION)
                .unwrap()
                .with_groups(&grouped.write(42, 1).unwrap())
                .unwrap()
                .with_identities(&ids.finish().write(42, 1).unwrap())
                .unwrap(),
        );
    }
    SearchIndex::from_segments(segments).unwrap()
}

pub fn access() -> sqlguard::ColumnAccess {
    let fields = ["message", "host", "host_group", "tier", "ts", "owner"]
        .map(str::to_owned)
        .to_vec();
    sqlguard::ColumnAccess {
        allowed: fields.clone(),
        available: fields,
    }
}
