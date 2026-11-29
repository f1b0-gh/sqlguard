// SPDX-License-Identifier: Apache-2.0
//! Actual scoped compiler plans for an independent native result harness.
use libwildcard::core::View;
use libwildcard::puffin::{
    IndexInfo,
    identity::{Binding, Builder},
    ngram::NgramIndexBuilder,
    write_index,
};
use sqlguard::{
    ColumnAccess, Requirements, RowField, RowRequirement, Scope, SearchIndex,
    compile_with_pinned_search_index, compile_with_search_index,
};
const UUID: &str = "44685581-ee52-47a9-bb21-d8be03ddd947";
fn main() {
    let mut rows = serde_json::json!([
        [
            "shared",
            210,
            "target",
            "dmz",
            "alice",
            "cold",
            "a.parquet",
            UUID
        ],
        [
            "shared",
            220,
            "target",
            "dmz",
            "alice",
            "cold",
            "a.parquet",
            UUID
        ],
        [
            "quoted'\\\u{0000}é",
            230,
            "target",
            "dmz",
            "alice",
            "cold",
            "a.parquet",
            UUID
        ],
        [
            "other-team",
            240,
            "target",
            "data",
            "bob",
            "cold",
            "a.parquet",
            UUID
        ],
        [
            "negative",
            250,
            "ordinary",
            "dmz",
            "alice",
            "cold",
            "negative.parquet",
            UUID
        ],
        [
            "shared",
            260,
            "target",
            "dmz",
            "alice",
            "cold",
            "unknown.parquet",
            UUID
        ],
        [
            "new-generation",
            270,
            "target",
            "dmz",
            "alice",
            "cold",
            "a.parquet",
            "other-generation"
        ],
        ["hot", 280, "target", "dmz", "alice", "hot", "", UUID],
        [
            "unindexed",
            290,
            "target",
            "data",
            "alice",
            "cold",
            "unknown.parquet",
            UUID
        ]
    ]);

    let mut paths = vec!["a.parquet".to_owned(), "negative.parquet".to_owned()];
    for i in 0..302 {
        let path = if i == 0 {
            "extra-quoted'\\file.parquet".to_owned()
        } else {
            format!("extra-{i}.parquet")
        };
        paths.push(path.clone());
        rows.as_array_mut().unwrap().push(serde_json::json!([
            format!("extra-{i}"),
            210 + i % 100,
            if i % 2 == 0 { "target" } else { "ordinary" },
            if i % 3 == 0 { "data" } else { "dmz" },
            if i % 5 == 0 { "bob" } else { "alice" },
            "cold",
            path,
            UUID
        ]));
    }
    let mut segments = vec![];
    for (segment, names) in paths.chunks(16).enumerate() {
        let mut b = Builder::new(
            Binding {
                table_uuid: UUID.into(),
                column: "message".into(),
                column_field_id: 10,
                guard: "event_id".into(),
                guard_field_id: 2,
            },
            &View::ALL,
            8192,
        )
        .unwrap();
        let mut files = NgramIndexBuilder::new(&View::ALL, 8192);
        let mut grams = NgramIndexBuilder::new(&View::ALL, 8192);
        let mut gf = vec![];
        let mut gs = vec![];
        for (i, name) in names.iter().enumerate() {
            let path = format!("s3://warehouse/{name}");
            b.start_file(&path).unwrap();
            let f = files.add_file(&path);
            let g = grams.add_file(&i.to_string());
            gf.push(libwildcard::puffin::rowgroup::DataFile { path, groups: 1 });
            gs.push(libwildcard::puffin::rowgroup::Group {
                file: i as u32,
                ordinal: 0,
                bounds: Some((0, 1000)),
            });
            for row in rows.as_array().unwrap() {
                if row[6] == *name && row[7] == UUID {
                    let value = row[2].as_str().unwrap().as_bytes();
                    b.add_value(Some(value), row[0].as_str()).unwrap();
                    files.add_value(f, value);
                    grams.add_value(g, value);
                }
            }
        }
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
        let groups = libwildcard::puffin::rowgroup::GroupIndex::new(
            libwildcard::puffin::rowgroup::Binding {
                table_uuid: UUID.into(),
                column: "message".into(),
                column_field_id: 10,
                guard: "ts".into(),
                guard_field_id: 1,
                guard_type: libwildcard::puffin::rowgroup::GuardType::TimestampUsUtc,
            },
            gf,
            gs,
            grams.finish(),
            8192,
        )
        .unwrap()
        .write(42, 1)
        .unwrap();
        let identities = b.finish().write(42, 1).unwrap();
        if segment < 2
            && let Ok(folder) = std::env::var("WC_SEGMENT_FIXTURE")
        {
            let folder = std::path::Path::new(&folder);
            std::fs::create_dir_all(folder).unwrap();
            for (kind, data) in [
                ("files", &bytes),
                ("groups", &groups),
                ("identities", &identities),
            ] {
                std::fs::write(folder.join(format!("{segment}-{kind}.puffin")), data).unwrap();
            }
        }
        segments.push(
            SearchIndex::from_puffin(&bytes, UUID)
                .unwrap()
                .with_groups(&groups)
                .unwrap()
                .with_identities(&identities)
                .unwrap(),
        );
    }
    let index = SearchIndex::from_segments(segments).unwrap();
    let names = ["event_id", "ts", "message", "host_group", "owner", "tier"]
        .map(String::from)
        .to_vec();
    let access = ColumnAccess {
        available: names.clone(),
        allowed: names,
    };
    let mut plans = vec![];
    for group in ["dmz", "data"] {
        for tier in ["all", "hot", "cold"] {
            for restricted in [false, true] {
                let scopes = ["hot", "cold"]
                    .into_iter()
                    .filter(|t| tier == "all" || *t == tier)
                    .map(|t| Scope {
                        host_group: group.into(),
                        tier: t.into(),
                    })
                    .collect::<Vec<_>>();
                let mut req = Requirements::none();
                if restricted {
                    req.rows.push(RowRequirement::Equal {
                        field: RowField::Owner,
                        value: "alice".into(),
                    });
                }
                for sql in [
                    "SELECT event_id FROM logs WHERE wc_match(message,'*target*') ORDER BY event_id",
                    "SELECT count(*) AS n FROM logs WHERE wc_regex(message,'target')",
                    "SELECT owner,count(*) AS n FROM logs WHERE wc_like(message,'%target%') GROUP BY owner ORDER BY owner",
                    "SELECT event_id FROM logs WHERE wc_match(message,'*target*') OR owner='alice' ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE NOT wc_match(message,'*target*') ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE wc_match(message,'*') ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE wc_match(message,'*absent*') ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE wc_match(message,'*TARGET*','lower') ORDER BY event_id",
                    "SELECT a.event_id,b.event_id AS other FROM logs a JOIN logs b ON a.event_id=b.event_id WHERE wc_match(a.message,'*target*') ORDER BY a.event_id,b.event_id",
                ] {
                    let (base, _) =
                        compile_with_search_index(sql, &scopes, &access, &req, None).unwrap();
                    let (pruned, info) =
                        compile_with_pinned_search_index(sql, &scopes, &access, &req, Some(&index))
                            .unwrap();
                    plans.push(serde_json::json!({"group":group,"tier":tier,"restricted":restricted,"input":sql,"baseline":base.sql,"pruned":pruned.sql,"optimization":info}));
                }
            }
        }
    }
    println!("{}", serde_json::json!({"rows":rows,"plans":plans}));
}
