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
            "nullable",
            281,
            null,
            "dmz",
            "alice",
            "cold",
            "null.parquet",
            UUID
        ],
        [
            "long",
            282,
            format!("{}target", "x".repeat(8193)),
            "dmz",
            "alice",
            "cold",
            "long.parquet",
            UUID
        ],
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
    // Raw evidence includes Windows separators, Unicode, quotes, NUL and
    // percent/underscore bytes. No normalization is applied to stored messages.
    for (id, message) in [
        ("windows", r"C:\Windows\System32\cmd.exe"),
        ("unicode", "préfixe éxécuter"),
        ("quote", "user's command"),
        ("percent", "100% payload"),
        ("underscore", "abc_xyz"),
        ("nul-message", "prefix\u{0000}target"),
        ("empty-message", ""),
        ("one-character", "é"),
        ("ipv6", "https://[2001:db8::1]/target"),
    ] {
        rows.as_array_mut().unwrap().push(serde_json::json!([
            id,
            300,
            message,
            "dmz",
            "alice",
            "cold",
            "a.parquet",
            UUID
        ]));
    }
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
    for name in [
        "a.parquet",
        "negative.parquet",
        "null.parquet",
        "long.parquet",
    ] {
        let path = format!("s3://warehouse/{name}");
        b.start_file(&path).unwrap();
        let f = files.add_file(&path);
        for row in rows.as_array().unwrap() {
            if row[6] == name && row[7] == UUID {
                let value = row[2].as_str().map(str::as_bytes);
                b.add_value(value, row[0].as_str()).unwrap();
                if let Some(value) = value {
                    files.add_value(f, value);
                } else {
                    files.add_null(f);
                }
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
    let index = SearchIndex::from_puffin(&bytes, UUID)
        .unwrap()
        .with_identities(&b.finish().write(42, 1).unwrap())
        .unwrap();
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
                    "SELECT event_id FROM logs WHERE message LIKE '%target%' ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE message LIKE '%Windows%System32%' ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE message LIKE '%éxécuter%' ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE message LIKE 'user''s%' ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE message LIKE '%100%%' ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE message LIKE 'abc_xyz' ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE message LIKE '_' ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE message LIKE '' ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE message LIKE '%[2001:db8::1]%' ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE wc_match(message,'*absent*') OR message LIKE '%target%' ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE message LIKE '%target%' OR owner='alice' ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE message NOT LIKE '%target%' ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE wc_match(message,'*target*') ORDER BY event_id",
                    "SELECT count(*) AS n FROM logs WHERE wc_regex(message,'target')",
                    "SELECT owner,count(*) AS n FROM logs WHERE wc_like(message,'%target%') GROUP BY owner ORDER BY owner",
                    "SELECT event_id FROM logs WHERE wc_match(message,'*target*') OR owner='alice' ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE NOT wc_match(message,'*target*') ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE wc_match(message,'*') ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE wc_match(message,'*absent*') ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE wc_match(message,'*TARGET*','lower') ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE wc_match(message,'*target*') OR wc_regex(message,'absent') ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE wc_match(message,'*target*') OR wc_regex(message,'ordinary') ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE (wc_match(message,'*target*') AND owner='alice') OR (wc_regex(message,'ordinary') AND owner='bob') ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE wc_match(message,'*target*') OR message IS NULL ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE NOT (wc_match(message,'*target*') OR wc_regex(message,'ordinary')) ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE wc_match(message,'*TARGET*','lower') OR wc_regex(message,'absent') ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE wc_match(message,'*') OR wc_regex(message,'absent') ORDER BY event_id",
                    "SELECT event_id FROM logs WHERE wc_match(message,'*absent*') OR wc_regex(message,'missing') ORDER BY event_id",
                    "SELECT a.event_id,b.event_id AS other FROM logs a JOIN logs b ON a.event_id=b.event_id WHERE wc_match(a.message,'*target*') ORDER BY a.event_id,b.event_id",
                ] {
                    let (base, _) =
                        compile_with_search_index(sql, &scopes, &access, &req, None).unwrap();
                    let (file_pruned, _) =
                        compile_with_search_index(sql, &scopes, &access, &req, Some(&index))
                            .unwrap();
                    let (pruned, info) =
                        compile_with_pinned_search_index(sql, &scopes, &access, &req, Some(&index))
                            .unwrap();
                    plans.push(serde_json::json!({"group":group,"tier":tier,"restricted":restricted,"input":sql,"baseline":base.sql,"file_pruned":file_pruned.sql,"pruned":pruned.sql,"optimization":info}));
                }
            }
        }
    }
    println!("{}", serde_json::json!({"rows":rows,"plans":plans}));
}
