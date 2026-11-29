// SPDX-License-Identifier: Apache-2.0
//! Native qualification only; exact predicates and physical proof inventories.
#[path = "../tests/support/search_groups.rs"]
mod fixture;
use sqlguard::{
    Requirements, RowField, RowRequirement, Scope, SearchIndex, compile_with_pinned_search_index,
    compile_with_search_index,
};
fn main() {
    let mut cases = Vec::new();
    let mut emit = |sql: &str,
                    oracle: &str,
                    host: &str,
                    tier: &str,
                    restricted: bool,
                    index: &SearchIndex,
                    inventory: &str| {
        let scopes = ["hot", "cold"]
            .into_iter()
            .filter(|value| tier == "all" || tier == *value)
            .map(|tier| Scope {
                host_group: host.into(),
                tier: tier.into(),
            })
            .collect::<Vec<_>>();
        let mut requirements = Requirements::none();
        if restricted {
            requirements.rows.push(RowRequirement::Equal {
                field: RowField::Owner,
                value: "alice".into(),
            });
        }
        let (base, _) =
            compile_with_search_index(sql, &scopes, &fixture::access(), &requirements, None)
                .unwrap();
        let (pruned, info) = compile_with_pinned_search_index(
            sql,
            &scopes,
            &fixture::access(),
            &requirements,
            Some(index),
        )
        .unwrap();
        cases.push(serde_json::json!({"host":host,"tier":tier,"restricted":restricted,"input":sql,"baseline":base.sql,"pruned":pruned.sql,"optimization":info,"oracle":oracle,"inventory":inventory}));
    };
    let queries = [
        (
            "SELECT message, ts, host FROM logs WHERE wc_match(message,'*powershell*') ORDER BY ts, host",
            "powershell_projection",
        ),
        (
            "SELECT count(*) AS n FROM logs WHERE wc_regex(message,'powershell')",
            "",
        ),
        (
            "SELECT owner, count(*) AS n FROM logs WHERE wc_like(message,'%powershell%') GROUP BY owner ORDER BY owner",
            "",
        ),
        (
            "SELECT host FROM logs WHERE wc_match(message,'*powershell*') OR host='one' ORDER BY host",
            "",
        ),
        (
            "SELECT host FROM logs WHERE NOT wc_match(message,'*powershell*') ORDER BY host",
            "",
        ),
        (
            "SELECT host FROM logs WHERE wc_match(message,'*') ORDER BY host",
            "",
        ),
        (
            "SELECT host FROM logs WHERE wc_match(message,'*absent*') ORDER BY host",
            "",
        ),
        (
            "SELECT l.host FROM logs l WHERE wc_match(l.message,'*PowerShell*','lower') ORDER BY l.host",
            "",
        ),
        (
            "SELECT host FROM logs WHERE wc_match(message,'*powershell*') OR wc_regex(message,'ordinary') ORDER BY host",
            "either",
        ),
        (
            "SELECT host FROM logs WHERE wc_match(message,'*powershell*') AND wc_regex(message,'ordinary') ORDER BY host",
            "both",
        ),
        (
            "SELECT host FROM logs WHERE (wc_match(message,'*powershell*') OR host='one') AND wc_regex(message,'ordinary') ORDER BY host",
            "opaque_and",
        ),
        (
            "SELECT host FROM logs WHERE wc_match(message,'*absent*') OR wc_regex(message,'powershell') ORDER BY host",
            "absent_or_power",
        ),
        (
            "SELECT host FROM logs WHERE wc_match(message,'*') OR wc_regex(message,'ordinary') ORDER BY host",
            "broad",
        ),
        (
            "SELECT host FROM logs WHERE wc_match(message,'*powershell*') OR message IS NULL ORDER BY host",
            "null_or_power",
        ),
        (
            "SELECT host FROM logs WHERE (wc_match(message,'*powershell*') AND owner='alice') OR (wc_regex(message,'ordinary') AND owner='bob') ORDER BY host",
            "split_owner",
        ),
        (
            "SELECT message, ts, host FROM logs WHERE message LIKE '%powershell%' ORDER BY ts, host",
            "powershell_projection",
        ),
        (
            "SELECT host FROM logs WHERE wc_match(message,'*absent*') OR message LIKE '%powershell%' ORDER BY host",
            "absent_or_power",
        ),
    ];
    for (inventory, index) in [
        ("legacy", fixture::index()),
        ("segmented", fixture::segmented_index()),
        ("overlap", fixture::geometry_index([Some((100, 399)); 3])),
    ] {
        for host in ["dmz", "data"] {
            for tier in ["all", "hot", "cold"] {
                for restricted in [false, true] {
                    for (sql, oracle) in queries {
                        emit(sql, oracle, host, tier, restricted, &index, inventory);
                    }
                }
            }
        }
    }
    for index in [
        fixture::over_budget_index(),
        fixture::mixed_index(),
        fixture::index_with(
            10,
            Some((200, 299)),
            "s3://warehouse/quote'and\\slash.parquet",
        )
        .unwrap(),
    ] {
        for (sql, oracle) in &queries[..2] {
            emit(sql, oracle, "dmz", "all", false, &index, "fallback");
        }
    }
    println!("{}", serde_json::to_string(&cases).unwrap());
}
