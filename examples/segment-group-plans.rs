// SPDX-License-Identifier: Apache-2.0
//! Native complete-result qualification for bounded segmented group selection.
#[path = "../tests/support/segment_groups.rs"]
mod fixture;
use sqlguard::{
    Requirements, RowField, RowRequirement, Scope, compile_with_pinned_search_index,
    compile_with_search_index,
};
fn main() {
    let mut plans = Vec::new();
    for (files, hits, groups, offset_mode, quoted_paths) in [
        (32, 32, 2, "same", false),
        (64, 64, 2, "same", false),
        (130, 130, 2, "same", false),
        (130, 2, 2, "same", false),
        (32, 32, 5, "same", false),
        (32, 32, 2, "mixed", false),
        (32, 32, 2, "distinct", false),
        (32, 32, 2, "mixed", true),
    ] {
        let index = if offset_mode == "same" {
            fixture::inventory(files, hits, groups)
        } else {
            fixture::inventory_with_layout(
                files,
                hits,
                groups,
                |file| {
                    if offset_mode == "mixed" {
                        (file % 3) as i64 * 7
                    } else {
                        file as i64 * 3
                    }
                },
                quoted_paths,
            )
        };
        for team in ["dmz", "data"] {
            for tier in ["all", "cold"] {
                for restricted in [false, true] {
                    let scopes = ["hot", "cold"]
                        .into_iter()
                        .filter(|v| tier == "all" || *v == tier)
                        .map(|v| Scope {
                            host_group: team.into(),
                            tier: v.into(),
                        })
                        .collect::<Vec<_>>();
                    let mut req = Requirements::none();
                    if restricted {
                        req.rows.push(RowRequirement::Equal {
                            field: RowField::Owner,
                            value: "alice".into(),
                        });
                    }
                    for (oracle, predicate) in [
                        (
                            "either",
                            "wc_match(message,'*powershell*') OR wc_regex(message,'cmd[.]exe')",
                        ),
                        (
                            "both",
                            "wc_match(message,'*powershell*') AND wc_regex(message,'cmd[.]exe')",
                        ),
                        ("opaque", "wc_match(message,'*powershell*') OR host='web'"),
                        (
                            "owner",
                            "wc_match(message,'*powershell*') AND owner='alice'",
                        ),
                        (
                            "absent",
                            "wc_match(message,'*absent*') OR wc_regex(message,'missing')",
                        ),
                        (
                            "broad",
                            "wc_match(message,'*') OR wc_regex(message,'cmd[.]exe')",
                        ),
                    ] {
                        let sql = format!("SELECT host FROM logs WHERE {predicate} ORDER BY host");
                        let (baseline, _) = compile_with_search_index(
                            &sql,
                            &scopes,
                            &fixture::access(),
                            &req,
                            None,
                        )
                        .unwrap();
                        let (candidate, info) = compile_with_pinned_search_index(
                            &sql,
                            &scopes,
                            &fixture::access(),
                            &req,
                            Some(&index),
                        )
                        .unwrap();
                        plans.push(serde_json::json!({"files":files,"hits":hits,"groups":groups,"offset_mode":offset_mode,"quoted_paths":quoted_paths,"duplicates":offset_mode!="same","team":team,"tier":tier,"restricted":restricted,"oracle":oracle,"baseline":baseline.sql,"candidate":candidate.sql,"optimization":info}));
                    }
                }
            }
        }
    }
    println!("{}", serde_json::to_string(&plans).unwrap());
}
