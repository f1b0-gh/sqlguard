// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "wildcard-search")]
use libwildcard::core::{
    View,
    verify::{Kind, Matcher},
};
use libwildcard::puffin::{IndexInfo, ngram::NgramIndexBuilder, write_index};
use sqlguard::{ColumnAccess, Requirements, Scope, SearchIndex, compile_with_search_index};

enum Expr {
    Leaf(usize),
    And(Box<Self>, Box<Self>),
    Or(Box<Self>, Box<Self>),
    Not(Box<Self>),
}
const LEAVES: [&str; 6] = [
    "wc_match(message, '*powershell*')",
    "wc_regex(message, 'rundll[.]exe')",
    "wc_like(message, '%event%')",
    "host = 'web'",
    "message IS NULL",
    "message LIKE '%event%'",
];
impl Expr {
    fn sql(&self) -> String {
        match self {
            Self::Leaf(i) => LEAVES[*i].into(),
            Self::And(a, b) => format!("({} AND {})", a.sql(), b.sql()),
            Self::Or(a, b) => format!("({} OR {})", a.sql(), b.sql()),
            Self::Not(a) => format!("NOT ({})", a.sql()),
        }
    }
    fn eval(&self, value: Option<&[u8]>, host: &str, matchers: &[Matcher]) -> Option<bool> {
        match self {
            Self::Leaf(3) => Some(host == "web"),
            Self::Leaf(4) => Some(value.is_none()),
            Self::Leaf(5) => value.map(|v| matchers[2].is_match(v)),
            Self::Leaf(i) => value.map(|v| matchers[*i].is_match(v)),
            Self::Not(a) => a.eval(value, host, matchers).map(|v| !v),
            Self::And(a, b) => match (a.eval(value, host, matchers), b.eval(value, host, matchers))
            {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            },
            Self::Or(a, b) => {
                match (a.eval(value, host, matchers), b.eval(value, host, matchers)) {
                    (Some(true), _) | (_, Some(true)) => Some(true),
                    (Some(false), Some(false)) => Some(false),
                    _ => None,
                }
            }
        }
    }
}
fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}
fn tree(seed: &mut u64, depth: usize) -> Expr {
    let choice = next(seed) % 4;
    if depth == 0 || choice == 0 {
        return Expr::Leaf((next(seed) % LEAVES.len() as u64) as usize);
    }
    let a = Box::new(tree(seed, depth - 1));
    match choice {
        1 => Expr::Not(a),
        2 => Expr::And(a, Box::new(tree(seed, depth - 1))),
        _ => Expr::Or(a, Box::new(tree(seed, depth - 1))),
    }
}

#[test]
fn boolean_file_plans_preserve_every_true_row_including_sql_null_logic() {
    let long = format!("{}powershell", "x".repeat(8193)).into_bytes();
    // Two distinct matching values in the same file exercise cross-row gram
    // unions: a file proof must not assume both predicates describe one row.
    let rows: Vec<Vec<Option<&[u8]>>> = vec![
        vec![Some(b"powershell"), Some(b"rundll.exe"), None],
        vec![Some(b"ordinary event"), Some(b"")],
        vec![Some(&long)],
        vec![None],
    ];
    let mut builder = NgramIndexBuilder::new(&View::ALL, 8192);
    let paths = (0..rows.len())
        .map(|i| format!("s3://warehouse/boolean-{i}.parquet"))
        .collect::<Vec<_>>();
    for (path, values) in paths.iter().zip(&rows) {
        let f = builder.add_file(path);
        for value in values {
            match value {
                Some(v) => builder.add_value(f, v),
                None => builder.add_null(f),
            }
        }
    }
    let bytes = write_index(
        &builder.finish(),
        &IndexInfo {
            column: "message".into(),
            field_id: 10,
            snapshot_id: 42,
            sequence_number: 1,
            max_value_bytes: 8192,
        },
    )
    .unwrap();
    let index = SearchIndex::from_puffin(&bytes, "boolean-fixture").unwrap();
    let fields = ["message", "host", "host_group", "tier", "ts"]
        .map(str::to_owned)
        .to_vec();
    let access = ColumnAccess {
        available: fields.clone(),
        allowed: fields,
    };
    let scopes = [Scope {
        host_group: "dmz".into(),
        tier: "cold".into(),
    }];
    let matchers = [
        (Kind::Wildcard, "*powershell*"),
        (
            Kind::Regex {
                case_insensitive: false,
            },
            "rundll[.]exe",
        ),
        (Kind::Like, "%event%"),
    ]
    .map(|(kind, pattern)| Matcher::new(kind, pattern, View::Raw).unwrap());
    for original_seed in [1, 42, 1234] {
        let mut seed = original_seed;
        for iteration in 0..128 {
            let expression = tree(&mut seed, 4);
            let sql = format!("SELECT message FROM logs WHERE {}", expression.sql());
            let (compiled, _) = compile_with_search_index(
                &sql,
                &scopes,
                &access,
                &Requirements::none(),
                Some(&index),
            )
            .unwrap();
            for (path, values) in paths.iter().zip(&rows) {
                for value in values {
                    for host in ["web", "other"] {
                        if expression.eval(*value, host, &matchers) == Some(true) {
                            assert!(
                                !compiled.sql.contains(path),
                                "seed={original_seed} iteration={iteration} path={path} sql={sql}"
                            );
                        }
                    }
                }
            }
        }
    }
}
