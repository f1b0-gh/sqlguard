use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn compile(sql: &str, engine: &str, allowed: &[&str]) -> (bool, Value) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sql-scope"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let request = json!({"sql":sql,"engine":engine,
        "scopes":[{"host_group":"dmz","tier":"hot"}],
        "columns":{"available":["event_id","ts","host_group","tier","host","message","owner"],"allowed":allowed}});
    child
        .stdin
        .take()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    (
        output.status.success(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

#[test]
fn compiled_scope_records_the_resolved_inputs_and_final_limit() {
    for (sql, columns, limit) in [
        (
            "SELECT * FROM logs LIMIT 500",
            json!(["event_id", "host"]),
            201,
        ),
        (
            "SELECT event_id AS identified FROM logs WHERE host='gate' LIMIT 3",
            json!(["event_id", "host"]),
            3,
        ),
        ("SELECT count(*) FROM logs", json!([]), 201),
        ("SELECT host FROM logs LIMIT 0", json!(["host"]), 0),
    ] {
        let (ok, value) = compile(sql, "postgres", &["event_id", "host"]);
        assert!(ok, "{value}");
        assert_eq!(value["input_columns"], columns, "{sql}");
        assert_eq!(value["row_limit"], limit);
    }
}

#[test]
fn denied_columns_cannot_be_used_indirectly() {
    for engine in ["postgres", "clickhouse"] {
        for sql in [
            "SELECT message FROM logs",
            "SELECT event_id FROM logs WHERE message='secret'",
            "SELECT event_id FROM logs ORDER BY message",
            "SELECT count(*) FROM logs GROUP BY message",
            "SELECT count(*) AS n FROM logs HAVING min(message)='secret'",
            "SELECT lower(message) AS public FROM logs",
            "SELECT a.event_id FROM logs a JOIN logs b ON a.message=b.message",
            "WITH q AS (SELECT message AS public FROM logs) SELECT public FROM q",
            "SELECT public FROM (SELECT message AS public FROM logs) q",
            "SELECT event_id FROM logs UNION ALL SELECT event_id FROM logs WHERE message='secret'",
        ] {
            assert!(
                !compile(sql, engine, &["event_id", "host"]).0,
                "accepted {engine}: {sql}"
            );
        }
    }
}

#[test]
fn wildcard_expansion_and_base_projection_do_not_read_denied_fields() {
    for engine in ["postgres", "clickhouse"] {
        for sql in [
            "SELECT event_id FROM logs",
            "SELECT * FROM logs",
            "SELECT l.* FROM logs l",
            "WITH q AS (SELECT * FROM logs) SELECT event_id FROM q",
            "SELECT * FROM (SELECT event_id FROM logs) q",
        ] {
            let (ok, value) = compile(sql, engine, &["event_id", "host"]);
            assert!(ok, "{sql}: {value}");
            let text = value["sql"].as_str().unwrap();
            assert!(!text.contains('*'), "{text}");
            assert!(!text.contains("message"), "{text}");
        }
        let (ok, value) = compile("SELECT count(*) AS n FROM logs", engine, &[]);
        assert!(ok, "{value}");
        assert!(!value["sql"].as_str().unwrap().contains("SELECT *"));
    }
}

#[test]
fn resolution_rejects_unknown_and_ambiguous_columns() {
    for sql in [
        "SELECT missing FROM logs",
        "SELECT wrong.event_id FROM logs",
        "SELECT event_id FROM logs a JOIN logs b ON a.event_id=b.event_id",
        "WITH q AS (SELECT event_id FROM logs) SELECT message FROM q",
        "SELECT event_id FROM logs a JOIN logs a ON a.event_id=a.event_id",
        "SELECT lower(host) AS host FROM logs ORDER BY host",
    ] {
        assert!(
            !compile(sql, "postgres", &["event_id", "host", "message"]).0,
            "accepted {sql}"
        );
    }
}

#[test]
fn public_aliases_aggregates_and_join_keys_remain_usable() {
    for engine in ["postgres", "clickhouse"] {
        for sql in [
            "SELECT event_id AS id FROM logs ORDER BY id",
            "SELECT host,count(*) AS n FROM logs GROUP BY host HAVING count(*)>0 ORDER BY n DESC",
            "WITH q AS (SELECT event_id AS id FROM logs), r AS (SELECT id FROM q) SELECT id FROM r",
            "SELECT a.event_id FROM logs a JOIN logs b ON a.event_id=b.event_id",
            "SELECT event_id FROM logs a JOIN logs b USING(event_id)",
            "SELECT 'message' AS note FROM logs",
        ] {
            let (ok, result) = compile(sql, engine, &["event_id", "host"]);
            assert!(ok, "{engine}: {sql}: {result}");
        }
    }
}

#[test]
fn cli_refusals_include_a_stable_kind_and_specific_reason() {
    for (sql, kind, reason) in [
        (
            "SELECT * FROM logs WHERE (",
            "syntax",
            json!({"code":"parse"}),
        ),
        (
            "SELECT upper(host) || host FROM logs",
            "unsupported",
            json!({"code":"expression"}),
        ),
        (
            "SELECT event_id FROM logs ORDER BY message",
            "denied",
            json!({"code":"column_access"}),
        ),
        (
            "SELECT event_id FROM logs LIMIT 10001",
            "budget_exceeded",
            json!({"code":"limit", "maximum":10000}),
        ),
        (
            "WITH q AS (SELECT * FROM logs) SELECT count(*) FROM q a, q b, q c, q d, q e, q f, q g, q h",
            "budget_exceeded",
            json!({"code":"source_references"}),
        ),
        (
            "SELECT missing FROM logs",
            "unsupported",
            json!({"code":"unknown_column", "name":"missing"}),
        ),
    ] {
        let (ok, output) = compile(sql, "postgres", &["event_id", "host"]);
        assert!(!ok, "{sql}");
        assert_eq!(output["kind"], kind, "{sql}: {output}");
        assert_eq!(output["reason"], reason, "{sql}: {output}");
        assert!(output["error"].as_str().is_some_and(|s| !s.is_empty()));
    }
}
