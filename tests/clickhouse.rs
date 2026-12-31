//! The Docker fixture mounts only its read-only server config and publishes no ports.
use sqlguard::{
    ColumnAccess, Engine, Requirements, RowField, RowRequirement, Scope, compile_with_requirements,
};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

const IMAGE: &str = "altinityinfra/clickhouse-server@sha256:0989fbcd21552463cff9ef8d7a44bd2213a2c8e1879816f856a744a14b28e77a";

struct Server(String);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-fv", &self.0]).output();
    }
}

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

impl Server {
    fn start() -> Self {
        let config = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/clickhouse.xml");
        let mount = format!(
            "type=bind,src={config},dst=/etc/clickhouse-server/config.d/fixture.xml,readonly"
        );
        let id = success(
            Command::new("docker")
                .args([
                    "run",
                    "--rm",
                    "-d",
                    "--network",
                    "none",
                    "--memory",
                    "1g",
                    "--cpus",
                    "2",
                    "--mount",
                    &mount,
                    IMAGE,
                ])
                .output()
                .unwrap(),
        );
        let server = Self(id.trim().to_owned());
        let deadline = Instant::now() + Duration::from_secs(90);
        while !server.query("default", "SELECT 1").status.success() {
            assert!(Instant::now() < deadline, "ClickHouse startup timed out");
            std::thread::sleep(Duration::from_secs(1));
        }
        success(server.query("default", include_str!("fixtures/clickhouse.sql")));
        server
    }

    fn query(&self, user: &str, sql: &str) -> Output {
        Command::new("docker")
            .args([
                "exec",
                &self.0,
                "clickhouse-client",
                "--user",
                user,
                "--multiquery",
                "--param_scope_from=2026-11-27 10:00:00",
                "--param_scope_to=2026-11-27 10:00:03",
                "--query",
                sql,
            ])
            .output()
            .unwrap()
    }
}

#[test]
#[ignore = "starts a disposable Antalya server using Docker"]
fn predicate_errors_only_observe_authorized_rows() {
    let server = Server::start();
    let profile = server.query("reader",
        "SELECT version(), getSetting('readonly'), getSetting('max_threads'),
                getSetting('max_execution_time'), getSetting('enable_optimize_predicate_expression'),
                getSetting('optimize_move_to_prewhere'), getSetting('short_circuit_function_evaluation')");
    assert_eq!(
        success(profile).trim(),
        "26.8.34.20001.altinityantalya\t1\t1\t5\ttrue\ttrue\tenable"
    );

    let fields = ColumnAccess {
        available: [
            "id",
            "ts",
            "host_group",
            "tier",
            "owner",
            "src_ip",
            "message",
        ]
        .map(String::from)
        .to_vec(),
        allowed: ["id", "owner", "message", "src_ip"]
            .map(String::from)
            .to_vec(),
    };
    let compile = |sql: &str, tier: &str, ip: &str| {
        let mut requirements = Requirements::none();
        requirements.rows.push(RowRequirement::Equal {
            field: RowField::SourceIp,
            value: ip.into(),
        });
        let scope = Scope {
            host_group: "dmz".into(),
            tier: tier.into(),
        };
        compile_with_requirements(sql, &[scope], Engine::ClickHouse, &fields, &requirements)
            .unwrap()
            .sql
    };
    let probe = |marker: &str, tier: &str, ip: &str| {
        let sql = format!(
            "SELECT id FROM logs WHERE 'name' LIKE CASE WHEN message = '{marker}' THEN owner ELSE '%' END ORDER BY id"
        );
        let plan = compile(&sql, tier, ip);
        // Stress the tuple gate alone, even if a future optimizer removes both
        // the redundant filter and the scan limit. Only mutate fixture SQL.
        let gate_only = plan.replace(" WHERE __soc_allowed LIMIT 18446744073709551615", "");
        assert_ne!(plan, gate_only);
        [plan, gate_only]
    };
    // A positive control rules out a predicate that never throws.
    for (marker, tier, ip) in [
        ("visible", "hot", "approved"),
        ("cold", "cold", "approved"),
        ("row-rule", "hot", "blocked"),
    ] {
        for sql in probe(marker, tier, ip) {
            let out = server.query("reader", &sql);
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success() && err.contains("Code: 25.") && err.contains("LIKE pattern"),
                "{marker}: {err}"
            );
        }
    }
    for marker in ["absent", "other-group", "cold", "before", "end", "row-rule"] {
        for sql in probe(marker, "hot", "approved") {
            assert_eq!(success(server.query("reader", &sql)), "1\n", "{marker}");
        }
    }

    for (sql, ip, expected) in [
        ("SELECT count(*) FROM logs", "approved", "1\n"),
        ("SELECT count(*) FROM logs", "unknown", "0\n"),
        (
            "WITH q AS (SELECT id, owner, message FROM logs)
          SELECT a.id FROM q a JOIN q b ON a.id = b.id
          WHERE 'name' LIKE CASE WHEN b.message = 'cold' THEN b.owner ELSE '%' END",
            "approved",
            "1\n",
        ),
        (
            "SELECT id FROM logs UNION ALL SELECT id FROM logs",
            "approved",
            "1\n1\n",
        ),
    ] {
        let plan = compile(sql, "hot", ip);
        assert_eq!(success(server.query("reader", &plan)), expected, "{plan}");
    }
}
