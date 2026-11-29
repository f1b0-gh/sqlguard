// SPDX-License-Identifier: Apache-2.0
use sqlguard::{ColumnAccess, Engine, Scope, compile_with_columns};

#[test]
fn native_standard_function_case_does_not_change_column_or_relation_case() {
    let fields = ["ts", "host_group", "tier", "host", "message"]
        .map(String::from)
        .to_vec();
    let access = ColumnAccess {
        available: fields.clone(),
        allowed: fields,
    };
    let scopes = [Scope {
        host_group: "dmz".into(),
        tier: "hot".into(),
    }];
    for sql in [
        "SELECT COUNT(*) AS count FROM logs",
        "SELECT MiN(host), MAX(host), SUM(LENGTH(host)), AVG(length(host)) FROM logs",
        "SELECT LOWER(host), Upper(host), LENGTH(host) FROM logs",
    ] {
        let result = compile_with_columns(sql, &scopes, Engine::ClickHouse, &access).unwrap();
        assert!(result.sql.contains("host_group = 'dmz'"));
    }
    for sql in [
        "SELECT COUNT(*) FROM LOGS",
        "SELECT COUNT(HOST) FROM logs",
        "SELECT SYSTEM.count(*) FROM logs",
        "SELECT SLEEP(10) FROM logs",
    ] {
        assert!(
            compile_with_columns(sql, &scopes, Engine::ClickHouse, &access).is_err(),
            "accepted {sql}"
        );
    }
    assert!(
        compile_with_columns(
            "SELECT \"COUNT\"(*) FROM logs",
            &scopes,
            Engine::Postgres,
            &access
        )
        .is_err()
    );
}
