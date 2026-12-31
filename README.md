# SQLGuard

An analyst can list log IDs and their owners, but the messages are private. Even sorting those IDs by message would use a field the analyst cannot read. SQLGuard [rejects that sort](tests/columns.rs) and compiles permitted queries into read-only SQL for PostgreSQL or ClickHouse.

The compiler applies the caller’s row and time restrictions [at every scan](tests/scope.rs), including both sides of a join. It returns SQL and a list of the fields the analyst used. The application supplies the permissions, binds the time window, executes under a read-only role and checks current authority before releasing results.

## Does it fit your deployment?

- Analysts query one logical table, `logs`. The standard compiler targets the fixed relation `logs.events_ice_v`. Your schema must include `host_group`, `tier` and `ts`.
- Each [scope](src/lib.rs) pairs a host group (`dmz` or `data`) with a tier (`hot` or `cold`). An empty list admits no source rows. Version 1 [row requirements](src/requirements.rs) can also compare `owner` and `src_ip` as text.
- The [SQL subset](ARCHITECTURE.md#sql-profile) supports joins, grouping and eight built-in functions. It excludes casts, binary arithmetic and time bucketing. ClickHouse analyst input cannot contain backslashes.
- **Set database limits on time, memory and data read.** SQLGuard caps [relation references and expanded sources](ARCHITECTURE.md#execution-limits-and-disclosure) at eight each. Even two sources can produce millions of pairs before the 201-row output cap applies.

On ClickHouse, each scan forms a tuple of readable values only for rows that pass the trusted filters. [Test predicate errors](ARCHITECTURE.md#execution-limits-and-disclosure) on the database version and settings you deploy. Timing channels remain outside this check.

## Try the Rust API

Use Rust 1.101.0 and a checkout of this repository at `../sqlguard` relative to a new Cargo application. From the application root, add the following section to `.cargo/config.toml`. Cargo needs the registry name to parse the workspace manifests even for a path dependency. The [checkout already defines it](.cargo/config.toml).

```toml
[registries.gitea]
index = "sparse+https://git.logusoperandi.org/api/packages/ops/cargo/"
credential-provider = ["cargo:token"]
```

```sh
cargo add sqlguard --path ../sqlguard
```

Put this in the application’s `src/main.rs` and run `cargo run --locked`. The example prints a plan without connecting to a database.

```rust
use sqlguard::{ColumnAccess, Denial, Engine, Error, Scope, compile_with_columns};

fn main() -> Result<(), Error> {
    let scopes = [Scope { host_group: "dmz".into(), tier: "hot".into() }];
    let fields = ColumnAccess {
        available: ["id", "owner", "message", "ts", "host_group", "tier"]
            .map(String::from).to_vec(),
        allowed: vec!["id".into(), "owner".into()],
    };
    let sql = "SELECT id, owner FROM logs ORDER BY id LIMIT 5";
    let plan = compile_with_columns(sql, &scopes, Engine::Postgres, &fields)?;
    assert_eq!(plan.sources, 1);
    assert_eq!(plan.input_columns, ["id", "owner"]);
    assert_eq!(plan.row_limit, 5);
    println!("{}", plan.sql);

    let denied = "SELECT id, owner FROM logs ORDER BY message LIMIT 5";
    assert!(matches!(
        compile_with_columns(denied, &scopes, Engine::Postgres, &fields),
        Err(Error::Denied(Denial::ColumnAccess))
    ));
    Ok(())
}
```

The first query requests up to five IDs and owners from the hot tier of the `dmz` group. In the printed SQL, `ts >= $1 AND ts < $2` includes the start and excludes the end. The second query fails because `message` exists in `available` but is absent from `allowed`.

Use `compile_with_requirements` to add row restrictions or forbid fields. Treat every compiler error as a refusal. Use `render_effective_sql` for explanations and the compiled SQL with checked bindings for execution.

## Handle a refusal

The Rust API returns [`sqlguard::Error`](src/error.rs). Call `error.kind()` for an `ErrorKind` or match the specific reason. `Budget::SourceReferences` counts references in the statement, while `Budget::ExpandedSources` counts sources after expanding common table expressions (CTEs). `Error::BudgetExceeded(Budget::Limit { maximum })` gives the permitted row limit. The [public API tests](https://github.com/f1b0-gh/sqlguard/blob/main/ci/core/api.rs) show how to match each category.

When upgrading from the string API, change the error type in your signatures and replace message comparisons with pattern matches. Use `std::error::Error::source` to inspect underlying parser, policy or search errors in trusted diagnostics.

## Check the core without credentials

From the checkout root, use the [pinned Rust toolchain](rust-toolchain.toml) and the [same commands as CI](.github/workflows/core.yml). The [standalone manifest](https://github.com/f1b0-gh/sqlguard/blob/main/ci/core/Cargo.toml) selects the actual library, CLI and default tests. Its lockfile uses crates.io only.

```sh
cargo fmt -p sqlguard --check
cargo fmt --manifest-path ci/core/Cargo.toml --check
cargo clippy --locked --manifest-path ci/core/Cargo.toml -p sqlguard --lib --bins --no-deps -- -D warnings
cargo test --locked --manifest-path ci/core/Cargo.toml -p sqlguard -p sqlguard-core-check
```

The [ClickHouse isolation test](tests/clickhouse.rs) is opt-in. It starts a disposable container on a local Docker host, checks the pinned Antalya build and settings, and queries synthetic records. Docker may need to download the image. The test publishes no ports and removes the container on exit.

```sh
cargo test --locked --manifest-path ci/core/Cargo.toml -p sqlguard --test clickhouse -- --ignored
```

## Workspace and private registry

The root workspace resolves private policy and storage packages and registry patches even when selecting a single package. Use a Gitea account with package read access. Supply `token <read-token>` through `CARGO_REGISTRIES_GITEA_TOKEN` or enter it at the `cargo login --registry gitea` prompt. Keep credentials out of the repository.

| Package | Use |
| --- | --- |
| `sqlguard` | Compile analyst SQL. Enable `wildcard-search` for optional search index planning. |
| [`sqlguard-policy`](https://github.com/f1b0-gh/sqlguard/tree/main/crates/sqlguard-policy) | Translate policy rules into both an access predicate and a record-error check. The core features are `policy-compiler` and `managed-policy`. |
| [`sqlguard-managed-tests`](https://github.com/f1b0-gh/sqlguard/tree/main/crates/sqlguard-managed-tests) | Run the managed policy integration tests and `managed-query` example. |
| [`pg_ursus_sqlguard`](https://github.com/f1b0-gh/sqlguard/tree/main/crates/pg_ursus_sqlguard) | Execute a query on one PostgreSQL 19 case page and check the grant again before returning rows. |

Use the same checkout for all direct SQLGuard dependencies. To match the workspace’s managed and test configuration, copy the `[patch.crates-io]` table from the [workspace manifest](Cargo.toml) into the consuming workspace root. The [lockfile](Cargo.lock) uses the Gitea `object_store` patch and marks `slh-dsa` unused. Commit the consumer’s lockfile.

The manifests target Gitea for publication. Use `cargo add sqlguard@=0.1.1 --registry gitea` only if `cargo info --registry gitea sqlguard@0.1.1` finds the package. Otherwise use the [path dependency](#try-the-rust-api). The GitHub 0.1.1 tags [use the earlier Kellnr registry](https://github.com/f1b0-gh/sqlguard/blob/adcc01d0f19ebb01e8a787e9a5917e3f76fe3b40/Cargo.toml).

## CLI and tests

From the checkout root with registry access, use the [pinned toolchain](rust-toolchain.toml) and a private build directory.

```sh
run=$(mktemp -d /tmp/sqlguard.XXXXXXXX) || exit 1
export CARGO_TARGET_DIR="$run/target"
printf '%s\n' '{"engine":"postgres","sql":"SELECT id, owner FROM logs ORDER BY id LIMIT 5","scopes":[{"host_group":"dmz","tier":"hot"}],"columns":{"available":["id","owner","message","ts","host_group","tier"],"allowed":["id","owner"]}}' |
  cargo run --locked --quiet -p sqlguard --bin sql-scope
```

Look for `"sources":1`, `"input_columns":["id","owner"]` and `"row_limit":5`. Change `ORDER BY id` to `ORDER BY message` to get exit code 2, `"kind":"denied"` and `"reason":{"code":"column_access"}`. The other refusal kinds are `syntax`, `unsupported` and `budget_exceeded`. Use `kind` and `reason.code` for program logic. The `error` string is for display. Only trusted code should supply the permissions in this request. The [CLI](src/main.rs) reads one JSON object and never opens a database.

`--validate-remote` checks whether a supported ClickHouse statement implies the required row and time restrictions. It can accept projection functions and `IN table` expressions outside the analyst SQL subset. [What remote validation proves](ARCHITECTURE.md#remote-validation)

```sh
cargo test --locked -p sqlguard -j2
cargo test --locked --workspace -j2
cargo test --locked --workspace --all-features -j2
```

These commands skip the live ClickHouse and PostgreSQL tests. Follow the [private fixture guide](https://github.com/f1b0-gh/sqlguard/blob/main/crates/pg_ursus_sqlguard/tests/README.md) to exercise native predicate errors, grant revocation and managed delivery. Remove the private build directory after all users of it have finished.

## PostgreSQL adapter 0.1.0 from GitHub

For deployments pinned to this earlier adapter, use its [tagged API](https://github.com/f1b0-gh/sqlguard/blob/pg_ursus_sqlguard-v0.1.0/crates/pg_ursus_sqlguard/README.md) with PostgreSQL 19, `pg_ursus` 0.1.3 and `ursus-page` 0.1.0. Install the extension and page engine separately.

```sh
cargo add pg_ursus_sqlguard --git https://github.com/f1b0-gh/sqlguard.git --tag pg_ursus_sqlguard-v0.1.0
```

The [release](https://github.com/f1b0-gh/sqlguard/releases/tag/pg_ursus_sqlguard-v0.1.0) also provides the locked 0.1.0 workspace. Download the source archive and `SHA256SUMS` to the same directory and run `sha256sum --check SHA256SUMS` there. The archive’s SHA-256 is `9a28e5716db93efbab988e168c7b2fb758e7ea8e5b0e82dce0a08e8fcf7e8b0e`.

[Rust crate reference](docs/rust-crates.md) · [Source and license](PROVENANCE.md)
