# SQLGuard

An analyst can join two log searches and accidentally read outside the permitted time window. SQLGuard applies the caller’s row and time restrictions at each scan and caps the result. It compiles a restricted, read-only SQL query for PostgreSQL or ClickHouse.

The calling application supplies the permitted schema and scopes, binds the time window, and enforces current authority, native read-only access and result delivery.

## Gitea packages

Use the crate that matches your integration.

| Crate | Use |
| --- | --- |
| `sqlguard` | Compile read-only SQL with caller-supplied row and time scopes. |
| `sqlguard-policy` | Translate supported policy conditions into SQL. Enable `managed` to load a managed policy layer. |
| `pg_ursus_sqlguard` | Execute a governed query on PostgreSQL 19 with `pg_ursus` and the Ursus page engine. |

```sh
cargo add sqlguard@=0.1.1 --registry gitea
```

Replace the package name in this command to install either adapter. The PostgreSQL adapter README describes its extension and policy prerequisites. [Adapter guide](crates/pg_ursus_sqlguard/README.md)

## PostgreSQL adapter 0.1.0 from GitHub

The GitHub release `pg_ursus_sqlguard-v0.1.0` contains the host-side adapter and
its locked SQLGuard workspace. With read access to this repository, select it
by tag.

```sh
cargo add pg_ursus_sqlguard --git https://github.com/f1b0-gh/sqlguard.git --tag pg_ursus_sqlguard-v0.1.0
```

Pair it with PostgreSQL 19, `pg_ursus` 0.1.3 and `ursus-page` 0.1.0. Install the
database extension and page engine separately. The source archive has SHA-256
`9a28e5716db93efbab988e168c7b2fb758e7ea8e5b0e82dce0a08e8fcf7e8b0e`.
Download the archive and `SHA256SUMS` from the [release](https://github.com/f1b0-gh/sqlguard/releases/tag/pg_ursus_sqlguard-v0.1.0)
and run `sha256sum --check SHA256SUMS`. [Tagged adapter API](https://github.com/f1b0-gh/sqlguard/blob/pg_ursus_sqlguard-v0.1.0/crates/pg_ursus_sqlguard/README.md)

The tagged source archive reproduces the 0.1.0 workspace.

## Rust API

From a consuming repository with read access to the private GitHub project, add the library with Cargo.

```sh
cargo add sqlguard --git https://github.com/f1b0-gh/sqlguard.git --tag pg_ursus_sqlguard-v0.1.0
```

For a different reviewed revision, replace `--tag pg_ursus_sqlguard-v0.1.0` with `--rev <commit-sha>`. Commit the consumer’s lockfile. Add `--features managed-policy` to use managed policy compilation.

```rust
use sqlguard::{ColumnAccess, Engine, Scope, compile_with_columns};

fn main() -> Result<(), String> {
    let scope = Scope { host_group: "dmz".into(), tier: "hot".into() };
    let fields = ColumnAccess {
        available: ["id", "owner", "message", "ts", "host_group", "tier"].map(String::from).to_vec(),
        allowed: vec!["id".into(), "owner".into()],
    };
    let plan = compile_with_columns(
        "SELECT id, owner FROM logs ORDER BY id LIMIT 5",
        &[scope], Engine::Postgres, &fields,
    )?;
    assert_eq!(plan.sources, 1);
    assert_eq!(plan.input_columns, ["id", "owner"]);
    println!("{}", plan.sql);
    Ok(())
}
```

Use `compile_with_requirements` for typed row or forbidden-column restrictions. `render_effective_sql` produces a logical explanation from the compiler's template and the corresponding witnessed scope. Use the compiled query and checked bindings for execution.

| Cargo feature | Additional API |
| --- | --- |
| `policy-compiler` | Compiles a typed LO policy program, produces its record-error probe, and checks that observed remote predicates imply the required policy. |
| `managed-policy` | Applies every mandatory layer of a managed selection. The consumer retains and checks its original fence, mapping and expiry. |
| `wildcard-search` | Adds optional search-index planning using libwildcard's row-group, identity and segment indexes. |

An application executing a compiled policy must check its runtime obligations, including using a consistent data snapshot and withholding the full result on any record error. The host qualifies native capabilities, types, comparisons, and source identity. [Policy adapter](crates/sqlguard-policy/README.md)

## PostgreSQL 19 case pages

The `pg_ursus_sqlguard` library executes a restricted analyst SELECT against one authorized `pg_ursus` case page. Supply a role-authenticated connection, the case grant, and the fields and groups the analyst can see. The adapter checks the grant again before returning the result. It can also enforce a managed LO policy at delivery. [Adapter API and installation](crates/pg_ursus_sqlguard/README.md)

## CLI and tests

The `sql-scope` binary reads one JSON request from standard input. On a guard refusal it emits an error and exits with code 2. Its `--validate-remote` mode checks a native statement against the supplied scopes and time bounds.

```sh
printf '%s\n' '{"engine":"postgres","sql":"SELECT id FROM logs LIMIT 5","scopes":[{"host_group":"dmz","tier":"hot"}],"columns":{"available":["id","message","ts","host_group","tier"],"allowed":["id"]}}' |
  cargo run --locked --quiet -p sqlguard --bin sql-scope
```

Use the checked-in Rust toolchain and lockfile. In this workspace, keep Cargo build artifacts under an owned, non-symlink run directory.

```sh
mkdir -p -m 700 /tmp/sqlguard
run=$(mktemp -d /tmp/sqlguard/build.XXXXXXXX)
export CARGO_TARGET_DIR="$run/target"
cargo test --locked --workspace -j2
cargo test --locked --workspace --all-features -j2
```

The default library uses sqlparser and Serde without the policy SDK or search-index backend. Building the workspace tests also resolves the pinned LO policy and storage dependencies. Cargo consumers can depend on the `sqlguard` and `sqlguard-policy` packages from the same Git revision. The full workspace lock uses the two LO dependency patches in the root manifest. Cargo reads patches from the consuming workspace root. To reproduce the reviewed managed and test graph, copy `[patch.crates-io]` from SQLGuard’s [workspace manifest](Cargo.toml) at the revision used by the application. [Source and license](PROVENANCE.md)

[Rust crate reference](docs/rust-crates.md)

[Architecture](ARCHITECTURE.md)
