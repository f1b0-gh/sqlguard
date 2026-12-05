# SQLGuard over a pg_ursus summary page

The `pg_ursus_sqlguard` Rust adapter accepts analyst SQL against SQLGuard's logical `logs` relation and executes it against one governed case page on PostgreSQL 19. For example, an analyst with access to the three projected fields can request the most recent visible events on that page.

```sql
SELECT event_id, ts, label
FROM logs
ORDER BY ts DESC, event_id
LIMIT 20
```

The host resolves a handle, its 32-byte proof and the ordered slot records from the same protected case revision. Each slot contains the original occurrence ID, host group, tier and nullable case label. Bind this lookup to the granted case, table UUID, source snapshot and effective principal. The adapter verifies the count, position and occurrence ID against the native page. Ursus supplies the event time. The case owner vouches for each label and classification. Two authorized cases can legitimately label the same occurrence differently.

The host constructs `QueryAccess` from its independent authorization decision. It supplies the permitted group/tier pairs, projected fields and half-open UTC window at microsecond precision. SQLGuard applies these to every logical scan. The known fields are `ordinal`, `event_id`, `ts`, `host_group`, `tier` and `label`. Native cases retain zero-based ordinals, repeated IDs and NULL labels. Text columns use PostgreSQL's C collation.

## Install

Add the adapter to the Rust application that owns the analyst connection. Its Git dependency uses SQLGuard’s private repository and the adapter’s own release tag.

```sh
cargo add pg_ursus_sqlguard --git https://github.com/f1b0-gh/sqlguard.git --tag pg_ursus_sqlguard-v0.1.0
```

This release targets PostgreSQL 19 with `pg_ursus` 0.1.3 and the governed PGU2 service in `ursus-page-v0.1.0`. Install the extension in the analyst database. The application links the Rust adapter. [PostgreSQL extension](https://github.com/f1b0-gh/ursus/releases/tag/pg_ursus-v0.1.3) · [Ursus page engine](https://github.com/f1b0-gh/ursus/releases/tag/ursus-page-v0.1.0)

Use the same SQLGuard tag for any direct dependency on `sqlguard` (for `Scope`) or `sqlguard-policy` (for `ManagedSqlPolicy`). This keeps the host and adapter on the same Rust types.

Enable the adapter’s `managed-policy` feature for LO-managed deployments. Its SDK resolves from the pinned private GNAP and LO Commons repositories. To reproduce the tested managed dependency graph, put the following patch in the consuming workspace’s root manifest and commit its lockfile.

```toml
[patch.crates-io]
object_store = { git = "https://github.com/f1b0-gh/lo-commons.git", rev = "0a4fb090d9420ab3db8d9fe0ac2d01647b9230f4" }
```

## Execution

Use a dedicated, idle connection authenticated for the analyst's effective database and role. Call `read_page` with the original SQL. SQLGuard compiles it before native I/O. The adapter binds SQLGuard's generated scans to the hydrated rows inside a read-only transaction. Window endpoints and row values are prepared-statement parameters. The credential is sent only to `ursus.page`. Repeated scans, CTEs and aggregates use the same materialized page. A second full native read checks current access and the exact rows before results leave the adapter, including for an empty projection or aggregate. The source admits at most 64 slots. The adapter limits buffered results to 201 rows, 256 columns and two MiB of non-null value bytes.

For repeated calls with the same analyst SELECT, use `PreparedPageQuery::prepare(sql, &access)` once and call `plan.read_page(conn, case, &current_access)` for each page. The caller owns the plan's lifetime. Each execution compares the current ordered scope pairs and column list to the ones used by SQLGuard at compilation. Prepare again if either changes. Each call binds its current UTC window and case, performs both governed native reads, and buffers the result through the final authority check. The plan holds the compiled SQL and the two permission lists. Case rows, actor credentials and authorization decisions live outside the plan. Managed deployments use the entry point below.

Build with `managed-policy` when the deployment uses LO-managed SQL policy. Use `managed::execute` with the original SDK selection, pinned mapping and field-policy digests, a deadline, and a synchronous trusted delivery callback. SQLGuard's record-error probe runs on the same captured rows and access window as its compiled query. The original managed selection must still be current when the host delivers the buffered rows. A network service must enforce its own final delivery boundary if it defers transmission. This crate and its private fixtures run independently of Lookout.

The managed deployment maps the effective database and role OIDs to a Cedar `Role::"<database_oid>/<role_oid>"` principal with empty principal attributes. It uses action `Action::"readSummary"`, resource type `Log`, a version 2 mapping for relation `logs.events_ice_v` with `soc-log-text-v1` semantics, and a separately pinned field-policy digest. Only staged text attributes can participate in this policy mapping.

## Verification

```sh
cargo test --locked -p pg_ursus_sqlguard --lib
cargo test --locked -p pg_ursus_sqlguard --test pg19 -- --ignored --test-threads=1
cargo test --locked -p pg_ursus_sqlguard --features managed-qualification --test managed -- --ignored --test-threads=1
```

The live tests require a private governed PG19 installation, independently issued case facts and the test environment described in each test. [PG19 acceptance](tests/pg19.rs) · [Managed policy acceptance](tests/managed.rs)

The correctness and timing tests use different reader modes. The fixture guide gives the commands to run each test independently. [PG19 fixture and replay](tests/README.md)
