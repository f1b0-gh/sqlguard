# SQLGuard over a PostgreSQL case page

A case grant can be revoked while an analyst’s query is running. The `pg_ursus_sqlguard` adapter executes the query on one authorized PostgreSQL 19 case page and reads the page again before returning any rows. If the second read fails or the page changes, the adapter withholds the result.

For example, an analyst allowed to read IDs, times and labels can ask for the 20 most recent visible events on that page.

```sql
SELECT event_id, ts, label
FROM logs
ORDER BY ts DESC, event_id
LIMIT 20
```

With only `event_id` and `ts` allowed, the adapter refuses this query before reading the page. A valid query that finds no events still requires a successful second read. See the [request flow and trust boundaries](ARCHITECTURE.md).

The [adapter error](src/lib.rs) carries a `sqlguard::Error` in `Error::Guard` and an `InvalidCase` in `Error::Invalid`. Match `Error::Invalid(InvalidCase::PageChanged)` when the authorized page changes during execution.

## Install and check the adapter

Use Rust 1.101.0 and a SQLGuard checkout at `../sqlguard` relative to the application. Follow the [Gitea configuration and access instructions](https://github.com/f1b0-gh/sqlguard/blob/main/README.md#try-the-rust-api) in the application workspace. From the application root, add the adapter and the crate that provides `Scope`.

```sh
cargo add pg_ursus_sqlguard --path ../sqlguard/crates/pg_ursus_sqlguard
cargo add sqlguard --path ../sqlguard
```

Use the same checkout for `sqlguard-policy` if you reference `ManagedSqlPolicy` directly. Enable the adapter’s `managed-policy` feature for managed deployments. For the workspace’s managed and test dependency versions, copy the `[patch.crates-io]` table from the [SQLGuard manifest](https://github.com/f1b0-gh/sqlguard/blob/main/Cargo.toml) into your workspace root. Commit the lockfile.

From the SQLGuard checkout root, check the adapter without a database.

```sh
cargo test --locked -p pg_ursus_sqlguard --lib
```

The [plan tests](src/lib.rs) show that changing the time window can reuse a prepared query, while changing a tier or the column list requires preparing it again. The [binding tests](src/source.rs) check that only compiler-generated log scans are replaced.

For execution, install [`pg_ursus` 0.1.3](https://github.com/f1b0-gh/ursus/releases/tag/pg_ursus-v0.1.3) in the PostgreSQL 19 analyst database and run the governed PGU2 service from [`ursus-page` 0.1.0](https://github.com/f1b0-gh/ursus/releases/tag/ursus-page-v0.1.0). The application links the Rust adapter separately.

## Run a query

Pass the original analyst SQL, an idle connection authenticated for the effective database and role, and two trusted inputs to [`read_page`](src/lib.rs).

- `CasePage` contains the issued handle, 32-byte proof and ordered slots from one protected case revision. Bind this lookup to the granted case, table UUID, source snapshot and effective principal. Each slot contains an occurrence ID, host group, tier and optional label. Ursus supplies event times. The case owner vouches for each classification and label.
- `QueryAccess` contains independently authorized group/tier pairs, readable fields and a nonempty UTC window at microsecond precision. Each pair combines `dmz` or `data` with `hot` or `cold`. The start is inclusive and the end exclusive. The available fields are `ordinal`, `event_id`, `ts`, `host_group`, `tier` and `label`.

The adapter buffers up to 201 rows, 256 columns per row and two MiB of non-null value bytes. It checks up to 64 case slots. A five-second timeout applies per statement inside the configured transaction. Set host deadlines and database resource limits for the whole request.

For repeated unmanaged reads, call `PreparedPageQuery::prepare(sql, &access)` once and `plan.read_page(conn, case, &current_access)` for each page. The caller owns the plan. Each execution checks the ordered scope pairs and field list, binds the current window and case, and performs both native reads. Prepare again if either permission list changes.

## Managed delivery

Use [`managed::execute`](src/managed.rs) with the original policy selection, protected mapping and field-policy digests, a deadline and a synchronous trusted delivery callback. The adapter checks for policy errors on the same captured rows and window as the query. It checks the original selection again after commit. The callback must check any independently revocable host permissions before starting delivery. A service that queues transmission needs a further check at actual delivery.

## Live verification

Follow the [private fixture and replay guide](tests/README.md) for separate correctness, concurrency and managed-policy runs. They require a disposable governed PG19 installation, issued grants and different reader modes. The [PG19 tests](tests/pg19.rs) cover predicate errors and revocation. The [managed test](tests/managed.rs) changes policy while the commit reply is delayed. Cargo skips these tests by default.
