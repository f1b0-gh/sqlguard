# Live PG19 fixture

A query can finish after a case grant or a managed policy has changed. These tests run the [PostgreSQL adapter](../README.md) against a real governed page and delay a reply so the test can revoke access before delivery. The [adapter architecture](../ARCHITECTURE.md) shows where each check happens.

## Prerequisites

Run from the SQLGuard repository root on Linux with Rust 1.101.0. Use a disposable PostgreSQL 19 cluster with pg_ursus 0.1.3 installed. The postmaster must inherit `URSUS_PAGE_POLICY=1`, the absolute `URSUS_PAGE_SOCKET` path and `URSUS_PAGE_SERVER_UID` for the process serving that socket. The backend and coordinator require an owner-controlled socket directory. The coordinator checks the backend against the enrolled postmaster, executable, unified cgroup and PID namespace. With a containerized PG19, use the postmaster PID visible from the coordinator and mount the socket directory at the same path. [Extension setup](https://github.com/f1b0-gh/ursus/blob/pg_ursus-v0.1.3/extensions/pg_ursus/README.md)

Set `PGHOST` to the PostgreSQL Unix socket **directory**, and set `PGPORT`, `PGDATABASE` and `PGUSER` for a disposable database administrator. Configure local authentication for the test logins. Use an owned private campaign with its existing temporary, test, Cargo and disabled-spill directories. Set `PG_URSUS_FIXTURE_ROOT` to an **unused child path** inside it. The two test roles used by the acceptance suite and the other six timing roles have the names `pgq_guard_actor_0` through `pgq_guard_actor_7`.

Download both published Linux x86_64 packages, verify their checksums, and install the extension and the three engine executables. Set `URSUS_ENGINE_BIN` to the unpacked engine’s `bin` directory. The test-only `page-fixture` example is built from the same Ursus release source. Set `URSUS_SRC` to a checkout of `ursus-page-v0.1.0` and `CARGO_TARGET_DIR` to a private absolute build directory. Use Cargo’s offline flag once the pinned dependencies are cached. [Engine and checksums](https://github.com/f1b0-gh/ursus/releases/tag/ursus-page-v0.1.0) · [Fixture source](https://github.com/f1b0-gh/ursus/tree/ursus-page-v0.1.0/tools/iceberg-v3)

```sh
cargo build --locked -p pg_ursus_sqlguard --examples
cargo build --locked --manifest-path "$URSUS_SRC/tools/iceberg-v3/Cargo.toml" --example page-fixture
export URSUS_PAGE_BIN="$URSUS_ENGINE_BIN/ursus-page"
export URSUS_V3_OWNER="$URSUS_ENGINE_BIN/ursus-iceberg-v3"
export URSUS_NATIVE_READER="$URSUS_ENGINE_BIN/ursus-page-iceberg"
export URSUS_PAGE_FIXTURE_BIN="$CARGO_TARGET_DIR/debug/examples/page-fixture"
export PG_URSUS_POSTMASTER_PID="$(head -n 1 "$PGDATA/postmaster.pid")"
"$CARGO_TARGET_DIR/debug/examples/pg19_fixture" setup
```

For PG19 in Docker, obtain the host-visible postmaster PID from the isolated container instead. `setup` uses the real Rust page fixture to create a private SQLite Iceberg catalog, one v3 snapshot and eight 64-event Parquet files. It enrolls the table, retains independent full-page and repeated-occurrence case revisions with the v3 owner CLI, then re-enrolls each source with its claim. The PostgreSQL administrator stores group, tier and nullable review labels in `pgq_guard_accept_owner.facts`. The two independent reviews for the same occurrence have the same event classification and can have different labels. Only the issuer reads these facts. It grants the test logins USAGE on the extension schema and EXECUTE on its function, then issues each credential for its actual database and role OIDs. A separately granted decoy schema provides a shadowing `lower(text)`.

Each private fixture document contains `actor`, `other_actor`, a UUID `handle`, a 32-byte `proof` array, `slots` ordered as `[event_id, UTC_microseconds, host_group, tier, review_or_null]`, and absolute `coordinator`, `grants`, `barrier` paths. The documents carry one-hour bearer credentials. The analyst interface receives only SQL. Keep fixture documents in the private campaign.

## Correctness and revocation

Set `PG_URSUS_BACKEND_UID` to the PostgreSQL backend UID visible at the coordinator. With PostgreSQL and coordinator running as the same user, use `id -u`. Run the service in another terminal with the same environment.

```sh
"$URSUS_PAGE_BIN" "$URSUS_PAGE_SOCKET" "$PG_URSUS_BACKEND_UID" \
    "$PG_URSUS_FIXTURE_ROOT/grants" --policy "$PG_URSUS_FIXTURE_ROOT/authority" \
    --persistent "$CARGO_TARGET_DIR/debug/examples/pg19_gate" serve-page --cache
```

The test helper forwards each bounded frame to a persistent native reader and waits for its entire typed response. When armed, it forwards the first completed hydration and holds the second reply until the owner revokes the grant. The test checks native SQLSTATE 42501 for both a zero-limit query and a computed nonempty count. The helper also counts native calls so compiler refusals and conflicting repeated-event classifications can be checked before hydration.

```sh
export URSUS_SQLGUARD_FIXTURE="$PG_URSUS_FIXTURE_ROOT/fixture.json"
export URSUS_SQLGUARD_COUNT_FIXTURE="$PG_URSUS_FIXTURE_ROOT/count-fixture.json"
export URSUS_SQLGUARD_REPEAT_FIXTURE="$PG_URSUS_FIXTURE_ROOT/repeat-fixture.json"
cargo test --locked --offline -p pg_ursus_sqlguard \
    --test pg19 -- --ignored --exact scoped_query_and_final_authority
```

The correctness run consumes the two grants that it revokes. Use `pg19_fixture issue` with the same environment to create fresh fixture documents before another run. Stop the gated coordinator after the suite has returned.

## Concurrent reads

Start the persistent service on that socket with the same authority and grant directory.

```sh
"$URSUS_PAGE_BIN" "$URSUS_PAGE_SOCKET" "$PG_URSUS_BACKEND_UID" \
    "$PG_URSUS_FIXTURE_ROOT/grants" --policy "$PG_URSUS_FIXTURE_ROOT/authority" \
    --persistent "$URSUS_NATIVE_READER" serve-page --cache
```

Run the timing test from a second shell.

```sh
export URSUS_SQLGUARD_TIMING_FIXTURE="$PG_URSUS_FIXTURE_ROOT/timing-fixture.json"
export URSUS_SQLGUARD_TIMING_OUTPUT="$PG_URSUS_FIXTURE_ROOT/timings.json"
cargo test --locked --offline -p pg_ursus_sqlguard \
    --test pg19 -- --ignored --exact simultaneous_analysts
```

Set `URSUS_SQLGUARD_PREPARED=1` to compile the SELECT once per analyst before starting the timed waves. Leave it unset to include compilation on every request. Both modes bind the current case and time window and perform both governed native reads.

The release timing includes 21 waves per concurrency with eight independently authenticated, persistent PostgreSQL connections and one role-bound grant per connection. For each query, the test checks all four rows after decoding the full typed projection. `managed-fixture.json` is an additional independent grant for the managed-policy suite.

## Managed policy rotation during delivery

Run this test against the persistent service with the native reader. The managed test provisions two LO policy layers in the in-memory fixture from `lo-storage-policy` and prepares the SQLGuard selection for the enrolled role. Its Rust socket proxy delays PostgreSQL's reply to a successful COMMIT until the test has deactivated one of the selected policies. This lets the test assert that the host suppresses its delivery callback even after PostgreSQL has completed the query. Use fresh private directories for each invocation.

```sh
managed_dir=$(mktemp -d "$PG_URSUS_FIXTURE_ROOT/managed.XXXXXXXX")
mkdir -m 700 "$managed_dir/socket" "$managed_dir/barrier"
export PG_URSUS_MANAGED_FIXTURE="$PG_URSUS_FIXTURE_ROOT/managed-fixture.json"
export PG_URSUS_MANAGED_COMMIT_BARRIER="$managed_dir/barrier"
"$CARGO_TARGET_DIR/debug/examples/pg19_commit_gate" \
    "$PGHOST/.s.PGSQL.$PGPORT" "$managed_dir/socket/.s.PGSQL.$PGPORT" \
    "$PG_URSUS_MANAGED_COMMIT_BARRIER" &
proxy_pid=$!
PGHOST="$managed_dir/socket" cargo test --locked --offline \
    -p pg_ursus_sqlguard --features managed-qualification \
    --test managed -- --ignored --exact managed_pgu2_disclosure
wait "$proxy_pid"
```

The socket path must fit the host's Unix-domain socket length limit. Save the outcome of both the test and the proxy before retiring the fixture.

## Fixture closure

Once all consumers finish, stop the owned coordinator and run the fixture closer as the same database administrator. It revokes all files in this fixture's grant directory, releases its two retained native claims, and drops its PostgreSQL objects and roles. Keep the case and catalog until the closer has confirmed both releases.

```sh
"$CARGO_TARGET_DIR/debug/examples/pg19_fixture" close
```
