# How a case page reaches the analyst

The [`read_page` path](src/lib.rs) keeps the result private until a second call to `ursus.page` returns the same ordered events and the read-only transaction commits. The [README query](README.md) asks for recent events and their case labels.

```mermaid
sequenceDiagram
    accTitle: Reading and rechecking one case page
    accDescr: The adapter compiles the SQL locally, reads the authorized page, buffers results and rechecks the full page before commit. A failed check discards the rows.
    participant Host
    participant A as Adapter
    participant DB as PostgreSQL 19
    Host->>A: SQL, case and current access
    A->>A: Compile and bind scans
    A->>DB: Begin read-only transaction
    A->>DB: Call ursus.page with handle and proof
    DB-->>A: Ordered IDs, ordinals and times
    A->>DB: Query the verified slots
    DB-->>A: Rows for buffering
    A->>DB: Call ursus.page again
    alt Page reauthorized
        DB-->>A: Identical page
        A->>DB: Commit
        DB-->>A: Commit confirmed
        A-->>Host: Buffered rows
    else Page denied or changed
        DB-->>A: Refusal or different page
        A-->>Host: Error, no rows
    end
```

## Trust boundaries

Only the SQL comes from the analyst. The host resolves the case and the effective role, supplies the authorized fields, scopes and time window, and owns the dedicated connection. Keep the handle and proof out of analyst input and generated SQL. Bind them only to the native page calls.

The native page supplies zero-based ordinals, occurrence IDs and event times. The adapter compares the count, position and ID of every slot with the case owner’s metadata. It cannot verify the truth of a label or classification against the page. Repeated occurrences must agree on group and tier, but their labels can differ or be NULL. [Metadata tests](src/lib.rs)

## One transaction

1. SQLGuard checks the logical query. [`lower_generated`](src/source.rs) reparses the compiler output, replaces references to `logs.events_ice_v` with `__soc_ursus_page` and checks the expected scan count. An unexpected relation or a collision with the reserved name fails before the page read.
2. [`execute`](src/lib.rs) checks the handle, slots and idle connection. It begins a read-only, repeatable-read transaction with row security enabled, UTC, a fixed search path and a five-second statement timeout. It reads and verifies the first page.
3. The adapter binds window endpoints as `$1` and `$2`, then IDs, timestamps, groups, tiers and labels as arrays `$3` through `$7`. A materialized common table expression reconstructs the page with PostgreSQL’s C collation for text. All scans in the statement share these rows.
4. Any database error, output overflow or failed page check aborts delivery. Even a count or `LIMIT 0` needs the second full read. A changed ID, ordinal or timestamp fails the comparison. The [live revocation test](tests/pg19.rs) withdraws a grant during the second read and checks that no result reaches the caller.

A [prepared plan](src/lib.rs) keeps the SQL and ordered permission lists. It retains no case proof, page contents or current grant. The caller must supply fresh authority for every execution and protect any later transmission.

## Managed execution

[`managed::execute`](src/managed.rs) additionally queries the effective database and role OIDs before compilation. It expects principal `Role::"<database_oid>/<role_oid>"` with empty attributes, action `Action::"readSummary"` and resource type `Log`. The version 2 mapping pins `logs.events_ice_v`, `soc-log-text-v1` semantics and a field-policy digest. Policy attributes can map only to `event_id`, `host_group`, `tier` and `label`. The independent field grant still limits analyst expressions.

The adapter checks the original managed selection before the page transaction and releases that check during database I/O. It runs the error probe before the query against the same arrays and time bounds. A single record error stops the operation.

After commit, it reacquires the selection’s fence, checks validity and the deadline, and calls the synchronous delivery callback while holding the fence. A successful commit alone cannot trigger delivery. The [managed acceptance test](tests/managed.rs) withdraws a layer before the commit reply arrives and verifies that the callback never runs.
