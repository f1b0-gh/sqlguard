# How SQLGuard checks a log query

The application decides what an analyst may read. SQLGuard checks every column the query uses and replaces each direct read of `logs` with a restricted scan. The application still controls the database connection and the release of results.

## Threat model

Treat analyst SQL as untrusted. A user who cannot read `message` could still learn about it through sorting, grouping, a join condition or a filter. A query could also try to hide a second source inside a subquery, or consume excessive resources while returning just one row.

The trusted host must supply the actual schema, effective column permissions, allowed group/tier pairs and time window independently of the SQL. Keep any policy, source identity and native credentials under host control. Never forward an analyst-supplied [CLI request](src/main.rs) as an authorization decision. When both `columns` and `requirements` are absent, the CLI calls `compile`, which allows every field in a fixed compatibility schema.

## From query to plan

In the [README example](README.md#try-the-rust-api), the schema contains `id`, `owner` and `message`, but only the first two are readable. The compiler runs in the host process. The host decides whether to send the resulting SQL to a database.

```mermaid
sequenceDiagram
    accTitle: Checking a sort before execution
    accDescr: SQLGuard rejects a sort by a private message. For an allowed sort the host binds the time window and executes the plan.
    participant Host
    participant Guard as SQLGuard
    participant DB as Database
    Host->>Guard: Compile SQL with scopes and column access
    alt ORDER BY message
        Guard-->>Host: Refuse the private column
    else ORDER BY id
        Guard-->>Host: Scoped SQL, input columns and limit
        Host->>DB: Execute with checked time bounds
        DB-->>Host: Result or error
    end
```

1. [`compile_with_columns`](src/lib.rs) calls `compile_with_requirements` with no extra restrictions. The latter checks [typed requirements](src/requirements.rs) and builds a predicate from up to 64 whole scope pairs. Combining `dmz/hot` and `data/cold` never grants `dmz/cold`.
2. [The resolver](src/columns.rs) checks the schema and traces references through aliases, CTEs and derived tables. It expands stars to readable fields. Sorting by `message` fails here, even when the output would contain only IDs. [Column tests](tests/columns.rs)
3. [`Guard::table`](src/lib.rs) replaces each direct `logs` reference with a derived table. The usual source is `logs.events_ice_v`. Every replacement applies the scope and half-open time window inside the scan, so joins and aggregates operate on the restricted inputs. Each scan projects the query’s resolved dependencies, or a constant for a query such as `count(*)`. [Scope tests](tests/scope.rs)
4. The compiler returns a `Compiled` plan. For the allowed sort, `sources` is 1, `input_columns` is `["id", "owner"]`, and `row_limit` is 5. The host binds the inclusive start and exclusive end to PostgreSQL `$1` and `$2`, or to ClickHouse `scope_from` and `scope_to` as UTC `DateTime64(6)` values.

On failure, discard the request. Never fall back to executing the original SQL. [`validate`](src/lib.rs) checks syntax and shape only. [`render_effective_sql`](src/logical.rs) can provide an explanation when the original query reproduces a saved template and the host supplies facts it may disclose.

## SQL profile

The [parser and guard](src/lib.rs) accept one query up to 16 KiB. Supported forms include nonrecursive CTEs, derived tables, joins with `ON` or `USING`, grouping and set operations. Expression subqueries, casts, binary arithmetic, time bucketing, window functions, analyst `OFFSET` and query settings fall outside the profile.

The base function names are `count`, `min`, `max`, `sum`, `avg`, `lower`, `upper` and `length`. The [wildcard feature](src/wildcard.rs) adds specific search calls. SQLGuard rejects backslashes in both analyst and remote ClickHouse SQL before parsing, including in a regex or path. [Dialect tests](tests/scope.rs)

## Execution limits and disclosure

Validation and compilation enforce two independent limits.

- **Eight relation references per statement.** Before column resolution, the guard counts every `FROM` and `JOIN` source, including derived tables, uses of a CTE and sources inside unused definitions. A ninth reference fails with `Budget::SourceReferences`.
- **Eight sources after CTE expansion.** The guard computes the cost of each definition in lexical order and charges that cost on every use. Joins, comma-separated sources and set branches add their costs. A constant `SELECT` costs one. Every definition and the final query must fit or the guard returns `Budget::ExpandedSources`. Each `WITH` can define up to eight CTEs.

This query has three references and costs two expanded sources. Its plan reports `Compiled.sources == 1` because the compiler rewrites one direct scan. With 100 visible records the join represents 10,000 pairs, yet the query returns one count.

```sql
WITH q AS (SELECT id FROM logs)
SELECT count(*) FROM q a, q b
```

Using `q` eight times would bring the statement to nine references, including the read of `logs`. Chaining CTEs can also exceed the expansion limit with fewer references. Both failures are [`Error::BudgetExceeded`](src/error.rs). [Boundary tests](tests/scope.rs)

The guard accepts literal limits up to 10,000. It adds an outer `LIMIT 201` when omitted and reduces larger outer limits to 201. This limits output rows only. Require a read-only role, trusted function resolution and database limits on statement time, memory and data read. Bound concurrency and buffered output in the host. Cancel work on expiry and recheck authorization before delivery.

| Engine | What to verify before deployment |
| --- | --- |
| PostgreSQL | The compiler adds `OFFSET 0` to each restricted scan to prevent flattening that could expose hidden rows to an error-raising predicate. The [SQL tests](tests/requirements.rs) check the emitted clause. The separate [live PG19 test](https://github.com/f1b0-gh/sqlguard/blob/main/crates/pg_ursus_sqlguard/tests/pg19.rs) compares errors on visible and hidden labels in the case-page adapter. |
| ClickHouse | Each branch computes a trusted scope, time and row decision. `arrayJoin` emits one tuple of required fields for an allowed row and zero for a denied row. Only fields extracted from that tuple reach analyst expressions. A redundant `WHERE` permits pruning. A UInt64-max `LIMIT` across the whole scan, including any search union, also blocks predicate pushdown on Antalya 26.8.34.20001. [Live regression](tests/clickhouse.rs) · [Reader settings](tests/fixtures/clickhouse.sql) |

The [ClickHouse test](README.md#check-the-core-without-credentials) stores an invalid `LIKE` pattern in a synthetic MergeTree table. A query that selects the pattern on a visible row must raise an error. When only excluded rows match the marker, the same query must return the visible ID. The test repeats the probes after removing the redundant filter and scan limit from the fixture query to exercise the tuple check alone. Repeat the check on the actual source, optimizer version and settings before relying on isolation. The test covers this error path only. Timing channels remain untested.

## Remote validation

[`validate_remote`](src/remote.rs) and `sql-scope --validate-remote` inspect an observed ClickHouse statement from a trusted integration. They check a single top-level log source, a literal result cap and whether the supported predicate implies the supplied scope and concrete time bounds. The requirements variant also checks the requested row comparisons. [Remote tests](tests/remote.rs) cover crossed scope pairs, missing bounds and excess limits.

A successful check can still admit projection functions or `IN table` expressions. It establishes neither column privileges nor the safety of every expression, the optimizer’s evaluation order or the identity of the executed statement. Remote validation does not add the ClickHouse tuple check. Keep analyst admission separate and verify the actual remote request, bindings and privileges. The [managed wildcard validator](src/remote_policy.rs) has its own narrower scan profile.

## Optional integrations

- [Policy compilation](src/policy.rs) adds the allow predicate at every scan and builds a separate error probe across the entire scoped time window. Use the same data and authority for both statements. Withhold all results if the probe fails or finds a record error, even with `LIMIT 0`. [Probe tests](tests/policy.rs)
- [Search planning](src/search_index.rs) first admits the full ClickHouse query. A usable index can narrow reads through `logs.events_search_v` while keeping the exact filter and retaining unknown files. The host must verify the source and bind the same current snapshot on every branch of a pinned search. [Index tests](tests/search_index.rs)
- The [PostgreSQL adapter](https://github.com/f1b0-gh/sqlguard/blob/main/crates/pg_ursus_sqlguard/ARCHITECTURE.md) replaces the generated native scans with one materialized case page and checks the page again before returning rows.
