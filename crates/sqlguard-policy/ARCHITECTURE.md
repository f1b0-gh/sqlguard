# From policy conditions to SQL

A policy decision has two consequences. A denied row stays out of the result. A record error prevents the host from releasing **any** rows. The [README example](README.md#inspect-a-policy-without-a-database) requires `owner` and permits Alice’s rows.

| Value of `log_owner` | `allow_sql` | `error_sql` | Host action |
| --- | --- | --- | --- |
| `alice` | true | false | Include the row if all other checks pass. |
| `bob` | false | false | Exclude just this row. |
| SQL `NULL` | false | true | Withhold the whole result. |

## Building the predicates

1. The host supplies the compiled program, its complete mapping and the target dialect. The [diagnostic CLI](src/main.rs) first compiles the supplied source, schema and fixed request locally. It cannot authenticate the policy or the caller.
2. [`lower`](src/lib.rs) checks that the mapping covers exactly the resource schema. It refuses missing, extra, duplicate or unsafe column mappings. A required attribute contributes an `IS NULL` error check even when a particular rule does not read it. [Mapping and size tests](tests/lowering.rs)
3. Each condition yields a value and an error predicate. For an optional attribute, `resource has owner && resource.owner == "alice"` can safely stop at the presence check. With no owner, the left side is false and the right side contributes no error. An unguarded comparison with a missing attribute can raise a record error. [Policy evaluation tests](tests/compiler_soc.rs)
4. Among rules whose fixed scopes match, at least one permit must apply, no forbid may apply and no error may occur. The adapter returns both predicates, field requirements and runtime obligations to the caller. It opens no connection and stores no rows.

## What the host must enforce

The [query compiler](https://github.com/f1b0-gh/sqlguard/blob/main/src/policy.rs) adds `allow_sql` to each scoped scan. It builds a separate `SELECT 1 … LIMIT 1` probe from `error_sql`, the allowed scope pairs and the time window. The probe deliberately omits the allow predicate and the analyst’s filters, grouping and limit. Otherwise a query such as `SELECT count(*) FROM logs LIMIT 0` could hide an error. [Probe regression](https://github.com/f1b0-gh/sqlguard/blob/main/tests/policy.rs)

The execution host owns the database session, snapshot and release of results. It must check that the native reader can inspect all mapped fields, enforce independent analyst permissions and verify deterministic text comparison with SQL `NULL` representing a missing attribute. If the probe fails or returns a row, discard the result.

## Managed selections

[`ManagedSqlPolicy`](src/managed.rs) retains the SDK’s original `PreparedCompilation` and mapping document. It checks the mapping digest and resource type, then combines every mandatory layer. A row must pass **all** layers. An error in **any** layer counts, including when another layer denies the row. Empty selections and inconsistent field requirements fail.

| Managed target | Required binding |
| --- | --- |
| Logs on PostgreSQL or ClickHouse | `logs.events_ice_v` with `soc-log-text-v1`. Version 1 has no field-policy digest. Version 2 pins one. |
| [Alerts on PostgreSQL](src/managed/alerts.rs) | `public.alerts` with `soc-alert-text-v1`. Version 2 and its field-policy digest are required. [Alert tests](tests/managed_alerts.rs) |

The host must check the original selection’s validity through the SDK’s fence, which protects delivery against a concurrent policy change. [Withdrawal tests](tests/managed.rs) show that the SQL remains available after the selection loses authority. A [historical coverage comparison](src/coverage.rs) also cannot refresh or replace that authority.
