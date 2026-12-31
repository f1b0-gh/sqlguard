# SQLGuard policy adapter

`sqlguard_policy::lower(program, mapping, dialect)` converts an LO-1 compiler `Program` and a trusted attribute-to-column mapping to a PostgreSQL or ClickHouse `SqlPlan`. Use both `allow_sql` and `error_sql`, and verify the schema contracts and runtime obligations. A record error withholds the complete result even when an analyst filter or limit would exclude that record.

The `managed` feature accepts the SDK's complete `PreparedCompilation` through `managed::ManagedSqlPolicy::new`. The adapter intersects all selected layers, unions their record-error predicates, and retains the original selection and mapping. The host checks the original store fence, expiry, field policy and native execution conditions.

Supported log mappings use the `logs.events_ice_v` relation and `soc-log-text-v1` semantics. The separate PostgreSQL alert adapter `ManagedAlertPolicy` uses `public.alerts`, `soc-alert-text-v1`, and a version 2 mapping with a pinned field-policy digest. The host verifies native text, deterministic comparison and NULL semantics for the actual source.

For diagnostics, the policy binary accepts a JSON object containing a compiler `policy` input and a `mapping` object on standard input. It emits the program and both dialects' plans, up to the 262,144-byte output limit. Its 131,072-byte input limit and refusal exit code 2 are part of the CLI contract.

```sh
cargo run --locked -p sqlguard-policy < request.json
cargo test --locked -p sqlguard-policy --all-features
```

For query integration, see the [SQLGuard API and CLI](../../README.md) and [managed query example](../../examples/managed-query.rs).

[Architecture](ARCHITECTURE.md)
