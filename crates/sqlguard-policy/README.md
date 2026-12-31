# SQLGuard policy adapter

A log policy may allow only rows owned by Alice and require every row to have an owner. Silently filtering out a row with a missing owner would hide a policy error. SQLGuard Policy generates two SQL predicates so the host can select allowed rows and withhold the entire result if any record fails the policy check.

[`sqlguard_policy::lower`](src/lib.rs) takes an LO-1 compiler `Program`, a trusted attribute-to-column mapping and a dialect. The returned `SqlPlan` contains `allow_sql`, `error_sql`, field mappings and the checks the host still has to perform. The error type of `lower` changed from `String` to `LowerError`. Match `LowerError::BudgetExceeded` for oversized SQL or `LowerError::IncompleteMapping` for missing or extra attributes. Managed policies preserve the cause in `managed::Error::Lowering`. The [architecture](ARCHITECTURE.md) explains how a missing field differs from a denial.

## Inspect a policy without a database

From the SQLGuard checkout root, use Rust 1.101.0 and [private Gitea package access](https://github.com/f1b0-gh/sqlguard/blob/main/README.md#workspace-and-private-registry). This request maps the required policy attribute `owner` to the column `log_owner`.

```sh
cargo run --locked --quiet -p sqlguard-policy <<'JSON'
{
  "policy": {
    "source": "permit(principal, action, resource) when { resource.owner == \"alice\" };",
    "schema": {
      "N": {
        "entityTypes": {
          "Person": {},
          "Row": {"shape": {"type": "Record", "attributes": {
            "owner": {"type": "String", "required": true}
          }}}
        },
        "actions": {"Read": {"appliesTo": {
          "principalTypes": ["Person"], "resourceTypes": ["Row"],
          "context": {"type": "Record", "attributes": {}}
        }}}
      }
    },
    "request": {
      "principal": "N::Person::\"p\"", "principal_attributes": {},
      "action": "N::Action::\"Read\"", "resource_type": "N::Row"
    },
    "external_requirements": []
  },
  "mapping": {"owner": "log_owner"}
}
JSON
```

Look for `postgres` and `clickhouse` in the output. Both plans check for a missing `log_owner` in `error_sql` and compare it with `alice` in `allow_sql`. Replace the mapping with `{}` to see a refusal. The [CLI](src/main.rs) reads up to 131,072 bytes, limits the serialized output to 262,144 bytes and exits with code 2 on refusal.

## Execute through a trusted host

Run the record-error check across the full authorized scope and time window, even if an analyst filter or limit would exclude the bad row. Use the same snapshot and authority for both statements. Reject the operation on a failed check, a record error or a change of authority. Verify the source, text comparisons, NULL handling and independent field permissions before releasing results.

With the `managed` feature, `ManagedSqlPolicy::new` accepts the SDK’s complete selection and the pinned mapping. The host checks the original selection, expiry and field policy at delivery. [Managed query example](https://github.com/f1b0-gh/sqlguard/blob/main/crates/sqlguard-managed-tests/examples/managed-query.rs) · [SQLGuard integration](https://github.com/f1b0-gh/sqlguard/blob/main/src/policy.rs)

Run `cargo test --locked -p sqlguard-policy --all-features` from the workspace root to check [mapping refusals](tests/lowering.rs), [withdrawal and expiry](tests/managed.rs) and [shared selection ownership](tests/shared_selection.rs).
