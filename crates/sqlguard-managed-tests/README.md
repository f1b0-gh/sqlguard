# SQLGuard managed policy tests

A host can enforce the right row policy and still disclose a private field. These tests run SQLGuard with an in-memory policy store and check both field access and row restrictions. The separate package keeps the private storage and policy SDK dependencies out of the default compiler tests.

From the checkout root with [Gitea read access](../../README.md#workspace-and-private-registry), run the tests and compile an example query.

```sh
cargo test --locked -p sqlguard-managed-tests --all-features
printf '%s\n' '{"sql":"SELECT event_id FROM logs","from":"2026-11-01 00:00:00","to":"2026-11-11 00:00:00"}' |
  cargo run --locked -p sqlguard-managed-tests --features managed-policy --example managed-query
```

The example prints PostgreSQL and ClickHouse plans. Selecting `owner` instead of `event_id` fails because the fixture reserves `owner` for policy evaluation. [How the fixture works](ARCHITECTURE.md)
