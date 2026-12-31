# Testing a managed query

The [example](examples/managed-query.rs) creates a [temporary policy store in memory](../sqlguard-policy/tests/support/mod.rs), installs two required layers and prepares one selection. Its host supplies a fixed mapping and denies the analyst access to `owner` and `src_ip`. The [compiler](../../src/policy.rs) uses those fields for row checks and produces a separate error probe for each engine.

The example checks the selection again before printing the plans. A compilation or selection failure exits with an error. It executes no SQL. The [integration tests](tests/managed_policy.rs) also check that a remote statement implies every policy layer. The [host contract](../../ARCHITECTURE.md#optional-integrations) still applies to applications that execute plans.
