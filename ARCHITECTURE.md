# Query enforcement

The guard parses a proposed log query and checks its sources and bounds under the configured policy. The accepted query is available to the backend adapter.

## State and failures

The embedding application supplies trusted limits and executes accepted queries. Unsupported or unauthorized statements must fail before reaching the database.

[Implementation](src/lib.rs) · [Package manifest](Cargo.toml)
