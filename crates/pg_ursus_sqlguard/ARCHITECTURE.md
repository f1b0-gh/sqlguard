# PostgreSQL adapter

The adapter accepts analyst SQL over the logical logs relation. It asks SQLGuard to check the statement before forwarding work to the Ursus integration.

## State and failures

PostgreSQL owns the session and error handling. The integration supplies the trusted mapping to physical data. A failed check must leave the underlying query unexecuted.

[Implementation](src/lib.rs) · [Package manifest](Cargo.toml)
