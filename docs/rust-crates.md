# Rust crates in SQLGuard

The host needs to decide which log rows and fields it can show an analyst. Start with the query compiler, add the policy adapter when the rules come from a policy program, and use the PostgreSQL adapter for a governed Ursus case page.

| Package | Rust library | Command | Responsibility |
| --- | --- | --- | --- |
| [sqlguard](../README.md) | [`sqlguard`](../src/lib.rs) | [`sql-scope`](../src/main.rs) | Resolve fields and add scope and time checks to each log scan. [Design](../ARCHITECTURE.md) · [Manifest](../Cargo.toml) |
| [sqlguard-policy](https://github.com/f1b0-gh/sqlguard/blob/main/crates/sqlguard-policy/README.md) | [`sqlguard_policy`](https://github.com/f1b0-gh/sqlguard/blob/main/crates/sqlguard-policy/src/lib.rs) | [`sqlguard-policy`](https://github.com/f1b0-gh/sqlguard/blob/main/crates/sqlguard-policy/src/main.rs) | Generate access and error predicates. [Design](https://github.com/f1b0-gh/sqlguard/blob/main/crates/sqlguard-policy/ARCHITECTURE.md) · [Manifest](https://github.com/f1b0-gh/sqlguard/blob/main/crates/sqlguard-policy/Cargo.toml) |
| [pg_ursus_sqlguard](https://github.com/f1b0-gh/sqlguard/blob/main/crates/pg_ursus_sqlguard/README.md) | [`pg_ursus_sqlguard`](https://github.com/f1b0-gh/sqlguard/blob/main/crates/pg_ursus_sqlguard/src/lib.rs) | Library only | Execute on one PostgreSQL 19 case page and recheck the grant before returning rows. [Design](https://github.com/f1b0-gh/sqlguard/blob/main/crates/pg_ursus_sqlguard/ARCHITECTURE.md) · [Manifest](https://github.com/f1b0-gh/sqlguard/blob/main/crates/pg_ursus_sqlguard/Cargo.toml) |
