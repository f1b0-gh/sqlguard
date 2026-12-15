# Rust crates in sqlguard

## pg_ursus_sqlguard

Executes SQLGuard queries over governed pg_ursus case pages on PostgreSQL 19. Install the compatible pg_ursus extension before running the adapter.

Library target `pg_ursus_sqlguard`. [Manifest](https://github.com/f1b0-gh/sqlguard/blob/ed51a332f439eaa8b46d21a5992173806d97c54b/crates/pg_ursus_sqlguard/Cargo.toml) · [Library source](https://github.com/f1b0-gh/sqlguard/blob/ed51a332f439eaa8b46d21a5992173806d97c54b/crates/pg_ursus_sqlguard/src/lib.rs) · [User guide](https://github.com/f1b0-gh/sqlguard/blob/ed51a332f439eaa8b46d21a5992173806d97c54b/crates/pg_ursus_sqlguard/README.md)

## sqlguard

Compiles bounded read-only SQL and applies trusted scopes to each base relation. Use the result with the original scope and authorization checks.

Library target `sqlguard`. Executable `sql-scope`. [Manifest](https://github.com/f1b0-gh/sqlguard/blob/ed51a332f439eaa8b46d21a5992173806d97c54b/Cargo.toml) · [Library source](https://github.com/f1b0-gh/sqlguard/blob/ed51a332f439eaa8b46d21a5992173806d97c54b/src/lib.rs) · [Command source](https://github.com/f1b0-gh/sqlguard/blob/ed51a332f439eaa8b46d21a5992173806d97c54b/src/main.rs) · [User guide](https://github.com/f1b0-gh/sqlguard/blob/ed51a332f439eaa8b46d21a5992173806d97c54b/README.md)

## sqlguard-policy

Projects supported SOC policy conditions into SQL. Enforce all remaining runtime obligations before releasing the query result.

Library target `sqlguard_policy`. Executable `sqlguard-policy`. [Manifest](https://github.com/f1b0-gh/sqlguard/blob/ed51a332f439eaa8b46d21a5992173806d97c54b/crates/sqlguard-policy/Cargo.toml) · [Library source](https://github.com/f1b0-gh/sqlguard/blob/ed51a332f439eaa8b46d21a5992173806d97c54b/crates/sqlguard-policy/src/lib.rs) · [Command source](https://github.com/f1b0-gh/sqlguard/blob/ed51a332f439eaa8b46d21a5992173806d97c54b/crates/sqlguard-policy/src/main.rs) · [User guide](https://github.com/f1b0-gh/sqlguard/blob/ed51a332f439eaa8b46d21a5992173806d97c54b/crates/sqlguard-policy/README.md)
