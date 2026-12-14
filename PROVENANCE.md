# Source and license

SQLGuard's query compiler, policy adapter, examples and regression tests were extracted from `crates/lookout-sql` and `crates/lookout-policy-sql` at local Lookout commit `eba6c9707a0d34253bab1c72d2cde3459f6e5233`. The source paths moved to the repository root and `crates/sqlguard-policy`, respectively. The extraction renamed Rust package imports and updated shared example/test paths. Native relation names, serialized structures, policy semantics identifiers and the `sql-scope` command came from that snapshot.

Those packages originated in the SQLCoord `sql-scope` and `policy-to-sql` experiments. Lookout recorded file hashes for its import and subsequent adaptations. The standalone packages carry the original Apache License, Version 2.0. [SQLCoord import record](https://github.com/f1b0-gh/lookout/blob/eb837355f32d33217a3a1c0301b811e25f38988c/crates/sqlcoord-source.json) · [License](LICENSE.md)

The PostgreSQL case-page adapter, its examples and tests originated in `tools/pg_ursus_sqlguard` at Ursus development commit `69ec1db5d21b8bfa65512d0d5c3495a3210f18e7`. The original crate declares Apache-2.0. SQLGuard maintains it under `crates/pg_ursus_sqlguard` with the workspace dependency lock. [License](LICENSE.md)
