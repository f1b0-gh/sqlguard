# Core test dependencies

The [workflow](../../.github/workflows/core.yml) selects both `sqlguard` and `sqlguard-core-check` from the [standalone manifest](Cargo.toml). The first package runs the compiler’s own tests, including the [CLI tests](../../tests/columns.rs). The second [calls its public API](api.rs) as a path dependency with default features. Neither package needs the private registry patches in the root workspace.

Cargo checks the separate [lockfile](Cargo.lock) on every run. When changing a default dependency, update this lockfile as well as the root one. A stale dependency graph or a failed assertion fails the check. The [managed integration tests](../../crates/sqlguard-managed-tests/README.md) run separately with registry access.
