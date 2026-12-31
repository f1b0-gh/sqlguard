# Policy lowering

The lowering function receives an LO-1 program, a trusted attribute mapping and a SQL dialect. It translates supported policy expressions into the form the query guard can apply.

## State and failures

The host chooses the mapping and dialect. If lowering fails, it must refuse the operation because the generated query cannot enforce that program.

[Implementation](src/lib.rs) · [Package manifest](Cargo.toml)
