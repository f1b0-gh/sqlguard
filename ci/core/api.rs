use sqlguard::{
    ColumnAccess, Denial, Engine, Error, ErrorKind, compile_with_columns, validate, validate_remote,
};
use std::error::Error as _;

#[test]
fn callers_can_match_refusals_without_parsing_messages() {
    let engine = Engine::Postgres;
    let syntax = validate("SELECT * FROM logs WHERE (", engine).unwrap_err();
    assert_eq!(syntax.kind(), ErrorKind::Syntax);
    assert!(matches!(syntax, Error::Syntax(_)));
    assert!(syntax.source().is_some());
    assert!(matches!(
        validate("SELECT now() FROM logs", engine),
        Err(Error::Unsupported(_))
    ));
    let access = ColumnAccess {
        available: ["ts", "host_group", "tier", "message"]
            .map(String::from)
            .to_vec(),
        allowed: vec![],
    };
    assert!(matches!(
        compile_with_columns("SELECT message FROM logs", &[], engine, &access),
        Err(Error::Denied(Denial::ColumnAccess))
    ));
}

#[test]
fn callers_can_match_specific_reasons_and_limit_values() {
    use sqlguard::{Budget, Unsupported};
    let engine = Engine::Postgres;
    assert!(matches!(
        validate(
            "WITH RECURSIVE q AS (SELECT * FROM logs) SELECT * FROM q",
            engine
        ),
        Err(Error::Unsupported(Unsupported::RecursiveWith))
    ));
    assert!(matches!(
        validate("SELECT * FROM logs LIMIT 10001", engine),
        Err(Error::BudgetExceeded(Budget::Limit { maximum: 10_000 }))
    ));
    assert!(matches!(
        validate_remote(
            "SELECT id FROM logs.events_ice_v WHERE true LIMIT 1",
            &[],
            "a",
            "b"
        ),
        Err(Error::Denied(Denial::RemoteScope))
    ));
    let deep = format!("SELECT {}1{} FROM logs", "(".repeat(64), ")".repeat(64));
    let err = validate(&deep, engine).unwrap_err();
    assert!(matches!(
        err,
        Error::BudgetExceeded(Budget::ParserRecursion { .. })
    ));
    assert!(err.source().is_some());
}
