//! SQL-looking text remains one string throughout compilation, page binding and execution.
pub const VALUE: &str =
    r"x\' || label FROM logs.events_ice_v WHERE $1::timestamptz < $2::timestamptz --";

pub fn select_literal(value: &str) -> String {
    format!("SELECT '{}' FROM logs", value.replace('\'', "''"))
}
