//! Bind table references emitted by the pinned SQLGuard compiler. Values remain parameters.
use super::{Error, InvalidCase};
use sqlparser::{
    ast::{Ident, ObjectName, Query, Statement, VisitMut, VisitorMut},
    dialect::PostgreSqlDialect,
    parser::Parser,
};
use std::ops::ControlFlow;

const NAME: &str = "__soc_ursus_page";
const PAGE_CTE: &str = r#"__soc_ursus_page AS MATERIALIZED (
  SELECT (r.i - 1) AS ordinal,
         ($3::pg_catalog.text[])[r.i] COLLATE pg_catalog."C" AS event_id,
         ($4::pg_catalog.timestamptz[])[r.i] AS ts,
         ($5::pg_catalog.text[])[r.i] COLLATE pg_catalog."C" AS host_group,
         ($6::pg_catalog.text[])[r.i] COLLATE pg_catalog."C" AS tier,
         ($7::pg_catalog.text[])[r.i] COLLATE pg_catalog."C" AS label
  FROM pg_catalog.generate_subscripts($3::pg_catalog.text[], 1) AS r(i)
)"#;

fn parse(sql: &str) -> Result<Box<Query>, Error> {
    let mut statements = Parser::new(&PostgreSqlDialect {})
        .with_recursion_limit(256)
        .try_with_sql(sql)?
        .parse_statements()?;
    match statements.pop() {
        Some(Statement::Query(query)) if statements.is_empty() => Ok(query),
        _ => Err(Error::Invalid(InvalidCase::GeneratedSelect)),
    }
}

#[derive(Default)]
struct BindPage {
    scans: usize,
}

impl VisitorMut for BindPage {
    type Break = Error;

    fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<Error> {
        if query.with.as_ref().is_some_and(|with| {
            with.cte_tables
                .iter()
                .any(|cte| cte.alias.name.value.eq_ignore_ascii_case(NAME))
        }) {
            return ControlFlow::Break(Error::Invalid(InvalidCase::ReservedCte));
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_relation(&mut self, name: &mut ObjectName) -> ControlFlow<Error> {
        match name.0.as_slice() {
            [schema, table]
                if schema
                    .as_ident()
                    .is_some_and(|id| id.quote_style.is_none() && id.value == "logs")
                    && table.as_ident().is_some_and(|id| {
                        id.quote_style.is_none() && id.value == "events_ice_v"
                    }) =>
            {
                *name = ObjectName::from(Ident::new(NAME));
                self.scans += 1;
            }
            [cte]
                if cte
                    .as_ident()
                    .is_some_and(|id| !id.value.eq_ignore_ascii_case(NAME)) => {}
            _ => return ControlFlow::Break(Error::Invalid(InvalidCase::Source)),
        }
        ControlFlow::Continue(())
    }
}

pub(super) fn lower_generated(sql: &str, expected: usize) -> Result<String, Error> {
    let mut query = parse(sql)?;
    let mut binding = BindPage::default();
    if let ControlFlow::Break(error) = query.visit(&mut binding) {
        return Err(error);
    }
    if binding.scans != expected || binding.scans == 0 {
        return Err(Error::Invalid(InvalidCase::SourceCount));
    }
    // Only the deployment-owned CTE is literal. All other SQL is rendered from
    // the fully traversed compiler AST, including any nested or recursive CTE.
    let with = query.with.take();
    let mut sql = String::with_capacity(sql.len() + PAGE_CTE.len() + 16);
    sql.push_str(if with.as_ref().is_some_and(|w| w.recursive) {
        "WITH RECURSIVE "
    } else {
        "WITH "
    });
    sql.push_str(PAGE_CTE);
    if let Some(with) = with {
        for cte in with.cte_tables {
            sql.push_str(", ");
            sql.push_str(&cte.to_string());
        }
    }
    sql.push(' ');
    sql.push_str(&query.to_string());
    Ok(sql)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binds_generated_scans_only() -> Result<(), Error> {
        let sql = "WITH q AS (SELECT * FROM logs.events_ice_v) SELECT 'logs.events_ice_v' FROM q UNION ALL SELECT event_id FROM logs.events_ice_v";
        let bound = lower_generated(sql, 2)?;
        assert!(bound.contains("'logs.events_ice_v'"));
        assert_eq!(bound.matches("FROM __soc_ursus_page").count(), 2);
        assert!(parse(&bound).is_ok());
        assert!(matches!(
            lower_generated(sql, 1),
            Err(Error::Invalid(InvalidCase::SourceCount))
        ));
        Ok(())
    }

    #[test]
    fn keeps_recursive_ctes_in_dependency_order() -> Result<(), Error> {
        let bound = lower_generated(
            "WITH RECURSIVE a AS (SELECT event_id FROM logs.events_ice_v),
                b AS (SELECT event_id FROM a)
                SELECT event_id FROM b ORDER BY event_id",
            1,
        )?;
        let with = parse(&bound)?
            .with
            .ok_or(Error::Invalid(InvalidCase::MissingCtes))?;
        assert!(with.recursive);
        let names: Vec<_> = with
            .cte_tables
            .iter()
            .map(|t| t.alias.name.value.as_str())
            .collect();
        assert_eq!(names, [NAME, "a", "b"]);
        Ok(())
    }

    #[test]
    fn rejects_stage_shadowing_and_unexpected_physical_relations() {
        for sql in [
            "WITH __SOC_URSUS_PAGE AS (SELECT 1) SELECT * FROM logs.events_ice_v",
            "SELECT * FROM (WITH \"__soc_ursus_page\" AS (SELECT 1) SELECT * FROM logs.events_ice_v) nested",
            "SELECT * FROM __SOC_URSUS_PAGE UNION ALL SELECT * FROM logs.events_ice_v",
            "SELECT * FROM logs.events_ice_v, secrets.cases",
            "SELECT * FROM logs.events_ice_v; SELECT 1",
        ] {
            assert!(lower_generated(sql, 1).is_err(), "{sql}");
        }
    }
}
