//! Bounded read-only SQL. Trusted scopes restrict every base relation, not the
//! final result. This is a query admission layer, not a general SQL sandbox or PDP.
mod columns;
mod error;
pub use error::{Budget, Denial, Error, ErrorKind, Unsupported};
mod logical;
mod logical_policy;
pub use logical::{RowFilter, render_effective_sql};
#[cfg(feature = "policy-compiler")]
pub mod policy;
mod remote;
mod requirements;
#[cfg(feature = "wildcard-search")]
mod search_index;
#[cfg(feature = "wildcard-search")]
mod wildcard;
pub use columns::ColumnAccess;
#[cfg(feature = "managed-policy")]
pub use remote::validate_remote_with_managed_policy_under_schema;
pub use remote::{validate_remote, validate_remote_with_requirements};
#[cfg(feature = "policy-compiler")]
pub use remote::{validate_remote_with_policy, validate_remote_with_policy_under_schema};
pub use requirements::{Requirements, RowField, RowRequirement};
#[cfg(feature = "wildcard-search")]
pub use search_index::{
    SearchIndex, SearchOptimization, compile_with_pinned_search_index, compile_with_search_index,
    segment_limits,
};
use serde::{Deserialize, Serialize};
use sqlparser::{
    ast::*,
    dialect::{ClickHouseDialect, Dialect, PostgreSqlDialect},
    parser::Parser,
};
use std::{collections::HashMap, ops::ControlFlow};

type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Scope {
    pub host_group: String,
    pub tier: String,
}
#[derive(Debug, Clone, Copy)]
pub enum Engine {
    Postgres,
    /// PostgreSQL with the separately qualified pg_wildcard extension.
    PostgresWildcard,
    ClickHouse,
}
#[derive(Debug, Serialize)]
pub struct Compiled {
    pub sql: String,
    /// Direct `logs` scans rewritten in the syntax tree, before CTE expansion.
    pub sources: usize,
    /// Logical dependencies resolved before trusted row predicates are injected.
    pub input_columns: Vec<String>,
    pub row_limit: u64,
    /// Protected comparison witness taken before native function lowering.
    #[serde(skip)]
    pub logical_template: Option<String>,
}

/// Emit only a deliberately finite, typed scope domain. No caller-supplied SQL
/// snippets are accepted as authorization. Empty scope means false.
pub fn predicate(scopes: &[Scope]) -> Result<String> {
    if scopes.len() > 64 {
        return Err(Budget::Scopes.into());
    }
    let mut terms = Vec::new();
    for scope in scopes {
        if !["dmz", "data"].contains(&scope.host_group.as_str())
            || !["hot", "cold"].contains(&scope.tier.as_str())
        {
            return Err(Denial::ScopeDomain.into());
        }
        terms.push(format!(
            "(host_group = '{}' AND tier = '{}')",
            scope.host_group, scope.tier
        ));
    }
    Ok(if terms.is_empty() {
        "false".into()
    } else {
        terms.join(" OR ")
    })
}
fn parse(sql: &str, engine: Engine) -> Result<Box<Query>> {
    let dialect: &dyn Dialect = match engine {
        Engine::Postgres | Engine::PostgresWildcard => &PostgreSqlDialect {},
        Engine::ClickHouse => &ClickHouseDialect {},
    };
    let mut statements = Parser::new(dialect)
        .with_recursion_limit(32)
        .try_with_sql(sql)?
        .parse_statements()?;
    if statements.len() != 1 {
        return Err(Unsupported::StatementCount.into());
    }
    match statements.remove(0) {
        Statement::Query(q) => Ok(q),
        _ => Err(Unsupported::Statement.into()),
    }
}
fn ident(id: &Ident, engine: Engine) -> Result<String> {
    if id.value.starts_with("__soc")
        || id.value.len() > 63
        || !id
            .value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        || !id
            .value
            .starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
    {
        return Err(Unsupported::Identifier.into());
    }
    Ok(
        if id.quote_style.is_some() || matches!(engine, Engine::ClickHouse) {
            id.value.clone()
        } else {
            id.value.to_ascii_lowercase()
        },
    )
}
fn name(value: &ObjectName, engine: Engine) -> Result<String> {
    if value.0.len() != 1 {
        return Err(Unsupported::QualifiedName.into());
    }
    ident(
        value.0[0].as_ident().ok_or(Unsupported::Identifier)?,
        engine,
    )
}
fn alias(value: &Option<TableAlias>, engine: Engine) -> Result<()> {
    if let Some(a) = value {
        ident(&a.name, engine)?;
        if !a.columns.is_empty() || a.at.is_some() {
            return Err(Unsupported::ColumnListAlias.into());
        }
    }
    Ok(())
}

pub fn compile(sql: &str, scopes: &[Scope], engine: Engine) -> Result<Compiled> {
    // Compatibility entry point for the original fixed schema. The API uses
    // compile_with_columns with the actual server schema and native privileges.
    let available: Vec<String> = [
        "ts",
        "event_id",
        "host_group",
        "host",
        "user",
        "source",
        "action",
        "src_ip",
        "outcome",
        "message",
        "tier",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let access = ColumnAccess {
        allowed: available.clone(),
        available,
    };
    compile_with_columns(sql, scopes, engine, &access)
}

fn input_query(sql: &str, engine: Engine) -> Result<Box<Query>> {
    if sql.len() > 16384 {
        return Err(Budget::SqlBytes.into());
    }
    // sqlparser's generic formatter does not restore ClickHouse backslash
    // escapes. Keep this profile closed until a dialect serializer is qualified.
    if matches!(engine, Engine::ClickHouse) && sql.contains('\\') {
        return Err(Unsupported::ClickHouseEscape.into());
    }
    let query = parse(sql, engine)?;
    // Count the original FROM/JOIN factors before resolution or trusted rewrites.
    // This also visits unused definitions, which expansion alone would miss.
    if query.visit(&mut SourceReferences(0)).is_break() {
        return Err(Budget::SourceReferences.into());
    }
    #[cfg(feature = "wildcard-search")]
    wildcard::validate(&query, engine)?;
    Ok(query)
}

/// Syntax/profile admission only. Resolve fields later against the authoritative
/// schema and privileges; this preflight deliberately makes no authority claim.
pub fn validate(sql: &str, engine: Engine) -> Result<()> {
    let mut query = input_query(sql, engine)?;
    let mut guard = Guard {
        restricted: parse("SELECT 1", engine)?,
        engine,
        sources: 0,
    };
    guard.query(&mut query, &HashMap::new(), 0)?;
    if guard.sources == 0 {
        return Err(Unsupported::MissingLogSource.into());
    }
    Ok(())
}

/// Resolve all supported SQL dependencies, expanding wildcards with the supplied
/// original column access. Diagnostic only: this does not grant current access.
pub fn column_dependencies(
    sql: &str,
    engine: Engine,
    access: &ColumnAccess,
) -> Result<Vec<String>> {
    validate(sql, engine)?;
    let mut query = input_query(sql, engine)?;
    columns::resolve(&mut query, access, engine)
}

pub fn compile_with_columns(
    sql: &str,
    scopes: &[Scope],
    engine: Engine,
    access: &ColumnAccess,
) -> Result<Compiled> {
    compile_with_requirements(sql, scopes, engine, access, &Requirements::none())
}

pub fn compile_with_requirements(
    sql: &str,
    scopes: &[Scope],
    engine: Engine,
    native: &ColumnAccess,
    requirements: &Requirements,
) -> Result<Compiled> {
    let access = requirements.columns(native)?;
    let rights = if requirements.rows.is_empty() {
        predicate(scopes)?
    } else {
        format!(
            "({}) AND ({})",
            predicate(scopes)?,
            requirements.predicate()?
        )
    };
    compile_scoped(sql, &rights, engine, &access)
}

fn time_bounds(engine: Engine) -> &'static str {
    match engine {
        Engine::Postgres | Engine::PostgresWildcard => "ts >= $1 AND ts < $2",
        Engine::ClickHouse => {
            "ts >= {scope_from:DateTime64(6, 'UTC')} AND ts < {scope_to:DateTime64(6, 'UTC')}"
        }
    }
}

// Private shared implementation: public callers supply typed scopes/requirements
// or a compiled policy, never an arbitrary predicate string.
fn compile_scoped(
    sql: &str,
    rights: &str,
    engine: Engine,
    access: &ColumnAccess,
) -> Result<Compiled> {
    compile_scoped_source(sql, rights, engine, access, "logs.events_ice_v", None)
}

fn compile_scoped_source(
    sql: &str,
    rights: &str,
    engine: Engine,
    access: &ColumnAccess,
    source: &str,
    extra: Option<Expr>,
) -> Result<Compiled> {
    compile_scoped_branches(sql, rights, engine, access, source, &[extra])
}

fn compile_scoped_branches(
    sql: &str,
    rights: &str,
    engine: Engine,
    access: &ColumnAccess,
    source: &str,
    branches: &[Option<Expr>],
) -> Result<Compiled> {
    if branches.is_empty() || branches.len() > 32 {
        return Err(Budget::Branches.into());
    }
    let mut query = input_query(sql, engine)?;
    let required_columns = columns::resolve(&mut query, access, engine)?;
    // A row-count/literal query needs no data column in its derived projection.
    let projection = projection(&required_columns);
    let bounds = time_bounds(engine);
    let scan = match engine {
        // OFFSET 0 prevents flattening the restricted PostgreSQL scan.
        Engine::Postgres | Engine::PostgresWildcard => {
            format!("SELECT {projection} FROM {source} WHERE ({rights}) AND {bounds} OFFSET 0")
        }
        Engine::ClickHouse => {
            format!("SELECT (({rights}) AND {bounds}) AS __soc_allowed, {projection} FROM {source}")
        }
    };
    let mut restricted = parse(&scan, engine)?;
    let template = restricted.body.clone();
    let mut bodies = Vec::with_capacity(branches.len());
    for extra in branches {
        let mut body = template.clone();
        if let Some(extra) = extra
            && let SetExpr::Select(select) = body.as_mut()
        {
            select.selection = Some(match select.selection.take() {
                Some(predicate) => Expr::BinaryOp {
                    left: Box::new(Expr::Nested(Box::new(predicate))),
                    op: BinaryOperator::And,
                    right: Box::new(Expr::Nested(Box::new(extra.clone()))),
                },
                None => extra.clone(),
            });
        }
        bodies.push(body);
    }
    let mut bodies = bodies.into_iter();
    let mut body = bodies.next().ok_or(Unsupported::MissingBranch)?;
    for right in bodies {
        body = Box::new(SetExpr::SetOperation {
            op: SetOperator::Union,
            set_quantifier: SetQuantifier::All,
            left: body,
            right,
        });
    }
    restricted.body = body;
    if matches!(engine, Engine::ClickHouse) {
        restricted = clickhouse_scan(restricted, &required_columns)?;
    }
    let (sources, limit) = guard_query(&mut query, &restricted, engine)?;
    let logical_template = if matches!(engine, Engine::Postgres | Engine::PostgresWildcard)
        && source == "logs.events_ice_v"
        && matches!(branches, [None])
    {
        logical::capture(&query, &restricted, &required_columns, sources)
    } else {
        None
    };
    #[cfg(feature = "wildcard-search")]
    wildcard::rewrite(&mut query, engine)?;
    let sql = render_sql(query.as_mut(), engine);
    if sql.len() > 1_048_576 {
        return Err(Budget::RewrittenSqlBytes.into());
    }
    Ok(Compiled {
        sql,
        sources,
        input_columns: required_columns,
        row_limit: limit,
        logical_template,
    })
}

/// Make every analyst-visible value depend on the trusted row decision.
/// arrayJoin emits one tuple for an authorized row and no tuple otherwise.
/// The redundant WHERE enables pruning. The UInt64-max LIMIT blocks predicate
/// pushdown on Antalya 26.8.34.20001 across the complete scan, including UNIONs.
fn clickhouse_scan(scan: Box<Query>, required: &[String]) -> Result<Box<Query>> {
    let fields = if required.is_empty() {
        vec!["__soc_row".to_owned()]
    } else {
        required
            .iter()
            .map(|name| Ident::with_quote('"', name).to_string())
            .collect()
    };
    let mut rows = parse(
        &format!(
            "SELECT arrayJoin(if(__soc_allowed, [tuple({})], [])) AS __soc_tuple
             FROM (SELECT 1) AS __soc_source WHERE __soc_allowed LIMIT 18446744073709551615",
            fields.join(", ")
        ),
        Engine::ClickHouse,
    )?;
    *derived_input(&mut rows)? = scan;
    let projection = fields
        .iter()
        .enumerate()
        .map(|(i, field)| format!("tupleElement(__soc_tuple, {}) AS {field}", i + 1))
        .collect::<Vec<_>>()
        .join(", ");
    let mut visible = parse(
        &format!("SELECT {projection} FROM (SELECT 1) AS __soc_rows"),
        Engine::ClickHouse,
    )?;
    *derived_input(&mut visible)? = rows;
    Ok(visible)
}

/// Return the placeholder in a compiler-created SELECT ... FROM (SELECT 1).
fn derived_input(wrapper: &mut Query) -> Result<&mut Box<Query>> {
    if let SetExpr::Select(select) = wrapper.body.as_mut()
        && let Some(TableWithJoins {
            relation: TableFactor::Derived { subquery, .. },
            ..
        }) = select.from.first_mut()
    {
        return Ok(subquery);
    }
    Err(Unsupported::MissingBranch.into())
}

/// Render a validated AST. sqlparser's generic quoted-string formatter accepts
/// both decoded and pre-escaped text, so it can mistake a decoded quote for SQL
/// syntax. PostgreSQL E literals have an unambiguous formatter on every reparse.
fn render_sql(node: &mut (impl VisitMut + std::fmt::Display), engine: Engine) -> String {
    let _ = visit_expressions_mut(node, |expr| {
        if let Expr::Value(value) = expr
            && let Value::SingleQuotedString(text) = &mut value.value
            && text.contains(['\'', '\\'])
        {
            match engine {
                Engine::Postgres | Engine::PostgresWildcard => {
                    value.value = Value::EscapedStringLiteral(std::mem::take(text));
                }
                // This is the final ClickHouse render. Supply pairs for every
                // decoded quote and backslash, including adjacent quotes.
                Engine::ClickHouse => *text = text.replace('\\', "\\\\").replace('\'', "''"),
            }
        }
        ControlFlow::<()>::Continue(())
    });
    node.to_string()
}

fn projection(required_columns: &[String]) -> String {
    if required_columns.is_empty() {
        "1 AS __soc_row".into()
    } else {
        required_columns
            .iter()
            .map(|c| Ident::with_quote('"', c).to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn literal_limit(limit: &LimitClause, maximum: u64) -> Result<u64> {
    let literal = match limit {
        LimitClause::LimitOffset {
            limit: Some(Expr::Value(value)),
            offset: None,
            limit_by,
        } if limit_by.is_empty() => &value.value,
        _ => {
            return Err(Unsupported::LimitClause.into());
        }
    };
    match literal {
        Value::Number(n, _) if n.bytes().all(|b| b.is_ascii_digit()) => n
            .parse::<u64>()
            .ok()
            .filter(|&value| value <= maximum)
            .ok_or(Error::BudgetExceeded(Budget::Limit { maximum })),
        _ => Err(Unsupported::LimitValue.into()),
    }
}

fn guard_query(query: &mut Box<Query>, restricted: &Query, engine: Engine) -> Result<(usize, u64)> {
    let mut guard = Guard {
        restricted: Box::new(restricted.clone()),
        engine,
        sources: 0,
    };
    guard.query(query, &HashMap::new(), 0)?;
    if guard.sources == 0 {
        return Err(Unsupported::MissingLogSource.into());
    }
    let limit = match &query.limit_clause {
        Some(limit) => literal_limit(limit, 10_000)?.min(201),
        None => 201,
    };
    query.limit_clause = Some(LimitClause::LimitOffset {
        limit: Some(Expr::Value(Value::Number(limit.to_string(), false).into())),
        offset: None,
        limit_by: vec![],
    });
    global_set_clauses(query, engine)?;
    Ok((guard.sources, limit))
}

/// The logical query contract gives a set expression global ORDER/LIMIT clauses.
/// ClickHouse interprets trailing clauses on a bare UNION as branch-local, so
/// give the set body its own derived table before rendering either clause.
fn global_set_clauses(query: &mut Query, engine: Engine) -> Result<()> {
    if matches!(query.body.as_ref(), SetExpr::Query(_))
        || (matches!(engine, Engine::ClickHouse)
            && matches!(query.body.as_ref(), SetExpr::SetOperation { .. })
            && (query.order_by.is_some() || query.limit_clause.is_some()))
    {
        let mut wrapper = parse("SELECT * FROM (SELECT 1) AS __soc_set", engine)?;
        let subquery = derived_input(&mut wrapper)?;
        match query.body.as_mut() {
            SetExpr::Query(inner) => std::mem::swap(subquery, inner),
            _ => std::mem::swap(&mut subquery.body, &mut query.body),
        }
        query.body = wrapper.body;
    }
    Ok(())
}

const MAX_SOURCES: usize = 8;

struct SourceReferences(usize);

impl Visitor for SourceReferences {
    type Break = ();

    fn pre_visit_table_factor(&mut self, _: &TableFactor) -> ControlFlow<()> {
        self.0 += 1;
        if self.0 > MAX_SOURCES {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }
}

// Each query returns its cost as if all CTEs were inlined. Keep this separate
// from the physical rewrite count used by the page adapter and logical replay.
type CteCosts = HashMap<String, usize>;

fn combine_sources(left: usize, right: usize) -> Result<usize> {
    let total = left + right; // Both inputs are already bounded by MAX_SOURCES.
    if total > MAX_SOURCES {
        return Err(Budget::ExpandedSources.into());
    }
    Ok(total)
}

struct Guard {
    engine: Engine,
    restricted: Box<Query>,
    sources: usize,
}
impl Guard {
    fn query(&mut self, q: &mut Query, parent: &CteCosts, depth: usize) -> Result<usize> {
        if depth > 16 {
            return Err(Budget::QueryDepth.into());
        }
        if q.fetch.is_some()
            || !q.locks.is_empty()
            || q.for_clause.is_some()
            || q.settings.is_some()
            || q.format_clause.is_some()
            || !q.pipe_operators.is_empty()
        {
            return Err(Unsupported::QueryClause.into());
        }
        let mut scope = parent.clone();
        if let Some(with) = &mut q.with {
            if with.recursive {
                return Err(Unsupported::RecursiveWith.into());
            }
            if with.cte_tables.len() > 8 {
                return Err(Budget::CteCount.into());
            }
            for cte in &mut with.cte_tables {
                let key = ident(&cte.alias.name, self.engine)?;
                if key == "logs"
                    || cte.from.is_some()
                    || !cte.alias.columns.is_empty()
                    || cte.alias.at.is_some()
                {
                    return Err(Unsupported::Cte.into());
                }
                // A CTE sees previous definitions, never its own name unless an
                // outer lexical scope already defined it. Native parse semantics apply.
                let cost = self.query(&mut cte.query, &scope, depth + 1)?;
                scope.insert(key, cost);
            }
        }
        let cost = self.body(&mut q.body, &scope, depth + 1)?;
        if let Some(order) = &q.order_by {
            if order.interpolate.is_some() {
                return Err(Unsupported::Interpolate.into());
            }
            let OrderByKind::Expressions(items) = &order.kind else {
                return Err(Unsupported::OrderBy.into());
            };
            for item in items {
                if item.with_fill.is_some()
                    || matches!(item.options.sort, Some(OrderBySort::Using(_)))
                {
                    return Err(Unsupported::SortModifier.into());
                }
                expression(&item.expr, self.engine)?;
            }
        }
        if let Some(limit) = &q.limit_clause {
            literal_limit(limit, 10_000)?;
        }
        global_set_clauses(q, self.engine)?;
        Ok(cost)
    }
    fn body(&mut self, body: &mut SetExpr, scope: &CteCosts, depth: usize) -> Result<usize> {
        if depth > 24 {
            return Err(Budget::QueryDepth.into());
        }
        match body {
            SetExpr::Query(q) => self.query(q, scope, depth + 1),
            SetExpr::SetOperation {
                left,
                right,
                set_quantifier,
                ..
            } => {
                if !matches!(
                    set_quantifier,
                    SetQuantifier::All | SetQuantifier::Distinct | SetQuantifier::None
                ) {
                    return Err(Unsupported::SetQuantifier.into());
                }
                combine_sources(
                    self.body(left, scope, depth + 1)?,
                    self.body(right, scope, depth + 1)?,
                )
            }
            SetExpr::Select(s) => {
                if !s.optimizer_hints.is_empty()
                    || s.select_modifiers.is_some()
                    || s.top.is_some()
                    || s.exclude.is_some()
                    || s.into.is_some()
                    || !s.lateral_views.is_empty()
                    || s.prewhere.is_some()
                    || !s.connect_by.is_empty()
                    || !s.cluster_by.is_empty()
                    || !s.distribute_by.is_empty()
                    || !s.sort_by.is_empty()
                    || !s.named_window.is_empty()
                    || s.qualify.is_some()
                    || s.value_table_mode.is_some()
                    || s.flavor != SelectFlavor::Standard
                {
                    return Err(Unsupported::SelectClause.into());
                }
                if s.distinct
                    .as_ref()
                    .is_some_and(|d| !matches!(d, Distinct::Distinct))
                {
                    return Err(Unsupported::DistinctOn.into());
                }
                for item in &s.projection {
                    match item {
                        SelectItem::UnnamedExpr(e) => expression(e, self.engine)?,
                        SelectItem::ExprWithAlias { expr, alias } => {
                            expression(expr, self.engine)?;
                            ident(alias, self.engine)?;
                        }
                        SelectItem::Wildcard(opts) if opts.to_string().is_empty() => {}
                        SelectItem::QualifiedWildcard(
                            SelectItemQualifiedWildcardKind::ObjectName(n),
                            opts,
                        ) if opts.to_string().is_empty() => {
                            name(n, self.engine)?;
                        }
                        _ => return Err(Unsupported::Projection.into()),
                    }
                }
                if let Some(e) = &s.selection {
                    expression(e, self.engine)?;
                }
                if let Some(e) = &s.having {
                    expression(e, self.engine)?;
                }
                match &s.group_by {
                    GroupByExpr::Expressions(exprs, mods) if mods.is_empty() => {
                        for e in exprs {
                            expression(e, self.engine)?;
                        }
                    }
                    _ => return Err(Unsupported::GroupBy.into()),
                }
                let mut cost = 0;
                for source in &mut s.from {
                    cost =
                        combine_sources(cost, self.table(&mut source.relation, scope, depth + 1)?)?;
                    for join in &mut source.joins {
                        if join.global {
                            return Err(Unsupported::GlobalJoin.into());
                        }
                        match &join.join_operator {
                            JoinOperator::Join(c)
                            | JoinOperator::Inner(c)
                            | JoinOperator::Left(c)
                            | JoinOperator::LeftOuter(c)
                            | JoinOperator::Right(c)
                            | JoinOperator::RightOuter(c)
                            | JoinOperator::FullOuter(c) => match c {
                                JoinConstraint::On(e) => expression(e, self.engine)?,
                                JoinConstraint::Using(cols) => {
                                    for c in cols {
                                        name(c, self.engine)?;
                                    }
                                }
                                _ => {
                                    return Err(Unsupported::JoinConstraint.into());
                                }
                            },
                            _ => return Err(Unsupported::Join.into()),
                        }
                        cost = combine_sources(
                            cost,
                            self.table(&mut join.relation, scope, depth + 1)?,
                        )?;
                    }
                }
                // A constant SELECT can also be joined or reused as a CTE.
                Ok(cost.max(1))
            }
            _ => Err(Unsupported::ReadOnlyBody.into()),
        }
    }
    fn table(&mut self, table: &mut TableFactor, scope: &CteCosts, depth: usize) -> Result<usize> {
        match table {
            TableFactor::Table {
                name: n,
                alias: a,
                args,
                with_hints,
                version,
                with_ordinality,
                partitions,
                json_path,
                sample,
                index_directives,
                inheritance,
            } => {
                if args.is_some()
                    || !with_hints.is_empty()
                    || version.is_some()
                    || *with_ordinality
                    || !partitions.is_empty()
                    || json_path.is_some()
                    || sample.is_some()
                    || !index_directives.is_empty()
                    || inheritance.is_some()
                {
                    return Err(Unsupported::TableModifier.into());
                }
                alias(a, self.engine)?;
                let key = name(n, self.engine)?;
                if key == "logs" {
                    self.sources += 1;
                    let a = a.clone().or_else(|| {
                        Some(TableAlias {
                            explicit: true,
                            name: Ident::new("logs"),
                            columns: vec![],
                            at: None,
                        })
                    });
                    *table = TableFactor::Derived {
                        lateral: false,
                        subquery: self.restricted.clone(),
                        alias: a,
                        sample: None,
                    };
                    Ok(1)
                } else if let Some(cost) = scope.get(&key) {
                    Ok(*cost)
                } else {
                    Err(Denial::Relation.into())
                }
            }
            TableFactor::Derived {
                lateral: false,
                subquery,
                alias: a,
                sample: None,
            } => {
                alias(a, self.engine)?;
                self.query(subquery, scope, depth + 1)
            }
            _ => Err(Unsupported::TableSource.into()),
        }
    }
}
fn expression(expr: &Expr, engine: Engine) -> Result<()> {
    struct Check {
        engine: Engine,
        nodes: usize,
    }
    impl Visitor for Check {
        type Break = Error;
        fn pre_visit_query(&mut self, _: &Query) -> ControlFlow<Error> {
            ControlFlow::Break(Unsupported::ExpressionSubquery.into())
        }
        fn pre_visit_expr(&mut self, e: &Expr) -> ControlFlow<Error> {
            self.nodes += 1;
            if self.nodes > 512 {
                return ControlFlow::Break(Budget::ExpressionNodes.into());
            }
            let ok = match e {
                Expr::Identifier(i) => ident(i, self.engine).is_ok(),
                Expr::CompoundIdentifier(ids) => {
                    ids.len() <= 2 && ids.iter().all(|id| ident(id, self.engine).is_ok())
                }
                Expr::Value(v) => matches!(
                    v.value,
                    Value::Number(..)
                        | Value::SingleQuotedString(_)
                        | Value::Boolean(_)
                        | Value::Null
                ),
                Expr::Nested(_)
                | Expr::IsNull(_)
                | Expr::IsNotNull(_)
                | Expr::IsTrue(_)
                | Expr::IsNotTrue(_)
                | Expr::IsFalse(_)
                | Expr::IsNotFalse(_)
                | Expr::Between { .. }
                | Expr::Like { .. }
                | Expr::ILike { .. }
                | Expr::Case { .. } => true,
                Expr::In {
                    target: InTarget::List(_),
                    global: false,
                    ..
                } => true,
                Expr::BinaryOp { op, .. } => matches!(
                    op,
                    BinaryOperator::Eq
                        | BinaryOperator::NotEq
                        | BinaryOperator::Gt
                        | BinaryOperator::GtEq
                        | BinaryOperator::Lt
                        | BinaryOperator::LtEq
                        | BinaryOperator::And
                        | BinaryOperator::Or
                ),
                Expr::UnaryOp { op, .. } => matches!(
                    op,
                    UnaryOperator::Not | UnaryOperator::Minus | UnaryOperator::Plus
                ),
                Expr::Function(f) => {
                    #[cfg(feature = "wildcard-search")]
                    if wildcard::admitted(f, self.engine) {
                        return ControlFlow::Continue(());
                    }
                    let allowed = name(&f.name, self.engine).is_ok_and(|n| {
                        // These eight native built-ins are case insensitive
                        // (verified in Antalya's system.functions). Keep table
                        // and column name handling case sensitive in this dialect.
                        let n = if matches!(self.engine, Engine::ClickHouse) {
                            n.to_ascii_lowercase()
                        } else {
                            n
                        };
                        [
                            "count", "min", "max", "sum", "avg", "lower", "upper", "length",
                        ]
                        .contains(&n.as_str())
                    });
                    allowed
                        && !f.uses_odbc_syntax
                        && matches!(f.parameters, FunctionArguments::None)
                        && f.over.is_none()
                        && f.null_treatment.is_none()
                        && f.within_group.is_empty()
                        && matches!(&f.args,FunctionArguments::List(list) if list.clauses.is_empty()&&list.args.iter().all(|a|matches!(a,FunctionArg::Unnamed(_))))
                }
                _ => false,
            };
            if ok {
                ControlFlow::Continue(())
            } else {
                ControlFlow::Break(Unsupported::Expression.into())
            }
        }
    }
    match Visit::visit(expr, &mut Check { nodes: 0, engine }) {
        ControlFlow::Continue(()) => Ok(()),
        ControlFlow::Break(error) => Err(error),
    }
}
