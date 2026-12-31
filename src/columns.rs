//! Resolve the supported logical relation before scope injection. Authority is
//! supplied by trusted server code, never extracted from analyst SQL.
use super::{Budget, Denial, Engine, Result, Unsupported, expression, ident, name};
use serde::{Deserialize, Serialize};
use sqlparser::ast::*;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    ops::ControlFlow,
};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ColumnAccess {
    /// Physical schema order, including columns the caller cannot read.
    pub available: Vec<String>,
    /// Effective readable fields, supplied separately from the query.
    pub allowed: Vec<String>,
}

#[derive(Clone)]
struct Column {
    label: Option<String>,
    qualifier: Option<String>,
    origins: BTreeSet<String>,
}
type Columns = Vec<Column>;
#[derive(Clone, Default)]
struct Environment {
    // USING merges unqualified keys, while each qualified relation retains them.
    unqualified: Columns,
    qualified: HashMap<String, Columns>,
}
impl Environment {
    fn append(&mut self, other: Self) -> Result<()> {
        for (key, columns) in other.qualified {
            if self.qualified.insert(key, columns).is_some() {
                return Err(Unsupported::DuplicateRelationAlias.into());
            }
        }
        self.unqualified.extend(other.unqualified);
        Ok(())
    }
}

pub(super) fn resolve(
    query: &mut Query,
    access: &ColumnAccess,
    engine: Engine,
) -> Result<Vec<String>> {
    if access.available.len() > 128 {
        return Err(Budget::SchemaColumns.into());
    }
    if access.available.is_empty() {
        return Err(Unsupported::EmptySchema.into());
    }
    let mut schema = HashSet::new();
    for column in &access.available {
        ident(&Ident::with_quote('"', column), engine)?;
        if !schema.insert(column.clone()) {
            return Err(Unsupported::DuplicateSchemaColumn.into());
        }
    }
    let allowed: HashSet<_> = access.allowed.iter().cloned().collect();
    if allowed.len() != access.allowed.len() || !allowed.is_subset(&schema) {
        return Err(Denial::ColumnAuthority.into());
    }
    for required in ["host_group", "tier", "ts"] {
        if !schema.contains(required) {
            return Err(Denial::MissingScopeColumn.into());
        }
    }
    let mut resolver = Resolver {
        access,
        allowed,
        engine,
        needed: BTreeSet::new(),
    };
    resolver.query(query, &HashMap::new(), 0)?;
    Ok(access
        .available
        .iter()
        .filter(|c| resolver.needed.contains(*c))
        .cloned()
        .collect())
}

struct Resolver<'a> {
    access: &'a ColumnAccess,
    allowed: HashSet<String>,
    engine: Engine,
    needed: BTreeSet<String>,
}
impl Resolver<'_> {
    fn authorize(&mut self, columns: &BTreeSet<String>) -> Result<()> {
        if columns.iter().any(|c| !self.allowed.contains(c)) {
            return Err(Denial::ColumnAccess.into());
        }
        self.needed.extend(columns.iter().cloned());
        Ok(())
    }

    fn lookup(&self, ids: &[Ident], env: &Environment) -> Result<Column> {
        let label = ident(ids.last().ok_or(Unsupported::MissingColumn)?, self.engine)?;
        let columns = match ids {
            [_] => &env.unqualified,
            [qualifier, _] => env
                .qualified
                .get(&ident(qualifier, self.engine)?)
                .ok_or(Unsupported::UnknownQualifier)?,
            _ => return Err(Unsupported::ColumnReference.into()),
        };
        let matches: Vec<_> = columns
            .iter()
            .filter(|c| c.label.as_ref() == Some(&label))
            .collect();
        match matches.as_slice() {
            [column] => Ok((*column).clone()),
            [] => Err(Unsupported::UnknownColumn { name: label }.into()),
            _ => Err(Unsupported::AmbiguousColumn.into()),
        }
    }

    fn expr(&mut self, expr: &Expr, env: &Environment) -> Result<BTreeSet<String>> {
        expression(expr, self.engine)?;
        struct References {
            ids: Vec<Vec<Ident>>,
            invalid_star: bool,
        }
        impl Visitor for References {
            type Break = ();
            fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<()> {
                match expr {
                    Expr::Identifier(id) => self.ids.push(vec![id.clone()]),
                    Expr::CompoundIdentifier(ids) => self.ids.push(ids.clone()),
                    Expr::Function(f) => {
                        if let FunctionArguments::List(args) = &f.args {
                            for arg in &args.args {
                                match arg {
                                    FunctionArg::Unnamed(FunctionArgExpr::QualifiedWildcard(_)) => {
                                        self.invalid_star = true
                                    }
                                    FunctionArg::Unnamed(FunctionArgExpr::Wildcard)
                                        if f.name.to_string().to_lowercase() != "count" =>
                                    {
                                        self.invalid_star = true
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    _ => {}
                }
                ControlFlow::Continue(())
            }
        }
        let mut refs = References {
            ids: vec![],
            invalid_star: false,
        };
        let _ = expr.visit(&mut refs);
        if refs.invalid_star {
            return Err(Unsupported::CountWildcard.into());
        }
        let mut dependencies = BTreeSet::new();
        for ids in refs.ids {
            dependencies.extend(self.lookup(&ids, env)?.origins);
        }
        self.authorize(&dependencies)?;
        Ok(dependencies)
    }

    fn query(
        &mut self,
        q: &mut Query,
        parent: &HashMap<String, Columns>,
        depth: usize,
    ) -> Result<Columns> {
        if depth > 16 {
            return Err(Budget::QueryDepth.into());
        }
        let mut ctes = parent.clone();
        if let Some(with) = &mut q.with {
            let mut local = HashSet::new();
            for cte in &mut with.cte_tables {
                let key = ident(&cte.alias.name, self.engine)?;
                if !local.insert(key.clone()) || key == "logs" {
                    return Err(Unsupported::DuplicateCte.into());
                }
                let columns = self.query(&mut cte.query, &ctes, depth + 1)?;
                named_columns(&columns)?;
                ctes.insert(key, columns);
            }
        }
        let (outputs, inputs) = self.body(&mut q.body, &ctes, depth + 1)?;
        if let Some(order) = &q.order_by
            && let OrderByKind::Expressions(items) = &order.kind
        {
            let env = with_outputs(&inputs, &outputs, true);
            for item in items {
                self.expr(&item.expr, &env)?;
            }
        }
        Ok(outputs)
    }

    fn body(
        &mut self,
        body: &mut SetExpr,
        ctes: &HashMap<String, Columns>,
        depth: usize,
    ) -> Result<(Columns, Environment)> {
        if depth > 24 {
            return Err(Budget::QueryDepth.into());
        }
        match body {
            SetExpr::Query(q) => Ok((self.query(q, ctes, depth + 1)?, Environment::default())),
            SetExpr::SetOperation { left, right, .. } => {
                let (mut a, _) = self.body(left, ctes, depth + 1)?;
                let (b, _) = self.body(right, ctes, depth + 1)?;
                if a.len() != b.len() {
                    return Err(Unsupported::SetColumnCount.into());
                }
                for (a, b) in a.iter_mut().zip(b) {
                    a.origins.extend(b.origins);
                    a.qualifier = None;
                }
                Ok((a, Environment::default()))
            }
            SetExpr::Select(select) => {
                let mut env = Environment::default();
                for from in &mut select.from {
                    let mut joined = self.table(&mut from.relation, ctes, depth + 1)?;
                    for join in &mut from.joins {
                        let right = self.table(&mut join.relation, ctes, depth + 1)?;
                        let constraint = match &join.join_operator {
                            JoinOperator::Join(c)
                            | JoinOperator::Inner(c)
                            | JoinOperator::Left(c)
                            | JoinOperator::LeftOuter(c)
                            | JoinOperator::Right(c)
                            | JoinOperator::RightOuter(c)
                            | JoinOperator::FullOuter(c) => c,
                            _ => return Err(Unsupported::Join.into()),
                        };
                        match constraint {
                            JoinConstraint::On(expr) => {
                                joined.append(right)?;
                                self.expr(expr, &joined)?;
                            }
                            JoinConstraint::Using(names) => {
                                let mut keys = Vec::new();
                                let mut labels = HashSet::new();
                                for n in names {
                                    let label = name(n, self.engine)?;
                                    if !labels.insert(label.clone()) {
                                        return Err(Unsupported::DuplicateUsingKey.into());
                                    }
                                    let id = Ident::with_quote('"', &label);
                                    let mut left =
                                        self.lookup(std::slice::from_ref(&id), &joined)?;
                                    left.origins.extend(self.lookup(&[id], &right)?.origins);
                                    self.authorize(&left.origins)?;
                                    left.qualifier = None;
                                    keys.push(left);
                                }
                                joined.append(right)?;
                                keys.extend(joined.unqualified.into_iter().filter(|c| {
                                    !c.label.as_ref().is_some_and(|n| labels.contains(n))
                                }));
                                joined.unqualified = keys;
                            }
                            _ => {
                                return Err(Unsupported::JoinConstraint.into());
                            }
                        }
                    }
                    env.append(joined)?;
                }
                if let Some(expr) = &select.selection {
                    self.expr(expr, &env)?;
                }
                let mut projection = Vec::new();
                let mut outputs = Vec::new();
                for item in &select.projection {
                    match item {
                        SelectItem::UnnamedExpr(expr) | SelectItem::ExprWithAlias { expr, .. } => {
                            let origins = self.expr(expr, &env)?;
                            let label = match item {
                                SelectItem::ExprWithAlias { alias, .. } => {
                                    let label = ident(alias, self.engine)?;
                                    let direct = match expr {
                                        Expr::Identifier(id) => ident(id, self.engine)? == label,
                                        Expr::CompoundIdentifier(ids) => {
                                            ident(
                                                ids.last().ok_or(Unsupported::MissingColumn)?,
                                                self.engine,
                                            )? == label
                                        }
                                        _ => false,
                                    };
                                    if !direct
                                        && env
                                            .unqualified
                                            .iter()
                                            .any(|c| c.label.as_ref() == Some(&label))
                                    {
                                        return Err(Unsupported::ShadowedColumn.into());
                                    }
                                    Some(label)
                                }
                                _ => match expr {
                                    Expr::Identifier(id) => Some(ident(id, self.engine)?),
                                    Expr::CompoundIdentifier(ids) => Some(ident(
                                        ids.last().ok_or(Unsupported::MissingColumn)?,
                                        self.engine,
                                    )?),
                                    _ => None,
                                },
                            };
                            outputs.push(Column {
                                label,
                                qualifier: None,
                                origins,
                            });
                            projection.push(item.clone());
                        }
                        SelectItem::Wildcard(opts) if opts.to_string().is_empty() => {
                            self.expand(&env.unqualified, &mut projection, &mut outputs)?;
                        }
                        SelectItem::QualifiedWildcard(
                            SelectItemQualifiedWildcardKind::ObjectName(n),
                            opts,
                        ) if opts.to_string().is_empty() => {
                            let columns = env
                                .qualified
                                .get(&name(n, self.engine)?)
                                .ok_or(Unsupported::WildcardQualifier)?;
                            self.expand(columns, &mut projection, &mut outputs)?;
                        }
                        _ => return Err(Unsupported::Projection.into()),
                    }
                }
                if projection.is_empty() {
                    return Err(Denial::NoOutputColumns.into());
                }
                select.projection = projection;
                if let GroupByExpr::Expressions(exprs, _) = &select.group_by {
                    let group_env = with_outputs(&env, &outputs, false);
                    for expr in exprs {
                        self.expr(expr, &group_env)?;
                    }
                }
                // PostgreSQL does not accept projection aliases in HAVING.
                if let Some(expr) = &select.having {
                    self.expr(expr, &env)?;
                }
                Ok((outputs, env))
            }
            _ => Err(Unsupported::QueryBody.into()),
        }
    }

    fn expand(
        &mut self,
        columns: &[Column],
        projection: &mut Vec<SelectItem>,
        outputs: &mut Columns,
    ) -> Result<()> {
        for column in columns {
            if column.origins.iter().any(|c| !self.allowed.contains(c)) {
                continue;
            }
            let label = column
                .label
                .as_ref()
                .ok_or(Unsupported::WildcardNeedsAlias)?;
            self.authorize(&column.origins)?;
            let id = Ident::with_quote('"', label);
            let expr = match &column.qualifier {
                Some(q) => Expr::CompoundIdentifier(vec![Ident::with_quote('"', q), id]),
                None => Expr::Identifier(id),
            };
            projection.push(SelectItem::UnnamedExpr(expr));
            let mut output = column.clone();
            output.qualifier = None;
            outputs.push(output);
        }
        Ok(())
    }

    fn table(
        &mut self,
        table: &mut TableFactor,
        ctes: &HashMap<String, Columns>,
        depth: usize,
    ) -> Result<Environment> {
        let (mut columns, qualifier) = match table {
            TableFactor::Table { name: n, alias, .. } => {
                let key = name(n, self.engine)?;
                let columns = if key == "logs" {
                    self.access
                        .available
                        .iter()
                        .map(|c| Column {
                            label: Some(c.clone()),
                            qualifier: None,
                            origins: BTreeSet::from([c.clone()]),
                        })
                        .collect()
                } else {
                    ctes.get(&key).ok_or(Denial::UnknownRelation)?.clone()
                };
                let qualifier = alias
                    .as_ref()
                    .map(|a| ident(&a.name, self.engine))
                    .transpose()?
                    .unwrap_or(key);
                (columns, Some(qualifier))
            }
            TableFactor::Derived {
                subquery, alias, ..
            } => {
                let columns = self.query(subquery, ctes, depth + 1)?;
                named_columns(&columns)?;
                (
                    columns,
                    alias
                        .as_ref()
                        .map(|a| ident(&a.name, self.engine))
                        .transpose()?,
                )
            }
            _ => return Err(Unsupported::LogicalSource.into()),
        };
        for column in &mut columns {
            column.qualifier = qualifier.clone();
        }
        let qualified = qualifier
            .map(|q| HashMap::from([(q, columns.clone())]))
            .unwrap_or_default();
        Ok(Environment {
            unqualified: columns,
            qualified,
        })
    }
}

fn named_columns(columns: &[Column]) -> Result<()> {
    let mut labels = HashSet::new();
    for c in columns {
        let label = c.label.as_ref().ok_or(Unsupported::MissingOutputAlias)?;
        if !labels.insert(label) {
            return Err(Unsupported::DuplicateOutputName.into());
        }
    }
    Ok(())
}

fn with_outputs(inputs: &Environment, outputs: &[Column], prefer_outputs: bool) -> Environment {
    let mut env = inputs.clone();
    if prefer_outputs {
        env.unqualified.retain(|c| {
            !outputs
                .iter()
                .any(|o| o.label.is_some() && o.label == c.label)
        });
        env.unqualified
            .extend(outputs.iter().filter(|c| c.label.is_some()).cloned());
    } else {
        for c in outputs {
            if c.label.is_some() && !env.unqualified.iter().any(|i| i.label == c.label) {
                env.unqualified.push(c.clone());
            }
        }
    }
    env
}
