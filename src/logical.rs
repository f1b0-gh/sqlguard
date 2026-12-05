//! Analyst-visible rendering of the actual guarded SELECT before native lowering.
//! Capture replaces only the exact scan injected by Guard. At disclosure, replay
//! admission against the submitted SQL and compare the entire captured shape.
//! No text from the protected witness is copied into the public statement.
use super::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RowFilter {
    AllInSourceScope,
    NoRows,
    Equals { column: String },
    Protected,
}

fn scan(columns: &[String], predicate: &str) -> Result<Box<Query>> {
    parse(
        &format!("SELECT {} FROM logs WHERE {predicate}", projection(columns)),
        Engine::Postgres,
    )
}

const MARKER: &str = "__soc_governed_predicate";
const DISPLAY_BUDGET: usize = 131_072;

fn substitute(query: &mut Query, old: &Query, new: &Query, sources: usize) -> bool {
    struct Scans<'a> {
        old: &'a Query,
        new: &'a Query,
        count: usize,
    }
    impl VisitorMut for Scans<'_> {
        type Break = ();
        fn post_visit_query(&mut self, node: &mut Query) -> ControlFlow<()> {
            if node == self.old {
                *node = self.new.clone();
                self.count += 1;
            }
            ControlFlow::Continue(())
        }
    }
    let mut replacement = Scans { old, new, count: 0 };
    let _ = VisitMut::visit(query, &mut replacement);
    replacement.count == sources && sources > 0
}

pub(super) fn capture(
    query: &Query,
    restricted: &Query,
    columns: &[String],
    sources: usize,
) -> Option<String> {
    let marker = scan(columns, MARKER).ok()?;
    let mut snapshot = query.clone();
    if !substitute(&mut snapshot, restricted, &marker, sources) {
        return None;
    }
    let text = render_sql(&mut snapshot, Engine::Postgres);
    (text.len() <= DISPLAY_BUDGET).then_some(text)
}

/// Return a logical SQL statement only if the original SQL reproduces the
/// recorded post-guard shape, including every source, star expansion and LIMIT.
/// The caller supplies the *currently disclosable* predicate facts derived from
/// the original decision and independently authorized for this result.
pub fn render_effective_sql(
    original: &str,
    template: &str,
    inputs: &[String],
    row_filter: &RowFilter,
    lowered_policy: &str,
    source_scopes: Option<&[Scope]>,
    show_window: bool,
) -> Option<String> {
    if template.len() > DISPLAY_BUDGET {
        return None;
    }
    // Input columns are in original schema order. A star's dependencies
    // include every field that the original compiler expanded for that star.
    let mut available = inputs.to_vec();
    for name in ["ts", "host_group", "tier"] {
        if !available.iter().any(|field| field == name) {
            available.push(name.into());
        }
    }
    let access = ColumnAccess {
        available,
        allowed: inputs.to_vec(),
    };
    let engine = Engine::PostgresWildcard;
    let mut query = input_query(original, engine).ok()?;
    if columns::resolve(&mut query, &access, engine).ok()? != inputs {
        return None;
    }
    let marker = scan(inputs, MARKER).ok()?;
    let (sources, _) = guard_query(&mut query, &marker, engine).ok()?;
    if render_sql(query.as_mut(), engine) != template {
        return None;
    }

    let source = match source_scopes {
        Some(pairs) => predicate(pairs).ok()?,
        None => "$3".into(),
    };
    let row =
        crate::logical_policy::predicate(lowered_policy, row_filter).unwrap_or_else(|| "$6".into());
    let window = if show_window {
        time_bounds(engine)
    } else {
        "$5"
    };
    let mut public_scan = scan(inputs, &format!("({source}) AND ({row}) AND {window}")).ok()?;
    // Named display parameters belong solely to this generated scan; preserve
    // analyst literals and aliases, even when they resemble a parameter name.
    let renamed = visit_expressions_mut(public_scan.as_mut(), |expr| {
        if let Expr::Value(v) = expr
            && let Value::Placeholder(value) = &mut v.value
        {
            let label = match value.as_str() {
                "$1" => ":window_start",
                "$2" => ":window_end",
                "$3" => ":source_scope",
                "$4" if matches!(row_filter, RowFilter::Equals { .. }) => ":policy_value",
                "$6" => ":row_policy",
                "$5" => ":event_window",
                code => {
                    if let Some(index) =
                        code.strip_prefix('$').and_then(|n| n.parse::<usize>().ok())
                        && (7..263).contains(&index)
                    {
                        *value = format!(":protected_check_{}", index - 6);
                        return ControlFlow::Continue(());
                    }
                    return ControlFlow::Break(());
                }
            };
            *value = label.into();
        }
        ControlFlow::Continue(())
    });
    if renamed.is_break() || !substitute(&mut query, &marker, &public_scan, sources) {
        return None;
    }
    let text = render_sql(query.as_mut(), engine);
    (text.len() <= DISPLAY_BUDGET).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile_and_render(
        sql: &str,
        fields: &[&str],
        row: &RowFilter,
        show_window: bool,
    ) -> (Compiled, String) {
        let all = ["ts", "id", "owner", "host_group", "tier", "message"]
            .into_iter()
            .map(String::from)
            .collect();
        let access = ColumnAccess {
            available: all,
            allowed: fields.iter().map(|field| (*field).into()).collect(),
        };
        let compiled = compile_scoped(
            sql,
            "(host_group = 'restricted-origin') AND (owner = 'secret-subject')",
            Engine::PostgresWildcard,
            &access,
        )
        .unwrap();
        let text = render_effective_sql(
            sql,
            compiled.logical_template.as_deref().unwrap(),
            &compiled.input_columns,
            row,
            "owner = 'secret-subject'",
            None,
            show_window,
        )
        .unwrap();
        for protected in [
            "secret-subject",
            "restricted-origin",
            "events_ice_v",
            MARKER,
        ] {
            assert!(!text.contains(protected), "{text}");
        }
        (compiled, text)
    }

    #[test]
    fn real_guard_shape_preserves_scope_on_both_sides_of_a_union_and_outer_limit() {
        let sql = "SELECT id FROM logs WHERE id = 7 OR TRUE UNION ALL SELECT id FROM logs ORDER BY id LIMIT 400";
        let (compiled, text) = compile_and_render(
            sql,
            &["id", "owner"],
            &RowFilter::Equals {
                column: "owner".into(),
            },
            true,
        );
        assert_eq!(compiled.sources, 2);
        assert_eq!(text.matches("FROM logs WHERE").count(), 2);
        assert_eq!(text.matches("\"owner\" = :policy_value").count(), 2);
        assert_eq!(text.matches(":source_scope").count(), 2);
        assert!(text.contains("ts >= :window_start AND ts < :window_end"));
        assert!(text.ends_with("LIMIT 201"), "{text}");
        assert!(
            text.contains("WHERE id = 7 OR true") || text.contains("WHERE id = 7 OR TRUE"),
            "{text}"
        );
        let template = compiled.logical_template.unwrap();
        assert!(
            render_effective_sql(
                sql,
                &(template.clone() + " extra-secret"),
                &compiled.input_columns,
                &RowFilter::Protected,
                "TRUE",
                None,
                true
            )
            .is_none()
        );
        assert!(
            render_effective_sql(
                "SELECT id FROM logs",
                &template,
                &compiled.input_columns,
                &RowFilter::Protected,
                "TRUE",
                None,
                true
            )
            .is_none()
        );
    }

    #[test]
    fn expanded_stars_and_projection_follow_the_original_guard_while_hidden_predicates_are_bound() {
        let (_, text) = compile_and_render(
            "WITH selected AS (SELECT * FROM logs) SELECT * FROM selected LIMIT 2",
            &["id", "message"],
            &RowFilter::Protected,
            false,
        );
        assert!(
            text.contains("SELECT \"id\", \"message\" FROM logs"),
            "{text}"
        );
        assert!(!text.contains("owner") && !text.contains("ts") && !text.contains("host_group"));
        for name in [":source_scope", ":row_policy", ":event_window"] {
            assert!(text.contains(name));
        }
    }

    #[cfg(feature = "wildcard-search")]
    #[test]
    fn logical_wildcard_is_captured_before_native_function_and_literal_lowering() {
        let (compiled, text) = compile_and_render(
            "SELECT id FROM logs WHERE wc_match(message, '*token*')",
            &["id", "message"],
            &RowFilter::AllInSourceScope,
            true,
        );
        assert!(text.contains("wc_match(message, '*token*')"));
        assert!(!compiled.sql.contains("wc_match(message, '*token*')"));
        assert!(!text.contains("public.") && !text.contains("extensions."));
    }
}
