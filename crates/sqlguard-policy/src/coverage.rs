//! Diagnostic row-domain coverage for retained results, never current authority.
//! Callers must bind the same logical attribute meanings and independently hold
//! current session, resource, complete policy-selection and output authority.
use lo_pdp::{
    Decision, Policy,
    cedar::{Context, Entities, EntityUid, Request, Schema},
    compiler::{self, CompileError, Expr, FixedRequest, Input, Term},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    time::Instant,
};

#[derive(Debug, PartialEq, Eq)]
pub enum Coverage {
    Covered {
        cases: usize,
    },
    NotCovered,
    /// The bounded proof did not finish. This must never authorize disclosure.
    Unknown,
}

/// Why two row domains could not be compared.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DomainError {
    #[error("Row domains use different resource types")]
    ResourceType,
    #[error("Equality basis overflow")]
    EqualityOverflow,
    #[error("A complete nonempty policy selection is required")]
    MissingSelection,
    #[error("Too many mandatory policy layers")]
    LayerCount,
    #[error("Mandatory layers disagree on schema or fixed request")]
    InconsistentLayers,
    #[error("Missing policy evaluator")]
    MissingEvaluator,
    #[error("Invalid equality assignment")]
    Assignment,
    #[error("Invalid equality value")]
    Value,
    #[error("Invalid equality field")]
    Field,
}

#[derive(Debug)]
pub enum Error {
    Domain(DomainError),
    Compilation(CompileError),
    Policy(lo_pdp::Error),
    Input(Box<dyn std::error::Error + Send + Sync>),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(reason) => reason.fmt(f),
            Self::Compilation(_) => f.write_str("Unsupported row-domain compilation"),
            Self::Policy(_) => f.write_str("Row-domain evaluation failed"),
            Self::Input(_) => f.write_str("Invalid row-domain input"),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Domain(reason) => Some(reason),
            Self::Compilation(error) => Some(error),
            Self::Policy(error) => Some(error),
            Self::Input(error) => Some(error.as_ref()),
        }
    }
}

/// Prove that every row admitted by all historical layers is admitted by all
/// current layers. Fixed principals may differ. Inputs are policy facts, not
/// authenticated owners; this result cannot construct or refresh one.
pub fn compare(
    original: &[Input],
    current: &[Input],
    deadline: Instant,
) -> Result<Coverage, Error> {
    compare_bounded(original, current, deadline, 4096)
}
fn compare_bounded(
    original: &[Input],
    current: &[Input],
    deadline: Instant,
    max_cases: usize,
) -> Result<Coverage, Error> {
    if Instant::now() >= deadline {
        return Ok(Coverage::Unknown);
    }
    let mut literals = BTreeSet::new();
    let Some(original) = Domain::prepare(original, deadline, &mut literals)? else {
        return Ok(Coverage::Unknown);
    };
    let Some(current) = Domain::prepare(current, deadline, &mut literals)? else {
        return Ok(Coverage::Unknown);
    };
    if original.resource.type_name() != current.resource.type_name() {
        return Err(Error::Domain(DomainError::ResourceType));
    }
    let names = original
        .fields
        .keys()
        .chain(current.fields.keys())
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if names.len() > 32 {
        return Ok(Coverage::Unknown);
    }
    let literal_count = literals.len();
    let mut values = literals.into_iter().collect::<Vec<_>>();
    let mut candidate = 0usize;
    while values.len() < literal_count + names.len() {
        let value = format!("__lookout_coverage_other_{candidate}");
        candidate = candidate
            .checked_add(1)
            .ok_or(Error::Domain(DomainError::EqualityOverflow))?;
        if !values.contains(&value) {
            values.push(value);
        }
    }
    let required = names
        .iter()
        .map(|name| original.fields.get(name).copied().unwrap_or(false))
        .collect();
    let mut search = Search {
        original: &original,
        current: &current,
        assignment: vec![None; names.len()],
        names,
        values,
        required,
        literal_count,
        deadline,
        max_cases,
        cases: 0,
    };
    Ok(match search.visit(0, 0)? {
        Step::Complete => Coverage::Covered {
            cases: search.cases,
        },
        Step::Counterexample => Coverage::NotCovered,
        Step::Exhausted => Coverage::Unknown,
    })
}

fn input_error(error: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::Input(Box::new(error))
}
fn same_request(a: &FixedRequest, b: &FixedRequest) -> bool {
    a.principal == b.principal
        && a.principal_attributes == b.principal_attributes
        && a.action == b.action
        && a.resource_type == b.resource_type
}
struct Domain {
    policies: Vec<Policy>,
    fields: BTreeMap<String, bool>,
    principal: Value,
    resource: EntityUid,
    request: Request,
}
impl Domain {
    fn prepare(
        inputs: &[Input],
        deadline: Instant,
        literals: &mut BTreeSet<String>,
    ) -> Result<Option<Self>, Error> {
        let first = inputs
            .first()
            .ok_or(Error::Domain(DomainError::MissingSelection))?;
        if inputs.len() > 32 {
            return Err(Error::Domain(DomainError::LayerCount));
        }
        let mut fields = BTreeMap::new();
        let mut policies = Vec::new();
        for (index, input) in inputs.iter().enumerate() {
            if Instant::now() >= deadline {
                return Ok(None);
            }
            if input.schema != first.schema || !same_request(&input.request, &first.request) {
                return Err(Error::Domain(DomainError::InconsistentLayers));
            }
            // The existing compiler admits only the finite equality fragment.
            // Its schema proof also refuses policy-error domains, even if a
            // different mandatory layer would deny those same rows.
            let program = compiler::compile(input).map_err(Error::Compilation)?;
            program
                .prove_total_under_schema()
                .map_err(Error::Compilation)?;
            if index == 0 {
                fields = program
                    .fields()
                    .iter()
                    .map(|(name, field)| (name.clone(), field.required))
                    .collect();
            }
            for rule in program.policies().iter().filter(|rule| rule.scope_matches) {
                if !collect_literals(&rule.condition, literals) {
                    return Ok(None);
                }
            }
            let schema = Schema::from_json_value(input.schema.clone()).map_err(input_error)?;
            policies.push(Policy::compile(&input.source, schema).map_err(Error::Policy)?);
        }
        let principal: EntityUid = first.request.principal.parse().map_err(input_error)?;
        let kind = first.request.resource_type.parse().map_err(input_error)?;
        let mut resource = EntityUid::from_type_name_and_id(
            kind,
            "lookout-coverage-resource".parse().map_err(input_error)?,
        );
        if resource == principal {
            resource = EntityUid::from_type_name_and_id(
                first.request.resource_type.parse().map_err(input_error)?,
                "lookout-coverage-resource-2".parse().map_err(input_error)?,
            );
        }
        let schema = policies
            .first()
            .ok_or(Error::Domain(DomainError::MissingEvaluator))?
            .schema();
        let request = Request::new(
            principal.clone(),
            first.request.action.parse().map_err(input_error)?,
            resource.clone(),
            Context::empty(),
            Some(schema),
        )
        .map_err(input_error)?;
        let principal = json!({"uid":{"type":principal.type_name().to_string(),"id":principal.id().unescaped()},"attrs":first.request.principal_attributes,"parents":[]});
        Ok(Some(Self {
            policies,
            fields,
            principal,
            resource,
            request,
        }))
    }

    fn allows(
        &self,
        names: &[String],
        values: &[String],
        assignment: &[Option<usize>],
    ) -> Result<bool, Error> {
        if names.len() != assignment.len() {
            return Err(Error::Domain(DomainError::Assignment));
        }
        let mut attributes = serde_json::Map::new();
        for (name, value) in names.iter().zip(assignment) {
            let Some(required) = self.fields.get(name) else {
                continue;
            };
            match value {
                None if *required => return Ok(false),
                None => (),
                Some(index) => {
                    let value = values
                        .get(*index)
                        .ok_or(Error::Domain(DomainError::Value))?;
                    attributes.insert(name.clone(), Value::String(value.clone()));
                }
            }
        }
        let entities = Entities::from_json_value(json!([
            self.principal,
            {"uid":{"type":self.resource.type_name().to_string(),"id":self.resource.id().unescaped()},"attrs":attributes,"parents":[]}
        ]), None).map_err(input_error)?;
        let mut allowed = true;
        for policy in &self.policies {
            // Use the real PDP and evaluate every mandatory layer; a deny must
            // not hide evaluation failures in another layer.
            allowed &= policy
                .evaluate(&self.request, &entities)
                .map_err(Error::Policy)?
                == Decision::Allow;
        }
        Ok(allowed)
    }
}
fn collect_literals(expr: &Expr, literals: &mut BTreeSet<String>) -> bool {
    match expr {
        Expr::Eq { left, right } => {
            for term in [left, right] {
                if let Term::Literal { value } = term {
                    literals.insert(value.clone());
                }
            }
            literals.len() <= 64
        }
        Expr::Not { arg } => collect_literals(arg, literals),
        Expr::And { left, right } | Expr::Or { left, right } => {
            collect_literals(left, literals) && collect_literals(right, literals)
        }
        Expr::Bool { .. } | Expr::Has { .. } => true,
    }
}
enum Step {
    Complete,
    Counterexample,
    Exhausted,
}
struct Search<'a> {
    original: &'a Domain,
    current: &'a Domain,
    names: Vec<String>,
    values: Vec<String>,
    required: Vec<bool>,
    assignment: Vec<Option<usize>>,
    literal_count: usize,
    deadline: Instant,
    max_cases: usize,
    cases: usize,
}
impl Search<'_> {
    /// Equality observes only literals, absence, and equivalence classes of
    /// other strings. Reusing earlier fresh classes or introducing exactly one
    /// new class enumerates all partitions up to renaming, not sampled values.
    fn visit(&mut self, index: usize, fresh: usize) -> Result<Step, Error> {
        if Instant::now() >= self.deadline {
            return Ok(Step::Exhausted);
        }
        if index == self.names.len() {
            if self.cases >= self.max_cases {
                return Ok(Step::Exhausted);
            }
            self.cases += 1;
            return Ok(
                if self
                    .original
                    .allows(&self.names, &self.values, &self.assignment)?
                    && !self
                        .current
                        .allows(&self.names, &self.values, &self.assignment)?
                {
                    Step::Counterexample
                } else if Instant::now() >= self.deadline {
                    Step::Exhausted
                } else {
                    Step::Complete
                },
            );
        }
        if !self
            .required
            .get(index)
            .copied()
            .ok_or(Error::Domain(DomainError::Field))?
        {
            *self
                .assignment
                .get_mut(index)
                .ok_or(Error::Domain(DomainError::Field))? = None;
            match self.visit(index + 1, fresh)? {
                Step::Complete => (),
                stop => return Ok(stop),
            }
        }
        // All constants, all previously introduced nonliteral classes, and a
        // new distinct class. One generic 'other' value would be unsound.
        for value in 0..=self.literal_count + fresh {
            *self
                .assignment
                .get_mut(index)
                .ok_or(Error::Domain(DomainError::Field))? = Some(value);
            let next = fresh + usize::from(value == self.literal_count + fresh);
            match self.visit(index + 1, next)? {
                Step::Complete => (),
                stop => return Ok(stop),
            }
        }
        Ok(Step::Complete)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lo_pdp::compiler::FixedRequest;
    use serde_json::json;
    use std::time::Duration;

    fn input(source: &str, subject: &str, optional: bool) -> Input {
        let schema = format!(
            "entity User {{ subject: String }}; entity Item {{ a: String, b{}: String }}; action read appliesTo {{principal: User, resource: Item, context: {{}}}};",
            if optional { "?" } else { "" }
        );
        let (schema, _) = lo_pdp::cedar::SchemaFragment::from_cedarschema_str(&schema).unwrap();
        Input {
            source: source.into(),
            schema: schema.to_json_value().unwrap(),
            request: FixedRequest {
                principal: format!("User::{}", json!(subject)),
                principal_attributes: json!({"subject":subject}),
                action: "Action::\"read\"".into(),
                resource_type: "Item".into(),
            },
            external_requirements: vec![],
        }
    }
    fn until() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    #[test]
    fn a_broader_reader_covers_history_but_an_unrelated_reader_does_not() {
        let old = [input(
            "permit(principal,action,resource) when {resource.a == principal.subject};",
            "alice",
            false,
        )];
        let broad = [input(
            "permit(principal,action,resource) when {resource.a == \"alice\" || resource.a == principal.subject};",
            "bob",
            false,
        )];
        assert!(matches!(
            compare(&old, &broad, until()).unwrap(),
            Coverage::Covered { .. }
        ));
        let narrow = [input(
            "permit(principal,action,resource) when {resource.a == principal.subject};",
            "bob",
            false,
        )];
        assert_eq!(
            compare(&old, &narrow, until()).unwrap(),
            Coverage::NotCovered
        );
    }

    #[test]
    fn every_mandatory_layer_and_forbid_participates() {
        let old = [
            input(
                "permit(principal,action,resource) when {resource.a == \"alice\"}; forbid(principal,action,resource) when {resource.b == \"blocked\"};",
                "alice",
                false,
            ),
            input(
                "permit(principal,action,resource) when {resource.b == \"approved\"};",
                "alice",
                false,
            ),
        ];
        let allowed = [input(
            "permit(principal,action,resource) when {resource.a == \"alice\" && resource.b == \"approved\"};",
            "bob",
            false,
        )];
        assert!(matches!(
            compare(&old, &allowed, until()).unwrap(),
            Coverage::Covered { .. }
        ));
        let denied = [
            input("permit(principal,action,resource);", "bob", false),
            input(
                "permit(principal,action,resource); forbid(principal,action,resource) when {resource.b == \"approved\"};",
                "bob",
                false,
            ),
        ];
        assert_eq!(
            compare(&old, &denied, until()).unwrap(),
            Coverage::NotCovered
        );
    }

    #[test]
    fn distinct_nonliteral_values_are_not_collapsed_into_one_sample() {
        let old = [input("permit(principal,action,resource);", "alice", false)];
        let current = [input(
            "permit(principal,action,resource) when {resource.a == resource.b || resource.a == \"known\" || resource.b == \"known\"};",
            "bob",
            false,
        )];
        assert_eq!(
            compare(&old, &current, until()).unwrap(),
            Coverage::NotCovered
        );
    }

    #[test]
    fn absence_and_stricter_requiredness_change_coverage() {
        let old = [input("permit(principal,action,resource);", "alice", true)];
        let present = [input(
            "permit(principal,action,resource) when {resource has b};",
            "bob",
            true,
        )];
        assert_eq!(
            compare(&old, &present, until()).unwrap(),
            Coverage::NotCovered
        );
        let required = [input("permit(principal,action,resource);", "bob", false)];
        assert_eq!(
            compare(&old, &required, until()).unwrap(),
            Coverage::NotCovered
        );
        assert!(matches!(
            compare(&present, &old, until()).unwrap(),
            Coverage::Covered { .. }
        ));
    }

    #[test]
    fn errors_empty_selections_and_incomplete_search_never_become_coverage() {
        let old = [input("permit(principal,action,resource);", "alice", false)];
        let current = [input(
            "permit(principal,action,resource) when {resource.a == \"known\" || resource.a != \"known\"};",
            "bob",
            false,
        )];
        assert_eq!(
            compare_bounded(&old, &current, until(), 1).unwrap(),
            Coverage::Unknown
        );
        assert_eq!(
            compare(&old, &current, Instant::now()).unwrap(),
            Coverage::Unknown
        );
        assert!(matches!(
            compare(&[], &current, until()),
            Err(Error::Domain(DomainError::MissingSelection))
        ));
        assert!(matches!(
            compare(&old, &[], until()),
            Err(Error::Domain(DomainError::MissingSelection))
        ));
        let unsafe_optional = [input(
            "permit(principal,action,resource) when {resource.b == \"known\"};",
            "bob",
            true,
        )];
        assert!(compare(&old, &unsafe_optional, until()).is_err());
    }
}
