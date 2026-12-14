//! Managed disclosure for one retained PGU2 page. The trusted host supplies the
//! original deployment selection, immutable case labels and independent query
//! entitlement. Only the analyst SQL originates outside that boundary.
use crate::{CasePage, Error, QueryAccess, columns, lower_generated};
use sqlguard::{ColumnAccess, Engine};
use sqlguard_policy::managed::ManagedSqlPolicy;
use sqlx_core::query_as::query_as;
use sqlx_postgres::{PgConnection, PgRow};
use std::time::Instant;

/// Pins come from the deployment's protected mapping and independent field
/// catalogue. A store prepared for a different cluster is a different authority.
pub struct ManagedRequest<'a> {
    pub sql: &'a str,
    pub policy: &'a ManagedSqlPolicy,
    pub mapping_digest: &'a str,
    pub field_policy_digest: &'a str,
    pub deadline: Instant,
}

async fn actor(conn: &mut PgConnection) -> Result<String, Error> {
    // Match pg_ursus's effective principal, including quoted and numeric-only names.
    let (db, role): (i64, i64) = query_as(
        "SELECT pg_catalog.to_regdatabase(pg_catalog.quote_ident(pg_catalog.current_database()))::pg_catalog.oid::pg_catalog.int8,
                pg_catalog.to_regrole(pg_catalog.quote_ident(CURRENT_USER))::pg_catalog.oid::pg_catalog.int8",
    )
    .fetch_one(conn)
    .await?;
    if db <= 0 || role <= 0 {
        return Err(Error::Invalid("missing database or effective role"));
    }
    Ok(format!("Role::\"{db}/{role}\""))
}

fn bind(request: &ManagedRequest<'_>, principal: &str) -> Result<(), Error> {
    let managed = request.policy;
    let selected = managed.selection();
    let fixed = selected.request();
    if selected.mapping_digest() != request.mapping_digest
        || managed.field_policy_digest() != Some(request.field_policy_digest)
        || fixed.principal != principal
        || fixed.action != "Action::\"readSummary\""
        || fixed.resource_type != "Log"
        || !fixed
            .principal_attributes
            .as_object()
            .is_some_and(|values| values.is_empty())
    {
        return Err(Error::Invalid(
            "managed deployment, field policy or principal mismatch",
        ));
    }
    if managed
        .mapping()
        .values()
        .any(|name| !matches!(name.as_str(), "event_id" | "host_group" | "tier" | "label"))
    {
        return Err(Error::Invalid(
            "managed resource attributes require staged text columns",
        ));
    }
    Ok(())
}

/// Execute both statements against exactly the same materialized page, scope
/// and time window. A single record error discards every result. The host's
/// sink must check any independently revocable host entitlement and initiate
/// bounded, synchronous delivery before returning. A queued or asynchronous
/// transport needs its own protected delivery boundary.
///
/// PGU2 rechecks the full grant before the native transaction returns. The
/// independent managed store fences the actual synchronous delivery below.
pub async fn execute(
    conn: &mut PgConnection,
    case: &CasePage,
    access: &QueryAccess,
    request: ManagedRequest<'_>,
    deliver: impl FnOnce(&[PgRow]) -> Result<(), Error>,
) -> Result<(), Error> {
    bind(&request, &actor(conn).await?)?;
    let projection = columns(access)?;
    // The policy engine can inspect trusted staged text fields. Deny their
    // use in any analyst expression unless the independent field grant permits it.
    let forbidden = projection
        .available
        .iter()
        .filter(|name| !projection.allowed.contains(name))
        .cloned()
        .collect::<Vec<_>>();
    let native = ColumnAccess {
        allowed: projection.available.clone(),
        available: projection.available,
    };
    let plan = sqlguard::policy::compile_managed(
        request.sql,
        &access.scopes,
        Engine::Postgres,
        &native,
        &forbidden,
        request.policy,
    )
    .map_err(Error::Guard)?;
    let probe = lower_generated(&plan.error_probe_sql, 1)?;
    let query = lower_generated(&plan.query.sql, plan.query.sources)?;
    let selection = request.policy.selection();
    // Never hold the selection's exclusion across database I/O or store reentry.
    selection.fence(request.deadline.into()).await?.check()?;
    let rows = crate::execute(conn, case, access, &query, Some(&probe)).await?;
    let fence = selection.fence(request.deadline.into()).await?;
    fence.check()?;
    if Instant::now() >= request.deadline {
        return Err(Error::Invalid("managed delivery deadline elapsed"));
    }
    deliver(&rows)
}
