//! Execute SQLGuard's restricted logical logs SQL against one governed pg_ursus summary page.
#![forbid(unsafe_code)]
#[cfg(feature = "managed-policy")]
pub mod managed;
mod source;

use chrono::{DateTime, Utc};
use futures_util::TryStreamExt;
use sqlguard::{ColumnAccess, Engine, Scope};
use sqlx_core::{
    connection::Connection, error::Error as SqlError, query::query as pg_query, query_as::query_as,
    raw_sql::raw_sql, row::Row, value::ValueRef,
};
use sqlx_postgres::{PgConnection, PgRow};
use thiserror::Error;
use uuid::Uuid;

use source::lower_generated;

/// Why a case page or its query cannot be used.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidCase {
    #[error("expected a nonempty microsecond UTC window")]
    TimeWindow,
    #[error("invalid column ceiling")]
    ColumnCeiling,
    #[error("prepare the SELECT again after query permissions change")]
    PermissionsChanged,
    #[error("case page exceeds 64 slots")]
    SlotCount,
    #[error("unsupported case metadata")]
    Metadata,
    #[error("conflicting classifications for repeated occurrence")]
    ConflictingClassification,
    #[error("expected an issued case handle")]
    CaseHandle,
    #[error("case-page execution requires an idle connection")]
    BusyConnection,
    #[error("slot metadata differs from the authorized page")]
    PageMetadata,
    #[error("managed policy reported a record error")]
    RecordError,
    #[error("SQLGuard result exceeds output bounds")]
    ResultBounds,
    #[error("SQLGuard result exceeds two MiB")]
    ResultBytes,
    #[error("authorized page changed before delivery")]
    PageChanged,
    #[error("missing database or effective role")]
    MissingIdentity,
    #[error("managed deployment, field policy or principal mismatch")]
    DeploymentMismatch,
    #[error("managed resource attributes require staged text columns")]
    AttributeType,
    #[error("managed delivery deadline elapsed")]
    Deadline,
    #[error("expected one compiler-generated SELECT")]
    GeneratedSelect,
    #[error("reserved case-page CTE name")]
    ReservedCte,
    #[error("unexpected SQLGuard source")]
    Source,
    #[error("unexpected SQLGuard source count")]
    SourceCount,
    #[error("missing CTEs")]
    MissingCtes,
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("SQLGuard rejected the query: {0}")]
    Guard(#[source] sqlguard::Error),
    #[error("invalid case-page query: {0}")]
    Invalid(#[source] InvalidCase),
    #[error("cannot bind the SQLGuard source")]
    Parse(#[from] sqlparser::parser::ParserError),
    #[error("PostgreSQL case-page query failed")]
    Database(#[from] SqlError),
    #[cfg(feature = "managed-policy")]
    #[error("managed SQL policy authority failed")]
    Managed(#[from] lo_pdp_sdk::Error),
}

/// Metadata resolved by the case owner for each *ordered* occurrence in the issued grant.
/// Group and tier describe the original event, independently of the requesting actor's scopes.
pub struct CaseSlot {
    pub occurrence_id: String,
    pub host_group: String,
    pub tier: String,
    pub label: Option<String>,
}

/// Trusted issuer input. Resolve a governed handle, its proof and its own immutable
/// case revision's slot metadata together. Never deserialize this from analyst SQL input.
pub struct CasePage {
    pub handle: Uuid,
    pub proof: [u8; 32],
    pub slots: Vec<CaseSlot>,
}

/// Trusted actor ceiling. The caller derives this from its current authorization decision.
pub struct QueryAccess {
    pub scopes: Vec<Scope>,
    pub allowed: Vec<String>,
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
}

const FIELDS: [&str; 6] = ["ordinal", "event_id", "ts", "host_group", "tier", "label"];
const PAGE: &str = "SELECT ordinal, occurrence_id, event_time FROM ursus.page($1::pg_catalog.uuid, $2::ursus.page_proof) ORDER BY ordinal";
type Event = (i32, String, DateTime<Utc>);

fn validate_window(access: &QueryAccess) -> Result<(), Error> {
    if access.window_start >= access.window_end
        || !access
            .window_start
            .timestamp_subsec_nanos()
            .is_multiple_of(1000)
        || !access
            .window_end
            .timestamp_subsec_nanos()
            .is_multiple_of(1000)
    {
        return Err(Error::Invalid(InvalidCase::TimeWindow));
    }
    Ok(())
}

pub(crate) fn columns(access: &QueryAccess) -> Result<ColumnAccess, Error> {
    validate_window(access)?;
    if access.allowed.iter().any(|s| !FIELDS.contains(&s.as_str()))
        || access
            .allowed
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != access.allowed.len()
    {
        return Err(Error::Invalid(InvalidCase::ColumnCeiling));
    }
    Ok(ColumnAccess {
        available: FIELDS.map(String::from).to_vec(),
        allowed: access.allowed.clone(),
    })
}

fn compile(analyst_sql: &str, access: &QueryAccess) -> Result<String, Error> {
    let plan = sqlguard::compile_with_columns(
        analyst_sql,
        &access.scopes,
        Engine::Postgres,
        &columns(access)?,
    )
    .map_err(Error::Guard)?;
    lower_generated(&plan.sql, plan.sources)
}

/// A caller-owned compiled SELECT for repeated, unmanaged SQLGuard reads.
/// The caller supplies its current authorization on every read. Scopes and columns
/// are fixed in the compiled SQL. Time bounds are parameters and may change per read.
pub struct PreparedPageQuery {
    query: String,
    scopes: Vec<Scope>,
    allowed: Vec<String>,
}

impl PreparedPageQuery {
    pub fn prepare(analyst_sql: &str, access: &QueryAccess) -> Result<Self, Error> {
        let query = compile(analyst_sql, access)?;
        Ok(Self {
            query,
            scopes: access.scopes.clone(),
            allowed: access.allowed.clone(),
        })
    }

    fn check_access(&self, current: &QueryAccess) -> Result<(), Error> {
        validate_window(current)?;
        let scopes_match = self.scopes.len() == current.scopes.len()
            && self
                .scopes
                .iter()
                .zip(&current.scopes)
                .all(|(stored, live)| {
                    stored.host_group == live.host_group && stored.tier == live.tier
                });
        if self.allowed != current.allowed || !scopes_match {
            return Err(Error::Invalid(InvalidCase::PermissionsChanged));
        }
        Ok(())
    }

    /// Hydrate and verify the current case, execute with its current window, and
    /// recheck the complete native page before allowing the result to leave.
    pub async fn read_page(
        &self,
        conn: &mut PgConnection,
        case: &CasePage,
        current: &QueryAccess,
    ) -> Result<Vec<PgRow>, Error> {
        self.check_access(current)?;
        execute(conn, case, current, &self.query, None).await
    }
}

/// Compile an analyst SELECT before issuing a native read. The result is
/// buffered through a second PGU2 authorization and returned to the trusted caller.
pub async fn read_page(
    conn: &mut PgConnection,
    case: &CasePage,
    access: &QueryAccess,
    analyst_sql: &str,
) -> Result<Vec<PgRow>, Error> {
    let query = compile(analyst_sql, access)?;
    execute(conn, case, access, &query, None).await
}

async fn events(conn: &mut PgConnection, case: &CasePage) -> Result<Vec<Event>, Error> {
    Ok(query_as(PAGE)
        .bind(case.handle)
        .bind(case.proof.as_slice())
        .fetch_all(conn)
        .await?)
}

fn validate_slots(slots: &[CaseSlot]) -> Result<(), Error> {
    if slots.len() > 64 {
        return Err(Error::Invalid(InvalidCase::SlotCount));
    }
    let mut classes = std::collections::BTreeMap::new();
    for s in slots {
        if s.occurrence_id.is_empty()
            || s.occurrence_id.len() > 256
            || s.occurrence_id.contains('\0')
            || !matches!(s.host_group.as_str(), "dmz" | "data")
            || !matches!(s.tier.as_str(), "hot" | "cold")
            || s.label
                .as_ref()
                .is_some_and(|t| t.len() > 4096 || t.contains('\0'))
        {
            return Err(Error::Invalid(InvalidCase::Metadata));
        }
        let class = (s.host_group.as_str(), s.tier.as_str());
        if classes
            .insert(s.occurrence_id.as_str(), class)
            .is_some_and(|prior| prior != class)
        {
            return Err(Error::Invalid(InvalidCase::ConflictingClassification));
        }
    }
    Ok(())
}

pub(crate) async fn execute(
    conn: &mut PgConnection,
    case: &CasePage,
    access: &QueryAccess,
    query: &str,
    probe: Option<&str>,
) -> Result<Vec<PgRow>, Error> {
    if case.handle.is_nil() {
        return Err(Error::Invalid(InvalidCase::CaseHandle));
    }
    validate_slots(&case.slots)?;
    if conn.is_in_transaction() {
        return Err(Error::Invalid(InvalidCase::BusyConnection));
    }
    let mut tx = conn.begin().await?;
    raw_sql(
        "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY;
        SET LOCAL search_path=pg_catalog,pg_temp; SET LOCAL row_security=on;
        SET LOCAL timezone='UTC'; SET LOCAL statement_timeout='5s'",
    )
    .execute(&mut *tx)
    .await?;
    let page = events(&mut tx, case).await?;
    if page.len() != case.slots.len()
        || page
            .iter()
            .zip(&case.slots)
            .enumerate()
            .any(|(i, ((ordinal, id, _), slot))| {
                usize::try_from(*ordinal) != Ok(i) || *id != slot.occurrence_id
            })
    {
        return Err(Error::Invalid(InvalidCase::PageMetadata));
    }
    let ids: Vec<_> = page.iter().map(|(_, id, _)| id.as_str()).collect();
    let times: Vec<_> = page.iter().map(|(_, _, ts)| *ts).collect();
    let hosts: Vec<_> = case.slots.iter().map(|s| s.host_group.as_str()).collect();
    let tiers: Vec<_> = case.slots.iter().map(|s| s.tier.as_str()).collect();
    let labels: Vec<_> = case.slots.iter().map(|s| s.label.as_deref()).collect();
    let bind = |sql| {
        pg_query(sql)
            .bind(access.window_start)
            .bind(access.window_end)
            .bind(&ids)
            .bind(&times)
            .bind(&hosts)
            .bind(&tiers)
            .bind(&labels)
    };
    if let Some(probe) = probe
        && bind(probe).fetch_optional(&mut *tx).await?.is_some()
    {
        return Err(Error::Invalid(InvalidCase::RecordError));
    }
    let mut rows = Vec::new();
    let mut bytes = 0usize;
    {
        let mut stream = bind(query).fetch(&mut *tx);
        while let Some(row) = stream.try_next().await? {
            if rows.len() >= 201 || row.len() > 256 {
                return Err(Error::Invalid(InvalidCase::ResultBounds));
            }
            for i in 0..row.len() {
                let v = row.try_get_raw(i)?;
                if !v.is_null() {
                    bytes = bytes.saturating_add(v.as_bytes().map_err(SqlError::Decode)?.len());
                }
            }
            if bytes > 2 * 1024 * 1024 {
                return Err(Error::Invalid(InvalidCase::ResultBytes));
            }
            rows.push(row);
        }
    }
    if events(&mut tx, case).await? != page {
        return Err(Error::Invalid(InvalidCase::PageChanged));
    }
    tx.commit().await?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn prepared_plan_rechecks_each_ceiling_and_binds_the_current_window() -> Result<(), Error> {
        let start = DateTime::UNIX_EPOCH;
        let mut access = QueryAccess {
            allowed: vec!["event_id".into()],
            scopes: vec![Scope {
                host_group: "dmz".into(),
                tier: "hot".into(),
            }],
            window_start: start,
            window_end: start + chrono::Duration::seconds(1),
        };
        assert!(matches!(
            PreparedPageQuery::prepare("SELECT label FROM logs", &access),
            Err(Error::Guard(sqlguard::Error::Denied(
                sqlguard::Denial::ColumnAccess
            )))
        ));
        let plan = PreparedPageQuery::prepare("SELECT event_id FROM logs", &access)?;
        plan.check_access(&access)?;
        access.window_start += chrono::Duration::seconds(10);
        access.window_end += chrono::Duration::seconds(10);
        plan.check_access(&access)?;
        access.window_end += chrono::Duration::nanoseconds(1);
        assert!(matches!(
            plan.check_access(&access),
            Err(Error::Invalid(InvalidCase::TimeWindow))
        ));
        access.window_end -= chrono::Duration::nanoseconds(1);
        access.scopes[0].tier = "cold".into();
        assert!(matches!(
            plan.check_access(&access),
            Err(Error::Invalid(InvalidCase::PermissionsChanged))
        ));
        access.scopes[0].tier = "hot".into();
        access.allowed.clear();
        assert!(matches!(
            plan.check_access(&access),
            Err(Error::Invalid(InvalidCase::PermissionsChanged))
        ));
        Ok(())
    }

    #[test]
    fn repeated_events_share_classification_and_can_have_different_case_labels() {
        let slot = |host: &str, label: &str| CaseSlot {
            occurrence_id: "one-event".into(),
            host_group: host.into(),
            tier: "hot".into(),
            label: Some(label.into()),
        };
        assert!(validate_slots(&[slot("dmz", "first"), slot("dmz", "second")]).is_ok());
        assert!(validate_slots(&[slot("dmz", "first"), slot("data", "second")]).is_err());
    }
}
