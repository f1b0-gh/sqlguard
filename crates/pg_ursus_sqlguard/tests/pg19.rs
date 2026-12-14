//! Opt-in PG19 acceptance against a governed native snapshot and private case facts.
//! URSUS_SQLGUARD_FIXTURE points to the owner-issued fixture described in the qualification receipt.
#[path = "support/literal.rs"]
mod literal;

use chrono::{DateTime, Utc};
use pg_ursus_sqlguard::{CasePage, CaseSlot, Error, PreparedPageQuery, QueryAccess, read_page};
use serde::Deserialize;
use sqlguard::Scope;
use sqlx_core::{
    column::Column, connection::Connection, error::Error as SqlError, query::query,
    query_scalar::query_scalar, row::Row,
};
use sqlx_postgres::{PgConnectOptions, PgConnection};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type SlotFact = (String, i64, String, String, Option<String>);

#[derive(Deserialize)]
struct Fixture {
    actor: String,
    other_actor: String,
    handle: String,
    proof: [u8; 32],
    slots: Vec<SlotFact>,
    coordinator: PathBuf,
    grants: PathBuf,
    barrier: PathBuf,
}

impl Fixture {
    fn hydrations(&self) -> TestResult<u64> {
        Ok(fs::read_to_string(self.barrier.join("hydrations"))?.parse()?)
    }

    fn page(&self) -> TestResult<CasePage> {
        let slots = self
            .slots
            .iter()
            .map(|(id, _, group, tier, label)| CaseSlot {
                occurrence_id: id.clone(),
                host_group: group.clone(),
                tier: tier.clone(),
                label: label.clone(),
            })
            .collect();
        Ok(CasePage {
            handle: Uuid::parse_str(&self.handle)?,
            proof: self.proof,
            slots,
        })
    }

    fn access(&self) -> TestResult<QueryAccess> {
        // Pin both ends to real native events, including one excluded upper-bound event.
        Ok(QueryAccess {
            scopes: vec![Scope {
                host_group: "dmz".into(),
                tier: "hot".into(),
            }],
            allowed: ["ordinal", "event_id", "ts", "label"]
                .map(str::to_owned)
                .to_vec(),
            window_start: timestamp(self.slots[8].1)?,
            window_end: timestamp(self.slots[24].1)?,
        })
    }
}

fn timestamp(micros: i64) -> TestResult<DateTime<Utc>> {
    DateTime::from_timestamp_micros(micros).ok_or_else(|| "invalid fixture timestamp".into())
}

async fn connect(role: &str) -> TestResult<PgConnection> {
    let opts = PgConnectOptions::new()
        .socket(std::env::var("PGHOST")?)
        .port(std::env::var("PGPORT")?.parse()?)
        .database(&std::env::var("PGDATABASE")?)
        .username(role);
    Ok(PgConnection::connect_with(&opts).await?)
}

const LIST: &str = "SELECT ordinal, event_id, ts, label FROM logs ORDER BY ordinal";
const ZERO: &str = "SELECT event_id FROM logs LIMIT 0";

fn native_deny<T>(outcome: Result<T, Error>) -> TestResult {
    let Err(Error::Database(e)) = outcome else {
        return Err("expected native authority to deny the entire operation".into());
    };
    assert_eq!(
        e.as_database_error().and_then(|err| err.code()).as_deref(),
        Some("42501")
    );
    Ok(())
}

async fn restricted_rows(db: &mut PgConnection, fixture: &Fixture) -> TestResult {
    let case = fixture.page()?;
    let access = fixture.access()?;
    let target: Vec<_> = fixture
        .slots
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            s.2 == "dmz"
                && s.3 == "hot"
                && s.1 >= access.window_start.timestamp_micros()
                && s.1 < access.window_end.timestamp_micros()
        })
        .collect();
    assert!(target.len() > 1 && target.iter().any(|(_, s)| s.4.is_none()));
    let mut fields = fixture.access()?;
    fields.allowed = vec!["event_id".into()];
    for value in [literal::VALUE, "a''b"] {
        let sql = literal::select_literal(value);
        let rows = read_page(db, &case, &fields, &sql).await?;
        assert_eq!(
            rows.len(),
            target.len(),
            "literal changed the scoped row set"
        );
        for row in rows {
            assert_eq!(row.try_get::<String, _>(0)?, value);
        }
    }
    let projection = "SELECT ordinal, lower(event_id) AS key, ts, label,
        'logs.events_ice_v' AS marker FROM logs ORDER BY ordinal";
    let rows = read_page(db, &case, &access, projection).await?;
    assert_eq!(rows.len(), target.len());
    for (row, (ordinal, slot)) in rows.iter().zip(&target) {
        assert_eq!(row.try_get::<i32, _>("ordinal")? as usize, *ordinal);
        assert!(row.try_get::<String, _>("key")? == slot.0.to_lowercase());
        assert_eq!(
            row.try_get::<DateTime<Utc>, _>("ts")?.timestamp_micros(),
            slot.1
        );
        assert!(row.try_get::<Option<String>, _>("label")? == slot.4);
        assert_eq!(row.try_get::<String, _>("marker")?, "logs.events_ice_v");
    }
    let repeated = "WITH q AS (SELECT ordinal FROM logs) SELECT ordinal FROM q
        UNION ALL SELECT ordinal FROM logs ORDER BY ordinal";
    let rows = read_page(db, &case, &access, repeated).await?;
    let actual: Vec<i32> = rows
        .iter()
        .map(|r| r.try_get(0))
        .collect::<Result<_, _>>()?;
    let expected: Vec<i32> = target.iter().flat_map(|(i, _)| [*i as i32; 2]).collect();
    assert!(actual == expected);

    let joined = "SELECT a.ordinal, b.event_id, b.label FROM logs AS a
        JOIN logs AS b ON a.ordinal = b.ordinal ORDER BY a.ordinal";
    let rows = read_page(db, &case, &access, joined).await?;
    assert_eq!(rows.len(), target.len());
    for (row, (ordinal, slot)) in rows.iter().zip(&target) {
        assert_eq!(row.try_get::<i32, _>("ordinal")? as usize, *ordinal);
        assert!(row.try_get::<String, _>("event_id")? == slot.0);
        assert!(row.try_get::<Option<String>, _>("label")? == slot.4);
    }

    let query = "SELECT count(*) AS n FROM logs";
    let mut count_access = fixture.access()?;
    count_access.allowed.clear();
    let rows = read_page(db, &case, &count_access, query).await?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].try_get::<i64, _>("n")?, target.len() as i64);
    count_access.scopes.clear();
    let empty = read_page(db, &case, &count_access, query).await?;
    assert_eq!(empty.len(), 1);
    assert_eq!(empty[0].try_get::<i64, _>("n")?, 0);
    assert!(read_page(db, &case, &access, ZERO).await?.is_empty());

    let prepared = PreparedPageQuery::prepare(LIST, &access)?;
    let mut shifted = fixture.access()?;
    shifted.window_start = shifted.window_end;
    shifted.window_end += chrono::Duration::microseconds(1);
    let list = prepared.read_page(db, &case, &shifted).await?;
    let fresh = read_page(db, &case, &shifted, LIST).await?;
    let ids = |rows: &[sqlx_postgres::PgRow]| -> Result<Vec<String>, SqlError> {
        rows.iter().map(|r| r.try_get("event_id")).collect()
    };
    assert_eq!(ids(&list)?, ids(&fresh)?);
    let mut other = connect(&fixture.other_actor).await?;
    native_deny(prepared.read_page(&mut other, &case, &access).await)?;
    other.close().await?;

    let wildcard = read_page(
        db,
        &case,
        &access,
        "SELECT * FROM logs ORDER BY ordinal LIMIT 1",
    )
    .await?;
    assert_eq!(wildcard.len(), 1);
    let columns: Vec<_> = wildcard[0].columns().iter().map(Column::name).collect();
    assert_eq!(columns, ["ordinal", "event_id", "ts", "label"]);

    let mut full = fixture.access()?;
    full.window_start = timestamp(fixture.slots[0].1)?;
    full.window_end = timestamp(fixture.slots[63].1 + 1)?;
    full.scopes = ["dmz", "data"]
        .into_iter()
        .flat_map(|group| {
            ["hot", "cold"].map(|tier| Scope {
                host_group: group.to_owned(),
                tier: tier.to_owned(),
            })
        })
        .collect();
    let union = "SELECT ordinal FROM logs UNION ALL SELECT ordinal FROM logs
        UNION ALL SELECT ordinal FROM logs UNION ALL SELECT ordinal FROM logs ORDER BY ordinal";
    let capped = read_page(db, &case, &full, union).await?;
    assert_eq!(capped.len(), 201);
    for (i, row) in capped.iter().enumerate() {
        assert_eq!(row.try_get::<i32, _>("ordinal")?, (i / 4) as i32);
    }
    Ok(())
}

// A throwing predicate can reveal a hidden label if PostgreSQL pushes it below
// the row policy. The fourth class is outside all three authorized scopes.
async fn predicate_errors_only_observe_authorized_rows(
    db: &mut PgConnection,
    fixture: &Fixture,
) -> TestResult {
    let case = fixture.page()?;
    let mut access = fixture.access()?;
    access.scopes = [("dmz", "hot"), ("dmz", "cold"), ("data", "hot")]
        .map(|(group, tier)| Scope {
            host_group: group.into(),
            tier: tier.into(),
        })
        .to_vec();
    access.window_start = timestamp(fixture.slots[0].1)?;
    access.window_end = timestamp(fixture.slots[63].1 + 1)?;
    let query = |label: &str| {
        format!(
            "SELECT event_id FROM logs WHERE 'x' LIKE 'x' ESCAPE CASE WHEN label = '{label}' THEN '!!' ELSE '' END"
        )
    };
    let rows = read_page(db, &case, &access, &query("tag-e003")).await?;
    assert_eq!(rows.len(), 48);
    match read_page(db, &case, &access, &query("tag-e000")).await {
        Err(Error::Database(e)) => assert_eq!(
            e.as_database_error().and_then(|d| d.code()).as_deref(),
            Some("22025")
        ),
        _ => return Err("expected the visible row to raise the native predicate error".into()),
    }
    Ok(())
}

async fn refusals(db: &mut PgConnection, fixture: &Fixture) -> TestResult {
    let case = fixture.page()?;
    let access = fixture.access()?;
    let before_refusals = fixture.hydrations()?;
    for query in [
        "SELECT host_group FROM logs",
        "SELECT event_id FROM logs WHERE tier='cold'",
        "SELECT count(*) FROM logs GROUP BY tier",
        "SELECT event_id FROM logs UNION ALL SELECT tier FROM logs",
        "SELECT event_id FROM logs.events_ice_v",
        "SELECT event_id FROM pgq_guard_accept_owner.facts",
        "SELECT proof FROM logs",
        "SELECT * FROM ursus.page('00000000-0000-0000-0000-000000000000',NULL)",
        "DELETE FROM logs",
        "SELECT event_id FROM logs; SELECT current_user",
    ] {
        match read_page(db, &case, &access, query).await {
            Err(Error::Database(_)) => return Err("untrusted query reached native SQL".into()),
            Ok(_) => return Err("accepted an unauthorized analyst query".into()),
            Err(_) => {}
        }
    }
    assert_eq!(fixture.hydrations()?, before_refusals);
    let mut mismatched = fixture.page()?;
    // Even LIMIT 0 must verify slots outside the restricted analyst window.
    mismatched.slots.swap(62, 63);
    assert!(read_page(db, &mismatched, &access, ZERO).await.is_err());
    let mut missing = fixture.page()?;
    missing.slots.pop();
    assert!(read_page(db, &missing, &access, ZERO).await.is_err());
    let mut wrong_proof = fixture.page()?;
    wrong_proof.proof[0] ^= 0x80;
    native_deny(read_page(db, &wrong_proof, &access, ZERO).await)?;
    let mut other = connect(&fixture.other_actor).await?;
    native_deny(read_page(&mut other, &case, &access, ZERO).await)?;
    other.close().await?;
    Ok(())
}

// The test-only reader forwards a real native hydration, and holds the second
// complete reply when armed. Revocation then races neither wall time nor input size.
fn revoke_before_delivery(
    fixture: &Fixture,
) -> TestResult<std::thread::JoinHandle<io::Result<()>>> {
    let barrier = fixture.barrier.clone();
    let coordinator = fixture.coordinator.clone();
    let grants = fixture.grants.clone();
    let handle = fixture.handle.clone();
    for marker in ["arrived", "allow"] {
        let path = barrier.join(marker);
        if path.try_exists()? {
            fs::remove_file(path)?;
        }
    }
    fs::write(barrier.join("arm"), "2")?;
    Ok(std::thread::spawn(move || {
        let until = Instant::now() + Duration::from_secs(8);
        while !barrier.join("arrived").try_exists()? {
            if Instant::now() >= until {
                return Err(io::Error::other(
                    "second native result did not reach delivery",
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let status = Command::new(coordinator)
            .arg("revoke")
            .arg(grants)
            .arg(handle)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        fs::write(barrier.join("allow"), "")?;
        if !status?.success() {
            return Err(io::Error::other("test grant revocation failed"));
        }
        Ok(())
    }))
}

#[tokio::test]
#[ignore = "requires a private PG19 postmaster, live governed native reader and owner-issued case"]
async fn scoped_query_and_final_authority() -> TestResult {
    let path = std::env::var("URSUS_SQLGUARD_FIXTURE")?;
    let fixture: Fixture = serde_json::from_slice(&fs::read(path)?)?;
    assert_eq!(fixture.slots.len(), 64);
    let mut db = connect(&fixture.actor).await?;
    let opaque = query("SELECT event_id FROM pgq_guard_accept_owner.facts")
        .fetch_all(&mut db)
        .await;
    assert_eq!(
        opaque
            .err()
            .and_then(|e| e.as_database_error()?.code().map(|c| c.into_owned()))
            .as_deref(),
        Some("42501")
    );
    query("SET search_path = pgq_guard_accept_decoy, pg_temp, pg_catalog")
        .execute(&mut db)
        .await?;
    let decoy: String = query_scalar("SELECT lower('MIXED'::text)")
        .fetch_one(&mut db)
        .await?;
    assert_eq!(decoy, "decoy");
    predicate_errors_only_observe_authorized_rows(&mut db, &fixture).await?;
    restricted_rows(&mut db, &fixture).await?;
    refusals(&mut db, &fixture).await?;
    let repeated: Fixture =
        serde_json::from_slice(&fs::read(std::env::var("URSUS_SQLGUARD_REPEAT_FIXTURE")?)?)?;
    assert_eq!(repeated.slots.len(), 3);
    assert!(
        repeated.slots[0].0 == repeated.slots[1].0 && repeated.slots[0].4 != repeated.slots[1].4
    );
    let access = fixture.access()?;
    let mut duplicates = repeated.page()?;
    let projection = "SELECT ordinal, event_id, ts, label FROM logs ORDER BY ordinal";
    let rows = read_page(&mut db, &duplicates, &access, projection).await?;
    assert_eq!(rows.len(), 3);
    for (ordinal, (row, fact)) in rows.iter().zip(&repeated.slots).enumerate() {
        assert_eq!(row.try_get::<i32, _>("ordinal")? as usize, ordinal);
        assert!(row.try_get::<String, _>("event_id")? == fact.0);
        assert_eq!(
            row.try_get::<DateTime<Utc>, _>("ts")?.timestamp_micros(),
            fact.1
        );
        assert!(row.try_get::<Option<String>, _>("label")? == fact.4);
    }
    let before = fixture.hydrations()?;
    duplicates.slots[1].tier = "cold".into();
    assert!(matches!(
        read_page(&mut db, &duplicates, &access, ZERO).await,
        Err(Error::Invalid(_))
    ));
    assert_eq!(fixture.hydrations()?, before);
    let count_fixture: Fixture =
        serde_json::from_slice(&fs::read(std::env::var("URSUS_SQLGUARD_COUNT_FIXTURE")?)?)?;
    assert!(count_fixture.actor == fixture.actor && count_fixture.handle != fixture.handle);
    for (f, query) in [
        (&fixture, ZERO),
        (&count_fixture, "SELECT count(*) FROM logs"),
    ] {
        let case = f.page()?;
        let access = f.access()?;
        let revoke = revoke_before_delivery(f)?;
        let delivery = if query == ZERO {
            read_page(&mut db, &case, &access, query).await
        } else {
            PreparedPageQuery::prepare(query, &access)?
                .read_page(&mut db, &case, &access)
                .await
        };
        revoke
            .join()
            .map_err(|_| "test revocation thread stopped")??;
        native_deny(delivery)?;
        native_deny(read_page(&mut db, &case, &access, query).await)?;
    }
    let restored: String = query_scalar("SHOW search_path").fetch_one(&mut db).await?;
    assert_eq!(restored, "pgq_guard_accept_decoy, pg_temp, pg_catalog");
    db.close().await?;
    Ok(())
}

#[derive(serde::Serialize)]
struct TimedWave {
    round: usize,
    analysts: usize,
    wave_us: u64,
    request_us: Vec<u64>,
}

async fn timed_rows(
    db: &mut PgConnection,
    case: &CasePage,
    access: &QueryAccess,
    expected: &[(i32, &SlotFact)],
    prepared: Option<&PreparedPageQuery>,
) -> TestResult<u64> {
    let start = Instant::now();
    let rows = match prepared {
        Some(plan) => plan.read_page(db, case, access).await?,
        None => read_page(db, case, access, LIST).await?,
    };
    let actual: Vec<_> = rows
        .iter()
        .map(|r| {
            Ok::<_, SqlError>((
                r.try_get::<i32, _>("ordinal")?,
                r.try_get::<String, _>("event_id")?,
                r.try_get::<DateTime<Utc>, _>("ts")?.timestamp_micros(),
                r.try_get::<Option<String>, _>("label")?,
            ))
        })
        .collect::<Result<_, _>>()?;
    let elapsed = start.elapsed().as_micros().try_into()?;
    assert_eq!(actual.len(), expected.len());
    for (row, (ordinal, slot)) in actual.iter().zip(expected) {
        assert!(row.0 == *ordinal && row.1 == slot.0 && row.2 == slot.1 && row.3 == slot.4);
    }
    Ok(elapsed)
}

/// Each wave polls independent socket connections together and includes result
/// checking in wave completion. Per-request latency ends after typed row decoding.
#[tokio::test]
#[ignore = "requires eight private analyst grants and a live persistent native reader"]
async fn simultaneous_analysts() -> TestResult {
    let fixtures: Vec<Fixture> =
        serde_json::from_slice(&fs::read(std::env::var("URSUS_SQLGUARD_TIMING_FIXTURE")?)?)?;
    assert_eq!(fixtures.len(), 8);
    let unique: std::collections::BTreeSet<_> = fixtures.iter().map(|f| f.actor.as_str()).collect();
    assert_eq!(unique.len(), 8);
    let mut connections = Vec::new();
    let mut cases = Vec::new();
    let mut scopes = Vec::new();
    let mut oracles = Vec::new();
    for f in &fixtures {
        assert_eq!(f.slots.len(), 64);
        connections.push(connect(&f.actor).await?);
        cases.push(f.page()?);
        let scope = f.access()?;
        let expected: Vec<_> = f
            .slots
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.2 == "dmz"
                    && s.3 == "hot"
                    && s.1 >= scope.window_start.timestamp_micros()
                    && s.1 < scope.window_end.timestamp_micros()
            })
            .map(|(i, s)| (i as i32, s))
            .collect();
        assert_eq!(expected.len(), 4);
        scopes.push(scope);
        oracles.push(expected);
    }
    let prepared = match std::env::var("URSUS_SQLGUARD_PREPARED") {
        Ok(mode) if mode == "1" => scopes
            .iter()
            .map(|scope| PreparedPageQuery::prepare(LIST, scope))
            .collect::<Result<Vec<_>, _>>()?,
        Err(std::env::VarError::NotPresent) => Vec::new(),
        _ => return Err("expected URSUS_SQLGUARD_PREPARED=1 or unset".into()),
    };
    let mut waves = Vec::new();
    for round in 0..=20 {
        for step in 0..3 {
            let analysts = [1, 4, 8][(round + step) % 3];
            let start = Instant::now();
            let requests = connections[..analysts]
                .iter_mut()
                .enumerate()
                .map(|(i, db)| timed_rows(db, &cases[i], &scopes[i], &oracles[i], prepared.get(i)));
            let request_us = futures_util::future::try_join_all(requests).await?;
            waves.push(TimedWave {
                round,
                analysts,
                wave_us: start.elapsed().as_micros().try_into()?,
                request_us,
            });
        }
    }
    for db in connections {
        db.close().await?;
    }
    fs::write(
        std::env::var("URSUS_SQLGUARD_TIMING_OUTPUT")?,
        serde_json::to_vec(&waves)?,
    )?;
    Ok(())
}
