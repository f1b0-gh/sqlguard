#![cfg(feature = "managed-qualification")]

#[path = "support/literal.rs"]
mod literal;

use chrono::DateTime;
use lo_pdp::compiler::FixedRequest;
use lo_pdp_sdk::{
    CompilerMapping, CompilerRequest, DeploymentContract, ManagedCompiler, ManagedDeployment,
    ManagementCaller,
};
use lo_policy_journal::evidence::PolicyEvidenceReference;
use lo_storage_slate_core::{
    object_store::memory::InMemory,
    policy::{Clock, Config, Error as StoreError, PolicyStore},
    protection::Aes256Gcm,
};
use pg_ursus_sqlguard::{
    CasePage, CaseSlot, Error, QueryAccess,
    managed::{ManagedRequest, execute},
};
use serde::Deserialize;
use serde_json::json;
use sqlguard::Scope;
use sqlguard_policy::managed::ManagedSqlPolicy;
use sqlx_core::{connection::Connection, query::query, query_as::query_as, row::Row};
use sqlx_postgres::{PgConnectOptions, PgConnection, PgSslMode};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const FIELDS: &str = "d362961c3796d4ffba4aa194ee70f57a9ef20ec3a58dd48ab9ba7ce4866bde3f";
const SCHEMA: &str = "entity Role; entity Log { label: String, tier: String }; action readSummary appliesTo { principal: Role, resource: Log, context: {} };";

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn unix_seconds(&self) -> Result<u64, StoreError> {
        Ok(self.0.load(Ordering::SeqCst))
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

struct Selection {
    clock: Arc<TestClock>,
    store: PolicyStore,
    deployment: ManagedDeployment,
    mapping: CompilerMapping,
    managed: ManagedSqlPolicy,
}

async fn selection(principal: String) -> TestResult<Selection> {
    let clock = Arc::new(TestClock(AtomicU64::new(100)));
    let store = PolicyStore::provision(
        Arc::new(InMemory::new()),
        Config::new("managed-page", [8; 32]),
        Arc::new(Aes256Gcm::new([4; 32])?),
        clock.clone(),
        deadline().into(),
    )
    .await?;
    let mapping_source = serde_json::to_vec(&json!({
        "version":1,"schema":SCHEMA,"resource_type":"Log","host_binding":{
            "version":2,"field_policy_digest":FIELDS,"relation":"logs.events_ice_v",
            "semantics":"soc-log-text-v1","attributes":{"label":"label","tier":"tier"}
        }
    }))?;
    let mapping = CompilerMapping::from_host_document(&mapping_source)?;
    let mut contracts = Vec::new();
    let mut final_deployment = None;
    for (name, source) in [
        (
            "nonsecret",
            "permit(principal,action,resource); forbid(principal,action,resource) when { resource.label == \"tag-e008\" };",
        ),
        (
            "hot",
            "permit(principal,action,resource) when { resource.tier == \"hot\" };",
        ),
    ] {
        let doc = json!({"version":1,"expires_at":200,"policy":{"kind":"cedar","schema":SCHEMA,"source":source}});
        let bytes = serde_json::to_vec(&json!({"version":1,"policy_id":name,"purpose":"business",
            "policy_scope":{"tenant":"lab","audience":format!("https://example.test/{name}")},
            "activation_scope":{"tenant":"lab","audience":format!("https://example.test/{name}/active")},
            "editors":["editor"],"activators":["activator"],"consumers":["page"],
            "valid_until":300,"mapping_digest":mapping.digest(),"template":doc}))?;
        let contract = DeploymentContract::from_document(&bytes)?;
        let mut manager = ManagedDeployment::new(store.clone(), contract, clock.clone())?;
        manager.provision("init", 150, deadline().into()).await?;
        let revision = manager
            .publish(
                &ManagementCaller::from_authenticated_host("editor", 250)?,
                None,
                "publish",
                &serde_json::to_vec(&doc)?,
                150,
                deadline().into(),
            )
            .await?;
        manager
            .activate(
                &ManagementCaller::from_authenticated_host("activator", 250)?,
                0,
                "active",
                Some(PolicyEvidenceReference {
                    revision: revision.revision,
                    digest: revision.digest,
                }),
                150,
                deadline().into(),
            )
            .await?;
        contracts.push(DeploymentContract::from_document(&bytes)?);
        final_deployment = Some(manager);
    }
    let compiler = ManagedCompiler::new(
        store.clone(),
        contracts,
        CompilerMapping::from_host_document(&mapping_source)?,
        "page",
    )?;
    let request = CompilerRequest::from_authenticated_host(
        FixedRequest {
            principal,
            principal_attributes: json!({}),
            action: "Action::\"readSummary\"".into(),
            resource_type: "Log".into(),
        },
        100,
        180,
    )?;
    let managed = ManagedSqlPolicy::new(
        compiler.prepare(&request, deadline().into()).await?,
        &mapping,
    )?;
    Ok(Selection {
        clock,
        store,
        deployment: final_deployment.ok_or("missing fixture policy")?,
        mapping,
        managed,
    })
}

#[derive(Deserialize)]
struct Fixture {
    actor: String,
    other_actor: String,
    handle: String,
    proof: [u8; 32],
    slots: Vec<(String, i64, String, String, Option<String>)>,
}

fn window(start: i64, end: i64) -> TestResult<QueryAccess> {
    Ok(QueryAccess {
        scopes: vec![Scope {
            host_group: "dmz".into(),
            tier: "hot".into(),
        }],
        allowed: vec!["event_id".into()],
        window_start: DateTime::from_timestamp_micros(start).ok_or("invalid start")?,
        window_end: DateTime::from_timestamp_micros(end).ok_or("invalid end")?,
    })
}

/// Requires the private native PG19 case fixture documented in the qualification evidence.
#[tokio::test]
#[ignore = "requires PG_URSUS_MANAGED_FIXTURE and a live governed PG19 server"]
async fn managed_pgu2_disclosure() -> TestResult {
    let fixture: Fixture =
        serde_json::from_slice(&std::fs::read(std::env::var("PG_URSUS_MANAGED_FIXTURE")?)?)?;
    let options = PgConnectOptions::new()
        .socket(std::env::var("PGHOST")?)
        .ssl_mode(PgSslMode::Disable)
        .port(std::env::var("PGPORT")?.parse()?)
        .database(&std::env::var("PGDATABASE")?);
    let mut conn = PgConnection::connect_with(&options.username(&std::env::var("PGUSER")?)).await?;
    let role_switch = "SELECT pg_catalog.set_config('role',$1,false)";
    query(role_switch)
        .bind(&fixture.actor)
        .execute(&mut conn)
        .await?;
    let (database,role):(i64,i64)=query_as("SELECT d.oid::bigint,r.oid::bigint FROM pg_catalog.pg_database d, pg_catalog.pg_roles r WHERE d.datname OPERATOR(pg_catalog.=) pg_catalog.current_database() AND r.rolname OPERATOR(pg_catalog.=) CURRENT_USER").fetch_one(&mut conn).await?;
    let mut select = selection(format!("Role::\"{database}/{role}\"")).await?;
    let case = CasePage {
        handle: Uuid::parse_str(&fixture.handle)?,
        proof: fixture.proof,
        slots: fixture
            .slots
            .iter()
            .map(|(id, _, group, tier, label)| CaseSlot {
                occurrence_id: id.clone(),
                host_group: group.clone(),
                tier: tier.clone(),
                label: label.clone(),
            })
            .collect(),
    };
    let trusted = |sql| ManagedRequest {
        sql,
        policy: &select.managed,
        mapping_digest: select.mapping.digest(),
        field_policy_digest: FIELDS,
        deadline: deadline(),
    };
    let analyst_sql = "SELECT event_id FROM logs ORDER BY event_id";
    let mut narrow = window(-256, -252)?;
    // The second layer must remove the in-scope cold e001 row.
    narrow.scopes.push(Scope {
        host_group: "dmz".into(),
        tier: "cold".into(),
    });
    let mut positive = Vec::<String>::new();
    execute(&mut conn, &case, &narrow, trusted(analyst_sql), |rows| {
        for row in rows {
            positive.push(row.try_get(0)?);
        }
        Ok(())
    })
    .await?;
    assert_eq!(positive, ["e000"]);
    let literal_query = literal::select_literal(literal::VALUE);
    execute(&mut conn, &case, &narrow, trusted(&literal_query), |rows| {
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].try_get::<String, _>(0)?, literal::VALUE);
        Ok(())
    })
    .await?;
    // The other mandatory layer forbids e008 despite the hot-tier permit.
    execute(
        &mut conn,
        &case,
        &window(-248, -247)?,
        trusted(analyst_sql),
        |rows| {
            assert!(rows.is_empty());
            Ok(())
        },
    )
    .await?;
    let mut released = 0;
    let refused = execute(
        &mut conn,
        &case,
        &narrow,
        trusted("SELECT label FROM logs"),
        |_| {
            released += 1;
            Ok(())
        },
    )
    .await;
    assert!(matches!(refused, Err(Error::Guard(_))));
    let filtered = execute(
        &mut conn,
        &case,
        &window(-256, -240)?,
        trusted("SELECT event_id FROM logs WHERE event_id='no-such-event' LIMIT 0"),
        |_| {
            released += 1;
            Ok(())
        },
    )
    .await;
    assert!(matches!(
        filtered,
        Err(Error::Invalid("managed policy reported a record error"))
    ));
    let mut incorrect = trusted(analyst_sql);
    incorrect.mapping_digest = FIELDS;
    assert!(matches!(
        execute(&mut conn, &case, &narrow, incorrect, |_| {
            released += 1;
            Ok(())
        })
        .await,
        Err(Error::Invalid(_))
    ));
    query(role_switch)
        .bind(&fixture.other_actor)
        .execute(&mut conn)
        .await?;
    assert!(matches!(
        execute(&mut conn, &case, &narrow, trusted(analyst_sql), |_| {
            released += 1;
            Ok(())
        })
        .await,
        Err(Error::Invalid(_))
    ));
    query(role_switch)
        .bind(&fixture.actor)
        .execute(&mut conn)
        .await?;
    let revoke = async {
        select
            .deployment
            .activate(
                &ManagementCaller::from_authenticated_host("activator", 250)?,
                1,
                "revoke",
                None,
                150,
                deadline().into(),
            )
            .await?;
        Ok::<(), lo_pdp_sdk::Error>(())
    };
    if let Some(dir) = std::env::var_os("PG_URSUS_MANAGED_COMMIT_BARRIER") {
        // The qualification proxy holds the backend's COMMIT acknowledgement
        // after both PGU2 reads. Change the managed owner before delivery.
        let barrier = std::path::PathBuf::from(dir);
        std::fs::write(barrier.join("arm"), b"")?;
        let native = execute(&mut conn, &case, &narrow, trusted(analyst_sql), |_| {
            released += 1;
            Ok(())
        });
        let rotation = async {
            let end = deadline();
            while !barrier.join("arrived").try_exists()? {
                if Instant::now() >= end {
                    return Err("PostgreSQL commit barrier timed out".into());
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let result = revoke.await;
            std::fs::write(barrier.join("allow"), b"")?;
            result?;
            Ok::<(), Box<dyn std::error::Error>>(())
        };
        let (disclosure, changed) = tokio::join!(native, rotation);
        changed?;
        assert!(matches!(disclosure, Err(Error::Managed(_))));
    } else {
        revoke.await?;
    }
    assert!(matches!(
        execute(&mut conn, &case, &narrow, trusted(analyst_sql), |_| {
            released += 1;
            Ok(())
        })
        .await,
        Err(Error::Managed(_))
    ));
    assert_eq!(released, 0);
    select.store.close().await?;
    let expiring = selection(format!("Role::\"{database}/{role}\"")).await?;
    expiring.clock.0.store(180, Ordering::SeqCst);
    let expired = ManagedRequest {
        sql: analyst_sql,
        policy: &expiring.managed,
        mapping_digest: expiring.mapping.digest(),
        field_policy_digest: FIELDS,
        deadline: deadline(),
    };
    assert!(matches!(
        execute(&mut conn, &case, &narrow, expired, |_| {
            released += 1;
            Ok(())
        })
        .await,
        Err(Error::Managed(_))
    ));
    assert_eq!(released, 0);
    expiring.store.close().await?;
    Ok(())
}
