//! Create, issue and close the isolated native case used by the PG19 integration tests.
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sqlx_core::{
    connection::Connection, query::query, query_as::query_as, query_scalar::query_scalar,
    raw_sql::raw_sql,
};
use sqlx_postgres::{PgConnectOptions, PgConnection};
use std::env;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use uuid::Uuid;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
type Slot = (String, i64, String, String, Option<String>);
const REVISIONS: [&str; 2] = ["sqlguard/full", "sqlguard/repeated"];
const CLASSES: [(&str, &str); 4] = [
    ("dmz", "hot"),
    ("dmz", "cold"),
    ("data", "hot"),
    ("data", "cold"),
];
const ACTORS: usize = 8;

struct Environment {
    root: PathBuf,
    coordinator: PathBuf,
    reader: PathBuf,
    owner: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct Catalog {
    catalog_name: String,
    catalog_db: PathBuf,
    table: String,
    warehouse: PathBuf,
    snapshot_id: i64,
}

#[derive(Serialize, Deserialize)]
struct Claim {
    claim_id: String,
    case_revision: String,
    table_uuid: String,
    snapshot_id: i64,
}

#[derive(Serialize, Deserialize)]
struct Principals {
    database: i64,
    actors: Vec<i64>,
}

#[derive(Deserialize)]
struct Identity {
    table_uuid: String,
    snapshot_id: i64,
}

#[derive(Deserialize)]
struct Binding {
    handle: String,
    proof_hex: String,
}

#[derive(Serialize)]
struct Document<'a> {
    actor: String,
    other_actor: String,
    handle: String,
    proof: [u8; 32],
    slots: &'a [Slot],
    barrier: PathBuf,
    grants: PathBuf,
    coordinator: &'a Path,
}

fn role(index: usize) -> String {
    format!("pgq_guard_actor_{index}")
}

fn call<T: DeserializeOwned>(command: &mut Command, input: &impl Serialize) -> Result<T> {
    let bytes = serde_json::to_vec(input)?;
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let sent = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing fixture command stdin"))
        .and_then(|mut pipe| pipe.write_all(&bytes));
    let output = child.wait_with_output()?;
    sent?;
    if !output.status.success() {
        return Err(format!("fixture command exited with {}", output.status).into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn save(root: &Path, name: &str, data: &impl Serialize) -> Result {
    let pending = root.join(format!("{name}.pending"));
    // The fixture directory lock serializes publishers. A previous interrupted write
    // can leave only this unpublished filename.
    if pending.try_exists()? {
        fs::remove_file(&pending)?;
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&pending)?;
    serde_json::to_writer(&mut file, data)?;
    file.sync_all()?;
    fs::rename(pending, root.join(name))?;
    fs::File::open(root)?.sync_all()?;
    Ok(())
}

fn read<T: DeserializeOwned>(root: &Path, name: &str) -> Result<T> {
    Ok(serde_json::from_reader(fs::File::open(root.join(name))?)?)
}

fn private_dir(path: &Path) -> Result {
    fs::DirBuilder::new().mode(0o700).create(path)?;
    Ok(())
}

async fn connect() -> Result<PgConnection> {
    let opts = PgConnectOptions::new()
        .socket(env::var("PGHOST")?)
        .port(env::var("PGPORT")?.parse()?)
        .database(&env::var("PGDATABASE")?)
        .username(&env::var("PGUSER")?);
    Ok(PgConnection::connect_with(&opts).await?)
}

fn owner_action(
    env: &Environment,
    catalog: &Catalog,
    claim: &Claim,
    action: &str,
    expected: &str,
) -> Result {
    #[derive(Deserialize)]
    struct Outcome {
        state: String,
    }
    let result: Outcome = call(
        Command::new(&env.owner)
            .env("URSUS_ICEBERG_WAREHOUSE", &catalog.warehouse)
            .env("URSUS_ICEBERG_CATALOG", &catalog.catalog_name)
            .env(
                "URSUS_ICEBERG_SQL_URI",
                format!("sqlite://{}?mode=rw", catalog.catalog_db.display()),
            ),
        &json!({"action":action,"identifier":["demo","events"],"claim":claim}),
    )?;
    if result.state != expected {
        return Err("unexpected native claim state".into());
    }
    Ok(())
}

async fn create_source(env: &Environment, db: &mut PgConnection) -> Result {
    let source = env.root.join("source");
    private_dir(&source)?;
    let batches: Vec<Vec<_>> = (0..8).map(|file| (0..64).map(|n| {
        let i = 64*file+n;
        json!({"tenant":"t","producer":"p","occurrence_id":format!("e{i:03}"),"event_time_us":i-256})
    }).collect()).collect();
    let catalog: Catalog = call(
        &mut Command::new(env::var("URSUS_PAGE_FIXTURE_BIN")?),
        &json!({
        "root":source,"single_snapshot":true,"batches":batches}),
    )?;
    save(&env.root, "catalog.json", &catalog)?;
    let identity: Identity = call(Command::new(&env.reader).arg("enroll"), &catalog)?;
    let mut claims = Vec::new();
    for revision in REVISIONS {
        claims.push(Claim {
            claim_id: query_scalar("SELECT pg_catalog.gen_random_uuid()::text")
                .fetch_one(&mut *db)
                .await?,
            case_revision: revision.to_owned(),
            table_uuid: identity.table_uuid.clone(),
            snapshot_id: identity.snapshot_id,
        });
    }
    save(&env.root, "claims.json", &claims)?;
    for claim in &claims {
        owner_action(env, &catalog, claim, "retain_case_snapshot", "held")?;
    }
    Ok(())
}

const CREATE: &str = "
    CREATE SCHEMA pgq_guard_accept_owner;
    REVOKE ALL ON SCHEMA pgq_guard_accept_owner FROM PUBLIC;
    CREATE TABLE pgq_guard_accept_owner.facts
        (revision text,ordinal integer,event_id text NOT NULL, instant_us bigint NOT NULL,
         host_group text NOT NULL,tier text NOT NULL,label text,PRIMARY KEY(revision,ordinal));
    CREATE SCHEMA pgq_guard_accept_decoy;
    CREATE FUNCTION pgq_guard_accept_decoy.lower(text) RETURNS text
        LANGUAGE sql IMMUTABLE AS $$SELECT 'decoy'::text$$;
    CREATE VIEW pgq_guard_accept_decoy.events_ice_v AS SELECT 'decoy'::text AS event_id";

async fn principals(db: &mut PgConnection) -> Result<Principals> {
    let database = query_scalar(
        "SELECT oid::bigint FROM pg_catalog.pg_database WHERE datname=current_database()",
    )
    .fetch_one(&mut *db)
    .await?;
    let mut actors = Vec::new();
    for n in 0..ACTORS {
        actors.push(
            query_scalar("SELECT oid::bigint FROM pg_catalog.pg_roles WHERE rolname=$1")
                .bind(role(n))
                .fetch_one(&mut *db)
                .await?,
        );
    }
    Ok(Principals { database, actors })
}

async fn create_facts(env: &Environment, db: &mut PgConnection) -> Result {
    let mut tx = db.begin().await?;
    raw_sql(CREATE).execute(&mut *tx).await?;
    for n in 0..ACTORS {
        let name = role(n);
        raw_sql(&format!(
            "CREATE ROLE {name} LOGIN;
          GRANT USAGE ON SCHEMA ursus,pgq_guard_accept_decoy TO {name};
          GRANT EXECUTE ON FUNCTION ursus.page(uuid,ursus.page_proof) TO {name};
          GRANT SELECT ON pgq_guard_accept_decoy.events_ice_v TO {name}"
        ))
        .execute(&mut *tx)
        .await?;
    }
    let base = (0..64).map(|i| {
        (
            REVISIONS[0],
            i,
            i,
            (i % 8 != 4).then(|| format!("tag-e{i:03}")),
        )
    });
    let repeated = [
        (REVISIONS[1], 0, 8, Some("first review".into())),
        (REVISIONS[1], 1, 8, Some("second review".into())),
        (REVISIONS[1], 2, 12, None),
    ];
    for (revision, ordinal, event, label) in base.chain(repeated) {
        let (group, tier) = CLASSES[event as usize % 4];
        query("INSERT INTO pgq_guard_accept_owner.facts VALUES ($1,$2,$3,$4,$5,$6,$7)")
            .bind(revision)
            .bind(ordinal)
            .bind(format!("e{event:03}"))
            .bind(i64::from(event) - 256)
            .bind(group)
            .bind(tier)
            .bind(label)
            .execute(&mut *tx)
            .await?;
    }
    let ids = principals(&mut tx).await?;
    save(&env.root, "roles.json", &ids)?;
    tx.commit().await?;
    Ok(())
}

fn set_policy(env: &Environment, ids: &Principals) -> Result {
    let actors = serde_json::to_string(&ids.actors)?;
    let cases = serde_json::to_string(&REVISIONS)?;
    let disclosure = format!(
        "permit(principal,action == Page::Action::\"readSummary\",resource) when {{ {actors}.contains(context.role) && context.database == {} && {cases}.contains(context.case_revision) && context.tenant == \"t\" && context.producer == \"p\" && context.fields == [3,4] }};",
        ids.database
    );
    let _: Value = call(
        Command::new(&env.coordinator)
            .arg("set-policy")
            .arg(env.root.join("authority"))
            .arg("0"),
        &json!({
            "cluster":"pg19-sqlguard", "postmaster_pid":env::var("PG_URSUS_POSTMASTER_PID")?.parse::<u32>()?,
            "tenant":"t", "transport":r#"permit(principal == Page::Postmaster::"pg19-sqlguard",action,resource == Page::Service::"pg19-sqlguard");"#,
            "disclosure":disclosure
        }),
    )?;
    Ok(())
}

struct Case {
    revision: String,
    facts: Vec<Slot>,
    source: Value,
}

fn grant<'a>(
    env: &'a Environment,
    ids: &Principals,
    case: &'a Case,
    index: usize,
) -> Result<Document<'a>> {
    let grants = env.root.join("grants");
    let binding: Binding = call(
        Command::new(&env.coordinator)
            .arg("issue")
            .arg(&grants)
            .arg("--policy")
            .arg(env.root.join("authority"))
            .arg(ids.database.to_string())
            .arg(ids.actors[index].to_string()),
        &json!({"case_revision":case.revision,"tenant":"t","producer":"p","source":case.source,
        "occurrence_ids":case.facts.iter().map(|s|&s.0).collect::<Vec<_>>(),"ttl_seconds":3600}),
    )?;
    let mut proof = [0; 32];
    hex::decode_to_slice(binding.proof_hex, &mut proof)?;
    Ok(Document {
        actor: role(index),
        other_actor: role(1),
        handle: binding.handle,
        proof,
        slots: &case.facts,
        barrier: env.root.join("barrier"),
        grants,
        coordinator: &env.coordinator,
    })
}

async fn issue(env: &Environment, db: &mut PgConnection) -> Result {
    let ids = verified_principals(env, db).await?;
    let catalog: Catalog = read(&env.root, "catalog.json")?;
    let claims: [Claim; 2] = read(&env.root, "claims.json")?;
    let mut cases = Vec::new();
    for claim in claims {
        let mut enrollment = serde_json::to_value(&catalog)?;
        enrollment["retention"] = serde_json::to_value(&claim)?;
        let source = call(Command::new(&env.reader).arg("enroll"), &enrollment)?;
        let facts=query_as("SELECT event_id,instant_us,host_group,tier,label FROM pgq_guard_accept_owner.facts WHERE revision=$1 ORDER BY ordinal")
            .bind(&claim.case_revision).fetch_all(&mut *db).await?;
        cases.push(Case {
            revision: claim.case_revision,
            source,
            facts,
        });
    }
    let [full, repeated] = cases.as_slice() else {
        return Err("expected two protected cases".into());
    };
    for (file, case) in [
        ("fixture.json", full),
        ("count-fixture.json", full),
        ("repeat-fixture.json", repeated),
        ("managed-fixture.json", full),
    ] {
        save(&env.root, file, &grant(env, &ids, case, 0)?)?;
    }
    let timing = (0..ACTORS)
        .map(|i| grant(env, &ids, full, i))
        .collect::<Result<Vec<_>>>()?;
    save(&env.root, "timing-fixture.json", &timing)
}

async fn verified_principals(env: &Environment, db: &mut PgConnection) -> Result<Principals> {
    let recorded: Principals = read(&env.root, "roles.json")?;
    let active = principals(db).await?;
    if active.database != recorded.database || active.actors != recorded.actors {
        return Err("fixture database or role identity changed".into());
    }
    Ok(active)
}

fn revoke_all(env: &Environment) -> Result {
    let grants = env.root.join("grants");
    if !grants.try_exists()? {
        return Ok(());
    }
    for entry in fs::read_dir(&grants)? {
        let entry = entry?;
        let handle = Uuid::parse_str(entry.file_name().to_str().ok_or("invalid grant filename")?)?;
        let status = Command::new(&env.coordinator)
            .arg("revoke")
            .arg(&grants)
            .arg(handle.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !status.success() {
            return Err("grant revocation failed".into());
        }
    }
    Ok(())
}

async fn close(env: &Environment, db: &mut PgConnection) -> Result {
    revoke_all(env)?;
    if env.root.join("claims.json").try_exists()? {
        let catalog: Catalog = read(&env.root, "catalog.json")?;
        let claims: [Claim; 2] = read(&env.root, "claims.json")?;
        for claim in &claims {
            owner_action(env, &catalog, claim, "release_case_snapshot", "released")?;
        }
    }
    if !env.root.join("roles.json").try_exists()? {
        return Ok(());
    }
    let recorded: Principals = read(&env.root, "roles.json")?;
    let database: i64 = query_scalar(
        "SELECT oid::bigint FROM pg_catalog.pg_database WHERE datname=current_database()",
    )
    .fetch_one(&mut *db)
    .await?;
    if database != recorded.database {
        return Err("fixture database changed".into());
    }
    let remaining: bool = query_scalar("SELECT EXISTS(SELECT FROM pg_catalog.pg_roles WHERE rolname=ANY($1))
        OR EXISTS(SELECT FROM pg_catalog.pg_namespace WHERE nspname IN ('pgq_guard_accept_owner','pgq_guard_accept_decoy'))")
        .bind((0..ACTORS).map(role).collect::<Vec<_>>()).fetch_one(&mut *db).await?;
    if !remaining {
        return Ok(());
    }
    verified_principals(env, db).await?;
    let mut tx = db.begin().await?;
    for n in 0..ACTORS {
        let name = role(n);
        raw_sql(&format!(
            "REVOKE USAGE ON SCHEMA ursus FROM {name};
            REVOKE EXECUTE ON FUNCTION ursus.page(uuid,ursus.page_proof) FROM {name}"
        ))
        .execute(&mut *tx)
        .await?;
    }
    raw_sql("DROP TABLE pgq_guard_accept_owner.facts; DROP SCHEMA pgq_guard_accept_owner;
        DROP VIEW pgq_guard_accept_decoy.events_ice_v; DROP FUNCTION pgq_guard_accept_decoy.lower(text);
        DROP SCHEMA pgq_guard_accept_decoy").execute(&mut *tx).await?;
    for n in 0..ACTORS {
        raw_sql(&format!("DROP ROLE {}", role(n)))
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result {
    let command = env::args().nth(1).ok_or("expected setup, issue or close")?;
    let fixture = Environment {
        root: env::var("PG_URSUS_FIXTURE_ROOT")?.into(),
        coordinator: fs::canonicalize(env::var("URSUS_PAGE_BIN")?)?,
        reader: fs::canonicalize(env::var("URSUS_NATIVE_READER")?)?,
        owner: fs::canonicalize(env::var("URSUS_V3_OWNER")?)?,
    };
    if command == "setup" {
        private_dir(&fixture.root)?;
    }
    if fixture.root.canonicalize()? != fixture.root
        || fixture.root.metadata()?.permissions().mode() & 0o077 != 0
    {
        return Err("fixture requires a private canonical directory".into());
    }
    let directory = fs::File::open(&fixture.root)?;
    directory.try_lock()?;
    let mut db = connect().await?;
    match command.as_str() {
        "setup" => {
            for name in ["authority", "grants", "barrier"] {
                private_dir(&fixture.root.join(name))?;
            }
            create_source(&fixture, &mut db).await?;
            create_facts(&fixture, &mut db).await?;
            set_policy(&fixture, &principals(&mut db).await?)?;
            issue(&fixture, &mut db).await?;
        }
        "issue" => issue(&fixture, &mut db).await?,
        "close" => close(&fixture, &mut db).await?,
        _ => return Err("expected setup, issue or close".into()),
    }
    db.close().await?;
    Ok(())
}
