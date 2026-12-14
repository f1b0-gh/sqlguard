use lo_pdp::compiler::FixedRequest;
use lo_pdp_sdk::{
    CompilerMapping, CompilerRequest, DeploymentContract, ManagedCompiler, ManagedDeployment,
    ManagementCaller,
};
use lo_policy_journal::{PolicyRevision, evidence::PolicyEvidenceReference};
use lo_storage_slatedb::{
    object_store::memory::InMemory,
    policy::{Clock, Config, Error, PolicyStore},
    protection::Aes256Gcm,
};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::time::Instant;

pub const SCHEMA: &str = "entity User; entity Item { owner: String, source_ip: String }; action read appliesTo {principal: User, resource: Item, context: {}};";
pub const OWNER: &str = "permit(principal, action, resource) when { resource.owner == \"alice\" }; forbid(principal, action, resource) when { resource.source_ip == \"blocked\" };";
pub const SOURCE: &str =
    "permit(principal, action, resource) when { resource.source_ip == \"approved\" };";
pub struct Time(pub AtomicU64);
impl Clock for Time {
    fn unix_seconds(&self) -> Result<u64, Error> {
        Ok(self.0.load(Ordering::SeqCst))
    }
}
pub fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}
pub fn mapping_value() -> Value {
    json!({"version":1,"schema":SCHEMA,"resource_type":"Item", "host_binding":{
        "relation":"logs.events_ice_v","attributes":{"owner":"owner","source_ip":"src_ip"},
        "version":1,"semantics":"soc-log-text-v1"}})
}
pub fn mapping() -> CompilerMapping {
    CompilerMapping::from_host_document(&serde_json::to_vec(&mapping_value()).unwrap()).unwrap()
}
pub fn document(source: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"version":1,"expires_at":200,"policy":{
        "kind":"cedar","schema":SCHEMA,"source":source}}))
    .unwrap()
}
pub fn definition(id: &str, mapping: &CompilerMapping) -> Value {
    json!({"version":1,"policy_id":id,"purpose":"business",
        "policy_scope":{"tenant":"tenant","audience":format!("https://policy.example/{id}")},
        "activation_scope":{"tenant":"tenant","audience":format!("https://policy.example/{id}/active")},
        "editors":["editor"],"activators":["activator"],"consumers":["soc-api"],
        "valid_until":300,"mapping_digest":mapping.digest(),
        "template":serde_json::from_slice::<Value>(&document("permit(principal, action, resource);")).unwrap()})
}
pub fn contract(id: &str) -> DeploymentContract {
    contract_with_mapping(id, &mapping())
}
pub fn contract_with_mapping(id: &str, mapping: &CompilerMapping) -> DeploymentContract {
    DeploymentContract::from_document(&serde_json::to_vec(&definition(id, mapping)).unwrap())
        .unwrap()
}
pub fn fixed() -> FixedRequest {
    FixedRequest {
        principal: "User::\"alice\"".into(),
        principal_attributes: json!({}),
        action: "Action::\"read\"".into(),
        resource_type: "Item".into(),
    }
}
pub fn request() -> CompilerRequest {
    CompilerRequest::from_authenticated_host(fixed(), 100, 180).unwrap()
}
pub fn caller(id: &str) -> ManagementCaller {
    ManagementCaller::from_authenticated_host(id, 250).unwrap()
}
pub fn reference(p: &PolicyRevision) -> PolicyEvidenceReference {
    PolicyEvidenceReference {
        revision: p.revision,
        digest: p.digest.clone(),
    }
}
pub async fn fixture() -> (PolicyStore, Arc<Time>) {
    let clock = Arc::new(Time(AtomicU64::new(100)));
    let store = PolicyStore::provision(
        Arc::new(InMemory::new()),
        Config::new("mapped-compilation", [8; 32]),
        Arc::new(Aes256Gcm::new([4; 32]).unwrap()),
        clock.clone(),
        deadline(),
    )
    .await
    .unwrap();
    (store, clock)
}
pub async fn install(
    store: &PolicyStore,
    clock: &Arc<Time>,
    id: &str,
    source: &str,
) -> ManagedDeployment {
    install_contract(store, clock, contract(id), source).await
}
pub async fn install_contract(
    store: &PolicyStore,
    clock: &Arc<Time>,
    contract: DeploymentContract,
    source: &str,
) -> ManagedDeployment {
    let mut manager = ManagedDeployment::new(store.clone(), contract, clock.clone()).unwrap();
    manager.provision("init", 150, deadline()).await.unwrap();
    let p = manager
        .publish(
            &caller("editor"),
            None,
            "first",
            &document(source),
            150,
            deadline(),
        )
        .await
        .unwrap();
    manager
        .activate(
            &caller("activator"),
            0,
            "select",
            Some(reference(&p)),
            150,
            deadline(),
        )
        .await
        .unwrap();
    manager
}
pub fn compiler(store: &PolicyStore) -> ManagedCompiler {
    ManagedCompiler::new(
        store.clone(),
        vec![contract("owner"), contract("source")],
        mapping(),
        "soc-api",
    )
    .unwrap()
}
