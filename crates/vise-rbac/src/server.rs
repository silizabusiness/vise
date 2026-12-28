//! Live Axum API + RBAC gateway + static `vise-console` server.

use crate::audit::{AuditEntry, AuditLedger, ChainVerificationReport};
use crate::policy::{PolicyEngine, RbacDecision, RpcRequestContext, SignedCapabilityToken, TenantRole};
use axum::{
    extract::State,
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tower_http::cors::CorsLayer;
use tower_http::services::ServeDir;
use vise_id::ca::{ClusterCa, SpiffeSvid};
use vise_id::guest_hook::{RotationEvent, VirtaxHookMoment, ViseGuestId};
use vise_id::host_service::{PlacedMachine, ViseHostId};
use vise_jailer::escape_suite::{run_escape_suite, EscapeSuiteReport};
use vise_jailer::posture::{read_self_posture, KernelPosture};

pub struct AppState {
    pub policy: PolicyEngine,
    pub audit: AuditLedger,
    pub host_id: ViseHostId,
    pub root_guest: Mutex<ViseGuestId>,
    pub lineage_svids: Mutex<Vec<SpiffeSvid>>,
    pub rotation_events: Mutex<Vec<RotationEvent>>,
    pub last_escape_report: Mutex<Option<EscapeSuiteReport>>,
    pub demo_tokens: BTreeMap<String, SignedCapabilityToken>,
}

impl AppState {
    pub fn bootstrap(audit_path: Option<PathBuf>) -> anyhow::Result<Arc<Self>> {
        let policy = PolicyEngine::generate();
        let audit = AuditLedger::new(audit_path);

        // Mint 3 realistic tenant capability tokens
        let mut demo_tokens = BTreeMap::new();
        demo_tokens.insert(
            "acme-operator".to_string(),
            policy.mint_token(
                "tenant-acme",
                TenantRole::TenantOperator,
                vec![
                    "virtax.machine.Machine/Create".to_string(),
                    "virtax.machine.Machine/Start".to_string(),
                    "virtax.machine.Machine/Fork".to_string(),
                    "virtax.machine.Machine/Move".to_string(),
                ],
                "acme",
                8,
                8192,
                3,
                3600,
            )?,
        );
        demo_tokens.insert(
            "beta-readonly".to_string(),
            policy.mint_token(
                "tenant-beta",
                TenantRole::TenantReadOnly,
                vec![
                    "virtax.machine.Machine/Get".to_string(),
                    "virtax.machine.Machine/List".to_string(),
                ],
                "beta",
                4,
                4096,
                1,
                3600,
            )?,
        );
        demo_tokens.insert(
            "cluster-admin".to_string(),
            policy.mint_token(
                "platform-sre",
                TenantRole::ClusterAdmin,
                vec!["*".to_string()],
                "",
                64,
                65536,
                16,
                3600,
            )?,
        );

        // Bootstrap SPIFFE Cluster CA + Host ID + root microVM
        let ca = Arc::new(ClusterCa::generate("virtax-boxd-eu")?);
        let host_id = ViseHostId::new(ca, 900);
        host_id.register_peer(PlacedMachine {
            address: "10.200.0.10".to_string(),
            machine_id: "vm-golden-01".to_string(),
            worker_node: "worker-kvm-01".to_string(),
            parent_lineage: "genesis".to_string(),
        });
        let root_guest = ViseGuestId::bootstrap("10.200.0.10", &host_id)?;
        let root_svid = root_guest.current_svid().clone();

        audit.append(
            "SYSTEM_BOOTSTRAP",
            "platform-sre",
            "vise.cluster/Init",
            "vm-golden-01",
            "ALLOW",
            "Initialized Cluster CA, Hosted.WhoIs attestor, and SHA-256 audit ledger",
            0,
        )?;

        Ok(Arc::new(Self {
            policy,
            audit,
            host_id,
            root_guest: Mutex::new(root_guest),
            lineage_svids: Mutex::new(vec![root_svid]),
            rotation_events: Mutex::new(Vec::new()),
            last_escape_report: Mutex::new(None),
            demo_tokens,
        }))
    }
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    policy_pubkey_hex: String,
    posture: KernelPosture,
}

#[derive(Serialize)]
struct SpiffeStateResponse {
    cluster: String,
    ca_pem: String,
    svids: Vec<SpiffeSvid>,
    rotations: Vec<RotationEvent>,
}

#[derive(Deserialize)]
struct ForkRequest {
    count: Option<usize>,
    worker_node: Option<String>,
    simulate_move: Option<bool>,
}

#[derive(Deserialize)]
struct EvaluateRequest {
    token_profile: String,
    request: RpcRequestContext,
}

#[derive(Serialize)]
struct EvaluateResponse {
    decision: RbacDecision,
    audit_entry: AuditEntry,
    chain: ChainVerificationReport,
}

async fn health(State(state): State<Arc<AppState>>) -> Result<Json<HealthResponse>, StatusCode> {
    let posture = read_self_posture().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        policy_pubkey_hex: state.policy.public_key_hex(),
        posture,
    }))
}

async fn get_escape_suite(
    State(state): State<Arc<AppState>>,
) -> Result<Json<EscapeSuiteReport>, StatusCode> {
    let existing = state.last_escape_report.lock().unwrap().clone();
    if let Some(rep) = existing {
        return Ok(Json(rep));
    }
    post_escape_suite(State(state)).await
}

async fn post_escape_suite(
    State(state): State<Arc<AppState>>,
) -> Result<Json<EscapeSuiteReport>, StatusCode> {
    let report = tokio::task::spawn_blocking(run_escape_suite)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let _ = state.audit.append(
        "JAILER_ESCAPE_SUITE",
        "platform-sre",
        "vise.jailer/RunEscapeSuite",
        "host-kernel",
        if report.all_neutralized { "NEUTRALIZED_8_OF_8" } else { "BREACH" },
        &format!(
            "{}/{} vectors killed (avg jail setup {} us)",
            report.neutralized_count, report.total_vectors, report.avg_jail_setup_us
        ),
        report.avg_jail_setup_us,
    );

    *state.last_escape_report.lock().unwrap() = Some(report.clone());
    Ok(Json(report))
}

async fn get_spiffe_state(State(state): State<Arc<AppState>>) -> Json<SpiffeStateResponse> {
    let svids = state.lineage_svids.lock().unwrap().clone();
    let rotations = state.rotation_events.lock().unwrap().clone();
    Json(SpiffeStateResponse {
        cluster: state.host_id.cluster_ca().cluster_name().to_string(),
        ca_pem: state.host_id.cluster_ca().ca_pem().to_string(),
        svids,
        rotations,
    })
}

async fn post_spiffe_fork(
    State(state): State<Arc<AppState>>,
    Json(body): Json<ForkRequest>,
) -> Result<Json<SpiffeStateResponse>, StatusCode> {
    let count = body.count.unwrap_or(3).clamp(1, 10);
    let worker = body
        .worker_node
        .unwrap_or_else(|| "worker-kvm-01".to_string());
    let simulate_move = body.simulate_move.unwrap_or(false);

    let parent_svid_id = {
        let root = state.root_guest.lock().unwrap();
        root.current_svid().machine_id.clone()
    };

    let mut svids = state.lineage_svids.lock().unwrap();
    let mut rotations = state.rotation_events.lock().unwrap();
    let base_idx = svids.len();

    for i in 0..count {
        let num = base_idx + i;
        let addr = format!("10.200.1.{}", 10 + (num % 240));
        let machine_id = format!("vm-fork-{num:02}");
        state.host_id.register_peer(PlacedMachine {
            address: addr.clone(),
            machine_id: machine_id.clone(),
            worker_node: worker.clone(),
            parent_lineage: parent_svid_id.clone(),
        });

        let mut child = {
            let root = state.root_guest.lock().unwrap();
            root.cow_clone_for_child(addr.clone())
        };
        let hook = if simulate_move {
            let _ = state.host_id.move_peer(&addr, "worker-kvm-02");
            VirtaxHookMoment::HookAfterWake
        } else {
            VirtaxHookMoment::HookAfterStartFromPoint
        };

        if let Ok(Some(evt)) = child.on_hook(hook, &state.host_id) {
            let _ = state.audit.append(
                "SPIFFE_SVID_ROTATION",
                "platform-sre",
                "virtax.init.Guest/Hook",
                &machine_id,
                "ZEROIZED_AND_ROTATED",
                &format!(
                    "{:?}: zeroized {}B parent key -> minted {}",
                    evt.hook, evt.parent_key_bytes_zeroized, evt.new_spiffe_id
                ),
                evt.rotation_latency_us,
            );
            svids.push(child.current_svid().clone());
            rotations.push(evt);
        }
    }

    Ok(Json(SpiffeStateResponse {
        cluster: state.host_id.cluster_ca().cluster_name().to_string(),
        ca_pem: state.host_id.cluster_ca().ca_pem().to_string(),
        svids: svids.clone(),
        rotations: rotations.clone(),
    }))
}

async fn post_rbac_evaluate(
    State(state): State<Arc<AppState>>,
    Json(body): Json<EvaluateRequest>,
) -> Result<Json<EvaluateResponse>, StatusCode> {
    let Some(token) = state.demo_tokens.get(&body.token_profile) else {
        return Err(StatusCode::BAD_REQUEST);
    };

    let decision = state.policy.evaluate(token, &body.request);
    let audit_entry = state
        .audit
        .append(
            "RBAC_DECISION",
            &decision.tenant_id,
            &decision.method,
            &decision.resource_id,
            if decision.allowed { "ALLOW" } else { "DENY" },
            &decision.reason,
            decision.eval_latency_us,
        )
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let chain = state.audit.verify();

    Ok(Json(EvaluateResponse {
        decision,
        audit_entry,
        chain,
    }))
}

async fn get_audit_ledger(State(state): State<Arc<AppState>>) -> Json<Vec<AuditEntry>> {
    Json(state.audit.entries())
}

async fn get_audit_verify(State(state): State<Arc<AppState>>) -> Json<ChainVerificationReport> {
    Json(state.audit.verify())
}

pub fn build_router(state: Arc<AppState>, static_dir: Option<PathBuf>) -> Router {
    let api = Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/escape-suite", get(get_escape_suite).post(post_escape_suite))
        .route("/api/v1/spiffe/state", get(get_spiffe_state))
        .route("/api/v1/spiffe/fork", post(post_spiffe_fork))
        .route("/api/v1/rbac/evaluate", post(post_rbac_evaluate))
        .route("/api/v1/audit/ledger", get(get_audit_ledger))
        .route("/api/v1/audit/verify", get(get_audit_verify))
        .with_state(state)
        .layer(CorsLayer::permissive());

    if let Some(dir) = static_dir {
        if dir.exists() {
            return api.fallback_service(ServeDir::new(dir));
        }
    }
    api
}
