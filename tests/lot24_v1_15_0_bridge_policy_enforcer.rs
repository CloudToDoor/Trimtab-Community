//! Lot 24 — Trimtab Bridge (RFC-0002, D024, D025, Lot M1) :
//! Vérifie de bout en bout les garanties anti-bypass du `PolicyEnforcer` embarqué,
//! de la signature Ed25519, de l'anti-rollback, du bail hors ligne (`read_only` / `locked`),
//! de la révocation, de la licence signée (`LicenseVerification::Signed`) et de l'enrôlement.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::State as AxumState;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::ServiceExt;
use trimtab_fleet_proto::{
    verify_bridge_request, BridgeRequestMeta, ComplianceState, EndpointPolicy, EnrollmentRequest,
    EnrollmentResponse, FilesystemPolicy, GovernancePolicy, InstanceFleetStatus, KeyPair,
    MandatoryRule, OfflineGraceMode, PolicyBundleV1, PolicyPullResponse, SecurityPolicy,
    SignedEnvelope, SignedLicenseClaim, TrustedKeyRing, DOMAIN_POLICY_BUNDLE, HEADER_INSTANCE_ID,
    HEADER_SIGNATURE, HEADER_TIMESTAMP, POLICY_SCHEMA_VERSION,
};

use trimtab::api::{router, AppState};
use trimtab::config::AppConfig;
use trimtab::fleet::client::enroll_instance;
use trimtab::fleet::{FleetEngine, FleetError, FleetInitSpec, FleetSource, PathKind};
use trimtab::pack::PackRegistry;
use trimtab::security::OidcConfig;
use trimtab::storage::Database;

fn make_bundle(rev: u64, expires_at: &str, mode: OfflineGraceMode) -> PolicyBundleV1 {
    PolicyBundleV1 {
        schema_version: POLICY_SCHEMA_VERSION,
        fleet_id: "cloudtodoor-consultants".to_string(),
        instance_id: None,
        policy_revision: rev,
        issued_at: "2026-01-01T00:00:00Z".to_string(),
        expires_at: expires_at.to_string(),
        revoked: false,
        offline_grace_mode: mode,
        endpoints: EndpointPolicy {
            allow_http_prefixes: vec![],
            deny_http_prefixes: vec![
                "/v1/admin/backup/export".to_string(),
                "/v1/projects/*/exec".to_string(),
            ],
            allow_mcp_tools: vec![],
            deny_mcp_tools: vec!["exec_*".to_string(), "design_call_raw".to_string()],
        },
        governance: GovernancePolicy {
            mandatory_rules: vec![MandatoryRule {
                id: "CORP-BRIDGE-01".to_string(),
                title: "Politique flotte".to_string(),
                level: "must".to_string(),
                instruction: "Règle obligatoire imposée par Trimtab Bridge.".to_string(),
                stages: vec!["*".to_string()],
                domains: vec!["*".to_string()],
            }],
            min_rigour_profile: Some("standard".to_string()),
            lock_human_gates: true,
            forbid_local_pack_edits: true,
        },
        filesystem: FilesystemPolicy {
            allowed_workspace_roots: vec!["/work/clients".to_string()],
            allowed_vault_roots: vec![],
            allowed_design_roots: vec![],
            forbid_local_file_git_urls: true,
        },
        security: SecurityPolicy {
            min_trimtab_version: Some("1.15.0".to_string()),
            require_oidc: false,
            disable_update_check: None,
        },
        license: Some(SignedLicenseClaim {
            edition: "commercial".to_string(),
            licensee: "Acme Consulting".to_string(),
            license_id: "LIC-BRIDGE-001".to_string(),
            expires_at: Some("2099-12-31".to_string()),
            entitlements: vec!["*".to_string()],
        }),
    }
}

fn build_app_with_fleet(tmp: &TempDir, fleet: FleetEngine) -> Router {
    let packs_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("packs");
    let config = Arc::new(AppConfig {
        bind: "127.0.0.1:0".parse().expect("bind"),
        db_path: tmp.path().join("trimtab.db"),
        packs_dir: packs_dir.clone(),
        work_dir: tmp.path().join("work"),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let db = Database::open(&config.db_path).expect("db");
    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir).expect("packs"));
    db.sync_projects(&packs).expect("sync");
    let state = AppState::new(config, db, packs)
        .expect("state")
        .with_fleet(fleet);
    router(state)
}

async fn send_req(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-trimtab-actor", "local-admin")
        .header("x-trimtab-role", "human");
    let raw = match body {
        Some(v) => {
            builder = builder.header("content-type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(raw).expect("req"))
        .await
        .expect("oneshot");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let val = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, val)
}

#[tokio::test]
async fn static_mdm_policy_bundle_enforces_http_mcp_rigour_mandatory_rules_and_signed_license() {
    let tmp = TempDir::new().expect("tmp");
    let kp = KeyPair::generate().expect("kp");
    let kid = kp.default_key_id();

    let pub_path = tmp.path().join("bridge-pub.json");
    let bundle_path = tmp.path().join("policy.signed.json");
    std::fs::write(
        &pub_path,
        serde_json::to_string_pretty(&kp.trusted_key(&kid)).expect("pub"),
    )
    .expect("write pub");

    let bundle = make_bundle(10, "2099-12-31T00:00:00Z", OfflineGraceMode::ReadOnly);
    let env = SignedEnvelope::sign(DOMAIN_POLICY_BUNDLE, &kid, &kp, &bundle).expect("sign");
    std::fs::write(
        &bundle_path,
        serde_json::to_string_pretty(&env).expect("env"),
    )
    .expect("write bundle");

    let db = Database::open(&tmp.path().join("trimtab.db")).expect("db");
    let fleet = FleetEngine::from_static_files(
        db,
        &bundle_path,
        &pub_path,
        env!("CARGO_PKG_VERSION").to_string(),
    )
    .expect("load static fleet");
    let app = build_app_with_fleet(&tmp, fleet);

    // 1. Statut flotte & licence signée Ed25519
    let (st_fl, fl) = send_req(&app, Method::GET, "/v1/system/fleet", None).await;
    assert_eq!(st_fl, StatusCode::OK);
    assert_eq!(fl["managed"], true);
    assert_eq!(fl["compliance_state"], "compliant");
    assert_eq!(fl["policy_revision"], 10);
    assert_eq!(fl["restrictions"]["signed_license_active"], true);

    let (st_lic, lic) = send_req(&app, Method::GET, "/v1/system/licence", None).await;
    assert_eq!(st_lic, StatusCode::OK);
    assert_eq!(lic["edition"], "commercial");
    assert_eq!(lic["license"]["verification"], "signed");
    assert_eq!(lic["license"]["licensee"], "Acme Consulting");

    // 2. Endpoints HTTP refusés par PolicyEnforcer (deny_http_prefixes + forbid_local_pack_edits)
    let (st_exp, exp) = send_req(&app, Method::GET, "/v1/admin/backup/export", None).await;
    assert_eq!(st_exp, StatusCode::FORBIDDEN);
    assert_eq!(exp["error"], "policy_denied");

    let (st_pack, pack_err) = send_req(
        &app,
        Method::POST,
        "/v1/admin/projects",
        Some(json!({ "project_id": "rogue" })),
    )
    .await;
    assert_eq!(st_pack, StatusCode::FORBIDDEN);
    assert_eq!(pack_err["error"], "policy_denied");

    // 3. Profil minimal imposé (standard) : leger refusé, standard accepté
    let (st_low, low) = send_req(
        &app,
        Method::POST,
        "/v1/projects/default/tasks",
        Some(json!({ "title": "Trop léger", "profile": "leger" })),
    )
    .await;
    assert_eq!(st_low, StatusCode::FORBIDDEN);
    assert_eq!(low["error"], "policy_denied");

    let (st_ok, created) = send_req(
        &app,
        Method::POST,
        "/v1/projects/default/tasks",
        Some(json!({ "title": "Conforme Bridge", "profile": "standard" })),
    )
    .await;
    assert_eq!(st_ok, StatusCode::CREATED);
    let task_id = created["id"].as_str().expect("task_id");

    // 4. Règle obligatoire injectée en tête du paquet JIT (*policy-wins*)
    let (st_ctx, ctx) = send_req(
        &app,
        Method::GET,
        &format!("/v1/projects/default/tasks/{task_id}/context"),
        None,
    )
    .await;
    assert_eq!(st_ctx, StatusCode::OK);
    assert_eq!(ctx["rules"][0]["id"], "CORP-BRIDGE-01");

    // 5. MCP tools/list masque les outils interdits et tools/call les refuse en défense en profondeur
    let (st_list, list) = send_req(
        &app,
        Method::POST,
        "/mcp",
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })),
    )
    .await;
    assert_eq!(st_list, StatusCode::OK);
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"list_tasks"));
    assert!(!names.contains(&"exec_run"));
    assert!(!names.contains(&"exec_list"));
    assert!(!names.contains(&"design_call_raw"));

    let (st_call, call) = send_req(
        &app,
        Method::POST,
        "/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "exec_run", "arguments": { "project_id": "default" } }
        })),
    )
    .await;
    assert_eq!(st_call, StatusCode::OK);
    assert_eq!(call["result"]["isError"], true);
    assert!(call["result"]["content"][0]["text"]
        .as_str()
        .expect("text")
        .contains("policy_denied"));
}

#[tokio::test]
async fn tampered_signature_unknown_key_rollback_and_out_of_root_paths_are_rejected() {
    let tmp = TempDir::new().expect("tmp");
    let kp = KeyPair::generate().expect("kp");
    let kid = kp.default_key_id();
    let ring = TrustedKeyRing::from_trusted_keys(&[kp.trusted_key(&kid)]).expect("ring");

    let db = Database::open(&tmp.path().join("trimtab.db")).expect("db");
    let b10 = make_bundle(10, "2099-12-31T00:00:00Z", OfflineGraceMode::ReadOnly);
    let env10 = SignedEnvelope::sign(DOMAIN_POLICY_BUNDLE, &kid, &kp, &b10).expect("sign10");

    // 1. Altération -> rejet
    let mut bad = env10.clone();
    bad.signature_ed25519_b64 = "AAAA".to_string();
    assert!(FleetEngine::from_verified_envelope(
        db.clone(),
        FleetInitSpec {
            source: FleetSource::StaticFile,
            enrollment: None,
            envelope: bad,
            current_version: "1.15.0".to_string(),
            key_file: None,
        },
        &ring,
    )
    .is_err());

    // 2. Clé inconnue -> rejet
    let other_kp = KeyPair::generate().expect("other");
    let other_ring =
        TrustedKeyRing::from_trusted_keys(&[other_kp.trusted_key(&kid)]).expect("other ring");
    assert!(FleetEngine::from_verified_envelope(
        db.clone(),
        FleetInitSpec {
            source: FleetSource::StaticFile,
            enrollment: None,
            envelope: env10.clone(),
            current_version: "1.15.0".to_string(),
            key_file: None,
        },
        &other_ring,
    )
    .is_err());

    // 3. Activation rev 10 puis tentative de rollback vers rev 5 -> FleetError::Rollback
    let fleet = FleetEngine::from_verified_envelope(
        db,
        FleetInitSpec {
            source: FleetSource::StaticFile,
            enrollment: None,
            envelope: env10,
            current_version: "1.15.0".to_string(),
            key_file: None,
        },
        &ring,
    )
    .expect("rev 10 active");
    let b5 = make_bundle(5, "2099-12-31T00:00:00Z", OfflineGraceMode::ReadOnly);
    let env5 = SignedEnvelope::sign(DOMAIN_POLICY_BUNDLE, &kid, &kp, &b5).expect("sign5");
    let err = fleet
        .apply_signed_bundle(env5, &ring)
        .expect_err("rollback doit échouer");
    assert!(matches!(
        err,
        FleetError::Rollback {
            received: 5,
            current: 10
        }
    ));

    // 4. Confinement filesystem (allowed_workspace_roots = ["/work/clients"])
    assert!(fleet
        .check_filesystem_path(PathKind::Workspace, Path::new("/work/clients/acme"))
        .is_ok());
    assert!(fleet
        .check_filesystem_path(PathKind::Workspace, Path::new("/tmp/outside"))
        .is_err());
}

#[tokio::test]
async fn expired_lease_switches_to_read_only_or_locked_and_revocation_blocks_all() {
    let kp = KeyPair::generate().expect("kp");
    let kid = kp.default_key_id();
    let ring = TrustedKeyRing::from_trusted_keys(&[kp.trusted_key(&kid)]).expect("ring");

    // 1. Bail expiré en mode read_only (D025 1=A par défaut) : GET passe, POST bloqué
    let tmp_ro = TempDir::new().expect("tmp_ro");
    let db_ro = Database::open(&tmp_ro.path().join("trimtab.db")).expect("db_ro");
    let b_ro = make_bundle(2, "2026-01-02T00:00:00Z", OfflineGraceMode::ReadOnly);
    let env_ro = SignedEnvelope::sign(DOMAIN_POLICY_BUNDLE, &kid, &kp, &b_ro).expect("sign_ro");
    let fleet_ro = FleetEngine::from_verified_envelope(
        db_ro,
        FleetInitSpec {
            source: FleetSource::StaticFile,
            enrollment: None,
            envelope: env_ro,
            current_version: "1.15.0".to_string(),
            key_file: None,
        },
        &ring,
    )
    .expect("fleet_ro");
    let app_ro = build_app_with_fleet(&tmp_ro, fleet_ro.clone());

    let (st_get, _) = send_req(&app_ro, Method::GET, "/v1/projects/default/tasks", None).await;
    assert_eq!(st_get, StatusCode::OK);
    let (st_post, post_err) = send_req(
        &app_ro,
        Method::POST,
        "/v1/projects/default/tasks",
        Some(json!({ "title": "Bloqué en RO", "profile": "standard" })),
    )
    .await;
    assert_eq!(st_post, StatusCode::FORBIDDEN);
    assert_eq!(post_err["error"], "fleet_grace_read_only");

    // Révocation instantanée bloque même les lectures, tout en gardant /v1/system/fleet lisible
    fleet_ro
        .mark_revoked(Some("fin de mission"))
        .expect("revoke");
    let (st_rev, rev_err) =
        send_req(&app_ro, Method::GET, "/v1/projects/default/tasks", None).await;
    assert_eq!(st_rev, StatusCode::FORBIDDEN);
    assert_eq!(rev_err["error"], "fleet_revoked");
    let (st_fl, fl) = send_req(&app_ro, Method::GET, "/v1/system/fleet", None).await;
    assert_eq!(st_fl, StatusCode::OK);
    assert_eq!(fl["compliance_state"], "revoked");

    // 2. Bail expiré en mode locked : même GET /v1/projects/... est bloqué
    let tmp_lk = TempDir::new().expect("tmp_lk");
    let db_lk = Database::open(&tmp_lk.path().join("trimtab.db")).expect("db_lk");
    let b_lk = make_bundle(3, "2026-01-02T00:00:00Z", OfflineGraceMode::Locked);
    let env_lk = SignedEnvelope::sign(DOMAIN_POLICY_BUNDLE, &kid, &kp, &b_lk).expect("sign_lk");
    let fleet_lk = FleetEngine::from_verified_envelope(
        db_lk,
        FleetInitSpec {
            source: FleetSource::StaticFile,
            enrollment: None,
            envelope: env_lk,
            current_version: "1.15.0".to_string(),
            key_file: None,
        },
        &ring,
    )
    .expect("fleet_lk");
    let app_lk = build_app_with_fleet(&tmp_lk, fleet_lk);
    let (st_lk, lk_err) = send_req(&app_lk, Method::GET, "/v1/projects/default/tasks", None).await;
    assert_eq!(st_lk, StatusCode::FORBIDDEN);
    assert_eq!(lk_err["error"], "fleet_locked");
    let (st_h, _) = send_req(&app_lk, Method::GET, "/healthz", None).await;
    assert_eq!(st_h, StatusCode::OK);

    // 3. Lot M3 : vérification de `lease_remaining_secs` et `expiring_soon` (< 48 h)
    let tmp_exp = TempDir::new().expect("tmp_exp");
    let db_exp = Database::open(&tmp_exp.path().join("trimtab.db")).expect("db_exp");
    let b_exp = make_bundle(4, "2026-12-20T00:00:00Z", OfflineGraceMode::ReadOnly);
    let env_exp = SignedEnvelope::sign(DOMAIN_POLICY_BUNDLE, &kid, &kp, &b_exp).expect("sign_exp");
    let fleet_exp = FleetEngine::from_verified_envelope(
        db_exp,
        FleetInitSpec {
            source: FleetSource::StaticFile,
            enrollment: None,
            envelope: env_exp,
            current_version: "1.16.0".to_string(),
            key_file: None,
        },
        &ring,
    )
    .expect("fleet_exp");
    let far_now: jiff::Timestamp = "2026-12-10T00:00:00Z".parse().expect("far_now");
    let st_far = fleet_exp.status_at(far_now);
    assert!(!st_far.expiring_soon);
    assert_eq!(st_far.lease_remaining_secs, Some(10 * 86_400));

    let soon_now: jiff::Timestamp = "2026-12-19T00:00:00Z".parse().expect("soon_now");
    let st_soon = fleet_exp.status_at(soon_now);
    assert!(st_soon.expiring_soon);
    assert_eq!(st_soon.lease_remaining_secs, Some(86_400));

    let expired_now: jiff::Timestamp = "2026-12-21T00:00:00Z".parse().expect("expired_now");
    let st_expired = fleet_exp.status_at(expired_now);
    assert!(!st_expired.expiring_soon);
    assert_eq!(st_expired.lease_remaining_secs, Some(-86_400));
}

#[derive(Clone)]
struct MockBridgeState {
    bridge_kp: KeyPair,
    bridge_kid: String,
    enrolled_pub: Arc<Mutex<Option<String>>>,
    hb_count: Arc<AtomicUsize>,
}

#[tokio::test]
async fn bridge_enrollment_and_signed_heartbeat_pull_work_end_to_end() {
    let bridge_kp = KeyPair::generate().expect("bridge_kp");
    let bridge_kid = bridge_kp.default_key_id();
    let mock_state = MockBridgeState {
        bridge_kp,
        bridge_kid,
        enrolled_pub: Arc::new(Mutex::new(None)),
        hb_count: Arc::new(AtomicUsize::new(0)),
    };

    let bridge_app =
        Router::new()
            .route(
                "/v1/fleet/enroll",
                post(
                    |AxumState(st): AxumState<MockBridgeState>,
                     Json(req): Json<EnrollmentRequest>| async move {
                        assert_eq!(req.enrollment_token, "one-time-token-42");
                        *st.enrolled_pub.lock().await = Some(req.instance_public_key_b64);
                        let mut b1 =
                            make_bundle(1, "2099-12-31T00:00:00Z", OfflineGraceMode::ReadOnly);
                        b1.instance_id = Some("inst_01MOCK".to_string());
                        let env1 = SignedEnvelope::sign(
                            DOMAIN_POLICY_BUNDLE,
                            &st.bridge_kid,
                            &st.bridge_kp,
                            &b1,
                        )
                        .expect("sign1");
                        Json(EnrollmentResponse {
                            instance_id: "inst_01MOCK".to_string(),
                            fleet_id: "cloudtodoor-consultants".to_string(),
                            bridge_keys: vec![st.bridge_kp.trusted_key(&st.bridge_kid)],
                            policy_bundle: env1,
                            poll_interval_secs: 60,
                        })
                    },
                ),
            )
            .route(
                "/v1/fleet/heartbeat",
                post(
                    |AxumState(st): AxumState<MockBridgeState>,
                     headers: HeaderMap,
                     body: axum::body::Bytes| async move {
                        let inst_id = headers
                            .get(HEADER_INSTANCE_ID)
                            .and_then(|v| v.to_str().ok())
                            .expect("instance header");
                        let ts: i64 = headers
                            .get(HEADER_TIMESTAMP)
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.parse().ok())
                            .expect("ts header");
                        let sig = headers
                            .get(HEADER_SIGNATURE)
                            .and_then(|v| v.to_str().ok())
                            .expect("sig header");

                        let pub_b64 = st.enrolled_pub.lock().await.clone().expect("enrolled pub");
                        let vk = trimtab_fleet_proto::crypto::parse_verifying_key_b64(&pub_b64)
                            .expect("vk");
                        verify_bridge_request(
                            &vk,
                            &BridgeRequestMeta {
                                instance_id: inst_id,
                                timestamp_unix: ts,
                                method: "POST",
                                path: "/v1/fleet/heartbeat",
                                body: &body,
                            },
                            jiff::Timestamp::now().as_second(),
                            120,
                            sig,
                        )
                        .expect("signature Ed25519 du heartbeat valide");

                        let n = st.hb_count.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            let mut b2 =
                                make_bundle(2, "2099-12-31T00:00:00Z", OfflineGraceMode::ReadOnly);
                            b2.instance_id = Some("inst_01MOCK".to_string());
                            let env2 = SignedEnvelope::sign(
                                DOMAIN_POLICY_BUNDLE,
                                &st.bridge_kid,
                                &st.bridge_kp,
                                &b2,
                            )
                            .expect("sign2");
                            Json(PolicyPullResponse {
                                status: InstanceFleetStatus::Active,
                                bridge_keys: vec![],
                                policy_bundle: Some(env2),
                                poll_interval_secs: Some(120),
                            })
                        } else {
                            Json(PolicyPullResponse {
                                status: InstanceFleetStatus::Revoked,
                                bridge_keys: vec![],
                                policy_bundle: None,
                                poll_interval_secs: None,
                            })
                        }
                    },
                ),
            )
            .with_state(mock_state);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, bridge_app).await;
    });

    let tmp = TempDir::new().expect("tmp");
    let db_path = tmp.path().join("trimtab.db");
    let key_path = tmp.path().join("fleet-instance.key");
    let db = Database::open(&db_path).expect("db");

    // 1. Enrôlement 1-shot
    let (fleet, status1) = enroll_instance(
        db.clone(),
        &format!("http://{addr}"),
        "one-time-token-42",
        &key_path,
    )
    .await
    .expect("enroll");
    assert!(key_path.is_file());
    assert_eq!(status1.instance_id.as_deref(), Some("inst_01MOCK"));
    assert_eq!(status1.policy_revision, Some(1));
    assert_eq!(status1.compliance_state, ComplianceState::Compliant);

    // 2. Premier heartbeat signé -> montée à chaud vers révision 2
    let status2 = fleet
        .sync_with_bridge_once(15, 2)
        .await
        .expect("heartbeat 1");
    assert_eq!(status2.policy_revision, Some(2));
    assert_eq!(status2.compliance_state, ComplianceState::Compliant);

    // 3. Rechargement depuis SQLite (redémarrage simulé) revérifie la signature Ed25519
    let reloaded = FleetEngine::load_from_env_and_db(db, &db_path).expect("reload from db");
    assert_eq!(reloaded.status().policy_revision, Some(2));

    // 4. Deuxième heartbeat -> révocation distante appliquée immédiatement
    let status3 = fleet
        .sync_with_bridge_once(30, 2)
        .await
        .expect("heartbeat 2");
    assert_eq!(status3.compliance_state, ComplianceState::Revoked);
}
