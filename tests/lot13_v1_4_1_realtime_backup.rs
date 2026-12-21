use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use http_body_util::BodyExt;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tower::ServiceExt;

use trimtab::api::{router, AppState};
use trimtab::config::AppConfig;
use trimtab::domain::{
    ActorContext, CaptureInboxCmd, CreateTaskCmd, EvidenceKind, EvidenceSource, EvidenceStatus,
    OpenWaitCmd, PromoteInboxCmd, PushUrgentCmd, RecordEvidenceCmd, ResolveWaitCmd, RigourProfile,
    TaskState, TransitionTaskCmd, WaitKind,
};
use trimtab::pack::PackRegistry;
use trimtab::security::OidcConfig;
use trimtab::storage::backup::{create_backup_bundle, restore_backup_bundle, BackupSnapshot};
use trimtab::storage::Database;

fn setup_state_in(dir: &Path, oidc: OidcConfig) -> Result<AppState, Box<dyn std::error::Error>> {
    let db_path = dir.join("trimtab.db");
    let data_packs_dir = dir.join("packs");
    let packs_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs");

    let db = Database::open(&db_path)?;
    let packs = Arc::new(PackRegistry::load_merged(
        &packs_dir,
        Some(&data_packs_dir),
    )?);
    db.sync_projects(&packs)?;

    let config = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7420),
        db_path,
        packs_dir,
        work_dir: dir.join("work"),
        qdrant_url: "http://127.0.0.1:6333".to_string(),
        llm_mode: "off".to_string(),
        oidc,
    });
    Ok(AppState::new(config, db, packs)?)
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Result<(StatusCode, Value), Box<dyn std::error::Error>> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = match body {
        Some(v) => builder
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))?,
        None => builder.body(Body::empty())?,
    };
    let resp = app.clone().oneshot(req).await?;
    let status = resp.status();
    let bytes = resp.into_body().collect().await?.to_bytes();
    let json = serde_json::from_slice(&bytes)?;
    Ok((status, json))
}

async fn mcp_call(
    app: &Router,
    headers: &[(&str, &str)],
    name: &str,
    arguments: Value,
) -> Result<(bool, Value), Box<dyn std::error::Error>> {
    let (status, resp) = send_json(
        app,
        Method::POST,
        "/mcp",
        headers,
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let is_err = resp["result"]["isError"].as_bool().unwrap_or(true);
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let parsed = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }));
    Ok((is_err, parsed))
}

async fn next_sse_chunk(body: &mut Body) -> String {
    let frame = tokio::time::timeout(Duration::from_secs(3), body.frame())
        .await
        .expect("timeout SSE frame")
        .expect("SSE stream ended prematurely")
        .expect("SSE frame error");
    let data = frame.into_data().expect("SSE data frame");
    String::from_utf8_lossy(&data).into_owned()
}

#[tokio::test]
async fn sse_live_events_broadcast_on_mcp_and_http_mutations_and_headers() {
    let dir = tempdir().expect("tempdir");
    let state = setup_state_in(dir.path(), OidcConfig::default()).expect("setup");
    let app = router(state);

    // Projet inexistant -> 404
    let (st_404, _) = send_json(
        &app,
        Method::GET,
        "/v1/projects/inexistant/events",
        &[],
        None,
    )
    .await
    .expect("404 check");
    assert_eq!(st_404, StatusCode::NOT_FOUND);

    // Connexion SSE sur le projet `trimtab`
    let req = Request::builder()
        .method(Method::GET)
        .uri("/v1/projects/trimtab/events")
        .body(Body::empty())
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("sse resp");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-accel-buffering")
            .and_then(|v| v.to_str().ok()),
        Some("no")
    );
    assert!(resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("text/event-stream")));

    let mut body = resp.into_body();
    let first = next_sse_chunk(&mut body).await;
    assert!(first.contains("event: connected"), "chunk={first}");
    assert!(
        first.contains("\"project_id\":\"trimtab\""),
        "chunk={first}"
    );

    // Mutation MCP : create_task -> doit apparaître immédiatement sur le flux SSE
    let (is_err, created) = mcp_call(
        &app,
        &[],
        "create_task",
        json!({
            "project_id": "trimtab",
            "title": "Test live SSE V1.4.1",
            "profile": "leger"
        }),
    )
    .await
    .expect("mcp create_task");
    assert!(!is_err, "create_task failed: {created}");
    let task_id = created["id"].as_str().expect("task id").to_string();

    let ev1 = next_sse_chunk(&mut body).await;
    assert!(ev1.contains("event: mutation"), "ev1={ev1}");
    assert!(ev1.contains("\"kind\":\"task\""), "ev1={ev1}");
    assert!(ev1.contains("\"action\":\"task_created\""), "ev1={ev1}");
    assert!(ev1.contains(&task_id), "ev1={ev1}");

    // Mutation MCP : capture_inbox -> doit diffuser kind=inbox
    let (is_err, _) = mcp_call(
        &app,
        &[],
        "capture_inbox",
        json!({
            "project_id": "trimtab",
            "title": "Note live SSE"
        }),
    )
    .await
    .expect("mcp capture_inbox");
    assert!(!is_err);
    let ev2 = next_sse_chunk(&mut body).await;
    assert!(ev2.contains("\"kind\":\"inbox\""), "ev2={ev2}");
    assert!(ev2.contains("\"action\":\"inbox_captured\""), "ev2={ev2}");

    // Mutation Admin globale (reload packs) -> project_id="*" doit aussi atteindre l'abonné `trimtab`
    let (st_rel, _) = send_json(
        &app,
        Method::POST,
        "/v1/admin/packs/reload",
        &[("x-trimtab-role", "human"), ("x-trimtab-actor", "thibaut")],
        None,
    )
    .await
    .expect("reload packs");
    assert_eq!(st_rel, StatusCode::OK);
    let ev3 = next_sse_chunk(&mut body).await;
    assert!(ev3.contains("\"kind\":\"packs\""), "ev3={ev3}");
}

#[tokio::test]
async fn sse_enforces_oidc_bearer_and_query_access_token() {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("pkcs8");
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("pair");
    let jwk = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "use": "sig",
        "kid": "k-sse-1",
        "x": URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind idp");
    let issuer = format!("http://{}", listener.local_addr().expect("addr"));
    let issuer_cl = issuer.clone();
    let idp = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let iss = issuer_cl.clone();
                async move {
                    Json(json!({
                        "issuer": iss,
                        "jwks_uri": format!("{iss}/keys")
                    }))
                }
            }),
        )
        .route(
            "/keys",
            get(|State(k): State<Value>| async move { Json(json!({ "keys": [k] })) }),
        )
        .with_state(jwk);
    tokio::spawn(async move {
        let _ = axum::serve(listener, idp).await;
    });

    let dir = tempdir().expect("tempdir");
    let oidc = OidcConfig {
        enabled: true,
        issuer_url: Some(issuer.clone()),
        jwks_url: Some(format!("{issuer}/keys")),
        client_id: Some("trimtab-ui".to_string()),
        audience: Some("trimtab".to_string()),
        scopes: "openid profile email".to_string(),
        role_claim: "roles".to_string(),
        human_role_value: "human".to_string(),
        agent_role_value: "agent".to_string(),
        viewer_role_value: "viewer".to_string(),
        groups_claim: "groups".to_string(),
        admin_group: "administrateur".to_string(),
    };
    let state = setup_state_in(dir.path(), oidc).expect("setup oidc");
    let app = router(state);

    // 1. Sans jeton -> 401
    let (st_unauth, _) = send_json(&app, Method::GET, "/v1/projects/trimtab/events", &[], None)
        .await
        .expect("unauth");
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some("k-sse-1".to_string());
    let token = encode(
        &header,
        &json!({
            "iss": issuer,
            "sub": "thibaut",
            "aud": "trimtab",
            "exp": now + 300,
            "iat": now,
            "roles": ["human"]
        }),
        &EncodingKey::from_ed_der(pkcs8.as_ref()),
    )
    .expect("sign jwt");

    // 2a. `?access_token=` en URL est refusé (anti-fuite JWT dans les journaux proxy, CWE-598)
    let req_legacy_q = Request::builder()
        .method(Method::GET)
        .uri(format!("/v1/projects/trimtab/events?access_token={token}"))
        .body(Body::empty())
        .expect("req_legacy_q");
    let resp_legacy_q = app
        .clone()
        .oneshot(req_legacy_q)
        .await
        .expect("resp_legacy_q");
    assert_eq!(resp_legacy_q.status(), StatusCode::UNAUTHORIZED);

    // 2b. Émission d'un ticket SSE éphémère à usage unique via POST /events/ticket -> 200 + connected
    let req_ticket = Request::builder()
        .method(Method::POST)
        .uri("/v1/projects/trimtab/events/ticket")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .expect("req_ticket");
    let resp_ticket = app.clone().oneshot(req_ticket).await.expect("resp_ticket");
    assert_eq!(resp_ticket.status(), StatusCode::OK);
    let ticket_bytes = resp_ticket
        .into_body()
        .collect()
        .await
        .expect("ticket body")
        .to_bytes();
    let ticket_json: Value = serde_json::from_slice(&ticket_bytes).expect("ticket json");
    let ticket = ticket_json["ticket"].as_str().expect("ticket str");

    let req_q = Request::builder()
        .method(Method::GET)
        .uri(format!("/v1/projects/trimtab/events?ticket={ticket}"))
        .body(Body::empty())
        .expect("req_q");
    let resp_q = app.clone().oneshot(req_q).await.expect("resp_q");
    assert_eq!(resp_q.status(), StatusCode::OK);
    let mut body_q = resp_q.into_body();
    let chunk_q = next_sse_chunk(&mut body_q).await;
    assert!(chunk_q.contains("event: connected"), "chunk_q={chunk_q}");

    // 2c. Rejeu du même ticket -> 401 (usage unique)
    let req_replay = Request::builder()
        .method(Method::GET)
        .uri(format!("/v1/projects/trimtab/events?ticket={ticket}"))
        .body(Body::empty())
        .expect("req_replay");
    let resp_replay = app.clone().oneshot(req_replay).await.expect("resp_replay");
    assert_eq!(resp_replay.status(), StatusCode::UNAUTHORIZED);

    // 3. Avec en-tête `Authorization: Bearer` -> 200
    let req_h = Request::builder()
        .method(Method::GET)
        .uri("/v1/projects/trimtab/events")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .expect("req_h");
    let resp_h = app.clone().oneshot(req_h).await.expect("resp_h");
    assert_eq!(resp_h.status(), StatusCode::OK);
}

#[tokio::test]
async fn mcp_session_id_consistency_and_release_task_fix_i0003() {
    let dir = tempdir().expect("tempdir");
    let state = setup_state_in(dir.path(), OidcConfig::default()).expect("setup");
    let app = router(state);

    // 0. Vérifie que `tools/list` expose `release_task` et `session_id` sur `transition_task` / `amend_task`
    let (st_list, list_resp) = send_json(
        &app,
        Method::POST,
        "/mcp",
        &[],
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })),
    )
    .await
    .expect("tools/list");
    assert_eq!(st_list, StatusCode::OK);
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    let has_release = tools.iter().any(|t| t["name"] == "release_task");
    assert!(has_release, "release_task doit être exposé dans tools/list");
    let transition_tool = tools
        .iter()
        .find(|t| t["name"] == "transition_task")
        .expect("transition_task");
    assert!(
        transition_tool["inputSchema"]["properties"]["session_id"].is_object(),
        "transition_task doit déclarer session_id"
    );

    // 1. Création sans en-tête X-Trimtab-Session
    let (is_err, created) = mcp_call(
        &app,
        &[],
        "create_task",
        json!({
            "project_id": "trimtab",
            "title": "Test fix session_id MCP",
            "profile": "leger"
        }),
    )
    .await
    .expect("create_task");
    assert!(!is_err);
    let task_id = created["id"].as_str().expect("id").to_string();
    assert!(created["owner_session"].is_null());

    // 2. Claim avec session_id personnalisé SANS en-tête X-Trimtab-Session (reproduit trimtab-I-0003)
    let (is_err, claimed) = mcp_call(
        &app,
        &[],
        "claim_task",
        json!({
            "project_id": "trimtab",
            "task_id": task_id,
            "expected_version": 1,
            "session_id": "agent-alpha"
        }),
    )
    .await
    .expect("claim");
    assert!(!is_err, "claim failed: {claimed}");
    assert_eq!(claimed["owner_session"], "agent-alpha");
    assert_eq!(claimed["version"], 2);

    // 3. Un autre agent (sans session_id ou avec une autre session) est TOUJOURS refusé (D013)
    let (err_no_sid, _) = mcp_call(
        &app,
        &[],
        "transition_task",
        json!({
            "project_id": "trimtab",
            "task_id": task_id,
            "expected_version": 2,
            "target_state": "plan"
        }),
    )
    .await
    .expect("transition no sid");
    assert!(err_no_sid, "transition sans session_id doit être rejetée");

    let (err_wrong_sid, _) = mcp_call(
        &app,
        &[],
        "transition_task",
        json!({
            "project_id": "trimtab",
            "task_id": task_id,
            "expected_version": 2,
            "target_state": "plan",
            "session_id": "agent-beta"
        }),
    )
    .await
    .expect("transition wrong sid");
    assert!(err_wrong_sid, "transition par agent-beta doit être rejetée");

    // 4. L'agent propriétaire (`agent-alpha`) amende, transitionne et libère sans verrouillage !
    let (is_err, amended) = mcp_call(
        &app,
        &[],
        "amend_task",
        json!({
            "project_id": "trimtab",
            "task_id": task_id,
            "expected_version": 2,
            "next_action": "Passer en plan",
            "session_id": "agent-alpha"
        }),
    )
    .await
    .expect("amend");
    assert!(!is_err, "amend failed: {amended}");
    assert_eq!(amended["version"], 3);

    let (is_err, transitioned) = mcp_call(
        &app,
        &[],
        "transition_task",
        json!({
            "project_id": "trimtab",
            "task_id": task_id,
            "expected_version": 3,
            "target_state": "plan",
            "session_id": "agent-alpha"
        }),
    )
    .await
    .expect("transition");
    assert!(!is_err, "transition failed: {transitioned}");
    assert_eq!(transitioned["state"], "plan");
    assert_eq!(transitioned["version"], 4);

    // release_task refusé pour une autre session
    let (err_rel_beta, _) = mcp_call(
        &app,
        &[],
        "release_task",
        json!({
            "project_id": "trimtab",
            "task_id": task_id,
            "expected_version": 4,
            "session_id": "agent-beta"
        }),
    )
    .await
    .expect("release wrong");
    assert!(err_rel_beta);

    // release_task réussi pour agent-alpha
    let (is_err, released) = mcp_call(
        &app,
        &[],
        "release_task",
        json!({
            "project_id": "trimtab",
            "task_id": task_id,
            "expected_version": 4,
            "session_id": "agent-alpha"
        }),
    )
    .await
    .expect("release");
    assert!(!is_err, "release failed: {released}");
    assert!(released["owner_session"].is_null());
    assert_eq!(released["version"], 5);

    // 5. Claim sans argument `session_id` s'aligne automatiquement sur X-Trimtab-Session
    let (is_err, claimed_hdr) = mcp_call(
        &app,
        &[("x-trimtab-session", "agent-hdr-1")],
        "claim_task",
        json!({
            "project_id": "trimtab",
            "task_id": task_id,
            "expected_version": 5
        }),
    )
    .await
    .expect("claim header");
    assert!(!is_err, "claim via header failed: {claimed_hdr}");
    assert_eq!(claimed_hdr["owner_session"], "agent-hdr-1");
}

#[tokio::test]
async fn full_backup_and_restore_cycle_proves_100_percent_integrity() {
    let src_dir = tempdir().expect("src tempdir");
    let src_data_packs = src_dir.path().join("packs");
    let custom_pack_dir = src_data_packs.join("custom-kanban");
    std::fs::create_dir_all(&custom_pack_dir).expect("mkdir custom pack");
    std::fs::write(
        custom_pack_dir.join("pack.yaml"),
        "version: 1\nid: custom-kanban-v1\nproject_id: custom-kanban\nname: \"Kanban Unique Test\"\ndescription: \"Pack UI persistant pour test backup/restore\"\nfiles:\n  protocols: protocols.yaml\n",
    )
    .expect("write pack.yaml");
    std::fs::write(
        custom_pack_dir.join("protocols.yaml"),
        "version: 1\nprotocol:\n  id: custom-kanban-v1\n  states: [triage, plan, execution, verification, clos, suspendue, en_attente_utilisateur]\n  profiles:\n    leger:\n      required_gates: {}\n    standard:\n      required_gates: {}\n    critique:\n      required_gates: {}\ngates: []\n",
    )
    .expect("write protocols.yaml");

    let state = setup_state_in(src_dir.path(), OidcConfig::default()).expect("setup src");
    let engine = &state.engine;
    let agent = ActorContext::agent("agent-backup", "sess-backup-1");
    let human = ActorContext::human("thibaut");

    // 1. Écriture riche couvrant tâches, parent/enfant (push urgent), preuves, attentes (ouverte + résolue), inbox (new + promoted), audit
    let t1 = engine
        .create_task(
            &agent,
            CreateTaskCmd {
                project_id: "trimtab".to_string(),
                title: "Tâche principale du Kanban".to_string(),
                description: "Validation intégrité complète".to_string(),
                profile: RigourProfile::Standard,
                domains: vec!["rust".to_string(), "storage".to_string()],
                parent_task_id: None,
                git_branch: Some("feat/v1.4.1".to_string()),
                base_commit: Some("fe65ae0".to_string()),
                next_action: Some("Sauvegarder et restaurer".to_string()),
            },
        )
        .expect("t1");
    let t1 = engine
        .transition_task(
            &agent,
            TransitionTaskCmd {
                project_id: "trimtab".to_string(),
                task_id: t1.id.clone(),
                expected_version: t1.version,
                target_state: TaskState::Plan,
                next_action: None,
            },
        )
        .expect("t1 -> plan");
    let _ev = engine
        .record_evidence(
            &agent,
            RecordEvidenceCmd {
                project_id: "trimtab".to_string(),
                task_id: t1.id.clone(),
                gate_id: "plan_valide".to_string(),
                kind: EvidenceKind::Manual,
                status: EvidenceStatus::Passed,
                summary: "Plan validé".to_string(),
                payload_json: "{\"ok\":true}".to_string(),
                source: EvidenceSource::Mcp,
            },
        )
        .expect("evidence");
    let t1 = engine
        .transition_task(
            &agent,
            TransitionTaskCmd {
                project_id: "trimtab".to_string(),
                task_id: t1.id.clone(),
                expected_version: t1.version,
                target_state: TaskState::Execution,
                next_action: None,
            },
        )
        .expect("t1 -> execution");

    // Push urgent (parent suspendue + tâche enfant)
    let (_suspended, urgent) = engine
        .push_urgent_task(
            &agent,
            PushUrgentCmd {
                project_id: "trimtab".to_string(),
                parent_task_id: t1.id.clone(),
                parent_expected_version: t1.version,
                parent_git_branch: Some("feat/v1.4.1".to_string()),
                parent_base_commit: Some("fe65ae0".to_string()),
                parent_next_action: Some("Reprendre après urgence".to_string()),
                urgent_title: "Hotfix production".to_string(),
                urgent_description: "Urgence test".to_string(),
                urgent_profile: RigourProfile::Leger,
                urgent_domains: vec!["ops".to_string()],
            },
        )
        .expect("push urgent");

    // Attente bloquante résolue par humain + attente ouverte
    let w1 = engine
        .open_wait(
            &agent,
            OpenWaitCmd {
                project_id: "trimtab".to_string(),
                task_id: Some(urgent.id.clone()),
                kind: WaitKind::Validation,
                blocking: true,
                prompt: "Valider bascule Kanban ?".to_string(),
                options_json: Some("[\"oui\",\"non\"]".to_string()),
            },
        )
        .expect("w1");
    let _w1_res = engine
        .resolve_wait(
            &human,
            ResolveWaitCmd {
                project_id: "trimtab".to_string(),
                wait_id: w1.id.clone(),
                resolution_note: "Approuvé par Thibaut".to_string(),
                satisfies_gate_id: None,
            },
        )
        .expect("resolve w1");
    let _w2 = engine
        .open_wait(
            &agent,
            OpenWaitCmd {
                project_id: "trimtab".to_string(),
                task_id: None,
                kind: WaitKind::Choix,
                blocking: false,
                prompt: "Choix non bloquant ouvert".to_string(),
                options_json: None,
            },
        )
        .expect("w2");

    // Inbox (1 promu + 1 ouvert)
    let i1 = engine
        .capture_inbox(
            &agent,
            CaptureInboxCmd {
                project_id: "trimtab".to_string(),
                title: "Idée promue".to_string(),
                body: "Détail".to_string(),
                source: "mcp".to_string(),
            },
        )
        .expect("i1");
    let _ = engine
        .promote_inbox(
            &human,
            PromoteInboxCmd {
                project_id: "trimtab".to_string(),
                item_id: i1.id.clone(),
                profile: RigourProfile::Leger,
                domains: vec!["ui".to_string()],
            },
        )
        .expect("promote i1");
    let _i2 = engine
        .capture_inbox(
            &agent,
            CaptureInboxCmd {
                project_id: "trimtab".to_string(),
                title: "Idée restée en inbox".to_string(),
                body: "À trier".to_string(),
                source: "ui".to_string(),
            },
        )
        .expect("i2");

    // Tâche sur le pack UI `/data/packs/custom-kanban`
    let _custom_task = engine
        .create_task(
            &agent,
            CreateTaskCmd {
                project_id: "custom-kanban".to_string(),
                title: "Tâche sur pack custom".to_string(),
                description: "Doit survivre à la restauration complète".to_string(),
                profile: RigourProfile::Leger,
                domains: vec![],
                parent_task_id: None,
                git_branch: None,
                base_commit: None,
                next_action: None,
            },
        )
        .expect("custom task");

    let baseline = state
        .db
        .export_json_snapshot(Some(&src_data_packs))
        .expect("baseline snapshot");
    assert!(baseline.tasks.len() >= 4);
    assert!(!baseline.task_evidences.is_empty());
    assert_eq!(baseline.user_waits.len(), 2);
    assert_eq!(baseline.inbox_items.len(), 2);
    assert!(!baseline.audit_events.is_empty());
    assert_eq!(baseline.data_packs.len(), 2);

    // -------------------------------------------------------------------------
    // CYCLE A : Bundle complet (`VACUUM INTO` + `/data/packs`) -> base vide -> restauration -> intégrité 100 %
    // -------------------------------------------------------------------------
    let bundle_dir = tempdir().expect("bundle dir");
    let manifest = create_backup_bundle(&state.db, Some(&src_data_packs), bundle_dir.path())
        .expect("create bundle");
    assert_eq!(manifest.counts, baseline.counts);

    let empty_dir_a = tempdir().expect("empty target A");
    let restored_db_path = empty_dir_a.path().join("trimtab.db");
    let restored_packs_dir = empty_dir_a.path().join("packs");
    let bundle_rep = restore_backup_bundle(
        bundle_dir.path(),
        &restored_db_path,
        Some(&restored_packs_dir),
    )
    .expect("restore bundle");
    assert!(bundle_rep.integrity_ok);
    assert_eq!(bundle_rep.data_packs_restored, 2);

    let restored_db = Database::open(&restored_db_path).expect("reopen restored db");
    let after_bundle = restored_db
        .export_json_snapshot(Some(&restored_packs_dir))
        .expect("after bundle snapshot");
    assert_eq!(after_bundle.projects, baseline.projects);
    assert_eq!(after_bundle.tasks, baseline.tasks);
    assert_eq!(after_bundle.task_evidences, baseline.task_evidences);
    assert_eq!(after_bundle.user_waits, baseline.user_waits);
    assert_eq!(after_bundle.inbox_items, baseline.inbox_items);
    assert_eq!(after_bundle.audit_events, baseline.audit_events);
    assert_eq!(after_bundle.radar_findings, baseline.radar_findings);
    assert_eq!(after_bundle.data_packs, baseline.data_packs);
    assert_eq!(after_bundle.payload_sha256, baseline.payload_sha256);

    // Vérifie que les packs restaurés dans `/data/packs` se rechargent sans erreur
    let packs_ro = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs");
    let merged =
        PackRegistry::load_merged(&packs_ro, Some(&restored_packs_dir)).expect("load merged");
    assert!(merged.projects.contains_key("custom-kanban"));

    // -------------------------------------------------------------------------
    // CYCLE B : API HTTP Admin (garde-fou D010 + snapshot WAL à chaud + export JSON -> base vide -> restore JSON)
    // -------------------------------------------------------------------------
    let app_src = router(state.clone());

    // Un agent est bloqué (403 Forbidden, D010) sur les 3 endpoints de sauvegarde/restauration
    let (st_agent_exp, _) = send_json(
        &app_src,
        Method::GET,
        "/v1/admin/backup/export",
        &[("x-trimtab-role", "agent")],
        None,
    )
    .await
    .expect("agent export");
    assert_eq!(st_agent_exp, StatusCode::FORBIDDEN);

    let (st_agent_snap, _) = send_json(
        &app_src,
        Method::POST,
        "/v1/admin/backup/snapshot",
        &[("x-trimtab-role", "agent")],
        None,
    )
    .await
    .expect("agent snap");
    assert_eq!(st_agent_snap, StatusCode::FORBIDDEN);

    // Humain crée un snapshot SQLite à chaud via HTTP
    let human_hdr = [("x-trimtab-role", "human"), ("x-trimtab-actor", "thibaut")];
    let (st_snap, snap_resp) = send_json(
        &app_src,
        Method::POST,
        "/v1/admin/backup/snapshot",
        &human_hdr,
        None,
    )
    .await
    .expect("human snap");
    assert_eq!(st_snap, StatusCode::CREATED);
    assert_eq!(snap_resp["backup"]["integrity_ok"], true);
    let snap_path = snap_resp["backup"]["path"].as_str().expect("snap path");
    assert!(Path::new(snap_path).is_file());

    // Humain exporte le snapshot JSON via HTTP
    let (st_exp, exported_json) = send_json(
        &app_src,
        Method::GET,
        "/v1/admin/backup/export",
        &human_hdr,
        None,
    )
    .await
    .expect("human export");
    assert_eq!(st_exp, StatusCode::OK);
    let exported_typed: BackupSnapshot =
        serde_json::from_value(exported_json.clone()).expect("deserialize snapshot");
    assert_eq!(exported_typed.payload_sha256, baseline.payload_sha256);

    // Base totalement vide dans un nouveau dossier + nouveau AppState
    let empty_dir_b = tempdir().expect("empty target B");
    let empty_state =
        setup_state_in(empty_dir_b.path(), OidcConfig::default()).expect("empty state");
    assert!(empty_state
        .engine
        .list_tasks("trimtab", None, 50)
        .expect("empty tasks")
        .is_empty());
    let app_empty = router(empty_state.clone());

    // Restauration JSON via HTTP Admin sur la base vide
    let (st_rest, rest_resp) = send_json(
        &app_empty,
        Method::POST,
        "/v1/admin/backup/restore",
        &human_hdr,
        Some(json!({ "snapshot": exported_json, "replace": true })),
    )
    .await
    .expect("human restore");
    assert_eq!(st_rest, StatusCode::OK, "restore failed: {rest_resp}");
    assert_eq!(rest_resp["restored"], true);
    assert_eq!(rest_resp["summary"]["integrity_ok"], true);
    assert_eq!(rest_resp["summary"]["foreign_keys_ok"], true);

    let after_json = empty_state
        .db
        .export_json_snapshot(Some(&empty_state.config.data_packs_dir()))
        .expect("after json restore");
    // `reload_merged_into_state` actualise `projects.updated_at` lors du rechargement à chaud ;
    // tous les champs métier des projets et l'intégralité des tables opérationnelles doivent être 100 % identiques.
    assert_eq!(after_json.projects.len(), baseline.projects.len());
    for (got, exp) in after_json.projects.iter().zip(baseline.projects.iter()) {
        assert_eq!(got.id, exp.id);
        assert_eq!(got.name, exp.name);
        assert_eq!(got.pack_id, exp.pack_id);
        assert_eq!(got.pack_sha256, exp.pack_sha256);
        assert_eq!(got.qdrant_prefix, exp.qdrant_prefix);
        assert_eq!(got.created_at, exp.created_at);
    }
    assert_eq!(after_json.tasks, baseline.tasks);
    assert_eq!(after_json.task_evidences, baseline.task_evidences);
    assert_eq!(after_json.user_waits, baseline.user_waits);
    assert_eq!(after_json.inbox_items, baseline.inbox_items);
    // Note : reload_merged_into_state ajoute les événements d'audit de rechargement des packs post-restauration,
    // donc tous les événements d'audit originaux doivent être présents à l'identique en préfixe.
    assert!(after_json.audit_events.len() >= baseline.audit_events.len());
    assert_eq!(
        after_json.audit_events.get(..baseline.audit_events.len()),
        Some(baseline.audit_events.as_slice())
    );
    assert_eq!(after_json.data_packs, baseline.data_packs);

    // Vérification bit-à-bit sur base SQLite totalement vide via import_json_snapshot direct (sans reload)
    let raw_empty_dir = tempdir().expect("raw empty");
    let raw_empty_db = Database::open(&raw_empty_dir.path().join("trimtab.db")).expect("raw db");
    let raw_packs = raw_empty_dir.path().join("packs");
    let raw_sum = raw_empty_db
        .import_json_snapshot(&exported_typed, Some(&raw_packs), true)
        .expect("direct import");
    assert!(raw_sum.integrity_ok && raw_sum.foreign_keys_ok);
    let after_direct = raw_empty_db
        .export_json_snapshot(Some(&raw_packs))
        .expect("direct export");
    assert_eq!(after_direct.payload_sha256, baseline.payload_sha256);
    assert_eq!(after_direct.projects, baseline.projects);
    assert_eq!(after_direct.audit_events, baseline.audit_events);

    // Vérifie qu'une nouvelle écriture après restauration fonctionne sans collision d'ID
    let post_task = empty_state
        .engine
        .create_task(
            &agent,
            CreateTaskCmd {
                project_id: "trimtab".to_string(),
                title: "Nouvelle tâche post-restauration".to_string(),
                description: String::new(),
                profile: RigourProfile::Leger,
                domains: vec![],
                parent_task_id: None,
                git_branch: None,
                base_commit: None,
                next_action: None,
            },
        )
        .expect("create task after restore");
    assert!(!baseline.tasks.iter().any(|t| t.id == post_task.id));

    // Vérifie OpenAPI 3.1 et UI hors-ligne sans CDN
    let (st_oa, oa) = send_json(&app_empty, Method::GET, "/openapi.json", &[], None)
        .await
        .expect("openapi");
    assert_eq!(st_oa, StatusCode::OK);
    let paths = oa["paths"].as_object().expect("paths");
    for expected in [
        "/v1/projects/{project_id}/events",
        "/v1/admin/backup/export",
        "/v1/admin/backup/snapshot",
        "/v1/admin/backup/restore",
    ] {
        assert!(paths.contains_key(expected), "OpenAPI manque {expected}");
    }

    let ui_req = Request::builder()
        .method(Method::GET)
        .uri("/")
        .body(Body::empty())
        .expect("ui req");
    let ui_resp = app_empty.clone().oneshot(ui_req).await.expect("ui resp");
    assert_eq!(ui_resp.status(), StatusCode::OK);
    let ui_html = String::from_utf8(
        ui_resp
            .into_body()
            .collect()
            .await
            .expect("ui body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    let js_req = Request::builder()
        .method(Method::GET)
        .uri("/assets/app.js")
        .body(Body::empty())
        .expect("app.js req");
    let js_resp = app_empty.oneshot(js_req).await.expect("app.js resp");
    assert_eq!(js_resp.status(), StatusCode::OK);
    let app_js = String::from_utf8(
        js_resp
            .into_body()
            .collect()
            .await
            .expect("app.js body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    assert!(ui_html.contains("liveBadge"));
    assert!(ui_html.contains("btnAdminBackupExport"));
    assert!(app_js.contains("EventSource"));
    assert!(app_js.contains("visibilitychange"));
    assert!(!ui_html.contains("cdn.jsdelivr.net"));
    assert!(!ui_html.contains("unpkg.com"));
    assert!(!app_js.contains("cdn.jsdelivr.net"));
    assert!(!app_js.contains("unpkg.com"));
}

#[test]
fn sse_ui_ticket_call_and_reconnect_timer_regression() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let app_js =
        std::fs::read_to_string(root.join("src/ui/app.js")).expect("lecture src/ui/app.js");

    // 1. Appel POST correct vers /events/ticket (signature api(path, opts = {}))
    assert!(
        app_js.contains("api(`/v1/projects/${p}/events/ticket`, { method: \"POST\" })"),
        "connectLiveEvents() doit appeler api(`/v1/projects/${{p}}/events/ticket`, {{ method: \"POST\" }})"
    );

    // 2. Aucun appel inversé api("METHOD", ...) dans l'ensemble de l'UI (serveur + trimtab-sync)
    for rel in [
        "src/ui/app.js",
        "src/ui/experience.js",
        "src/ui/graph_explorer.js",
        "src/ui/vector_map.js",
        "crates/trimtab-sync/src/ui/app.js",
    ] {
        let content = std::fs::read_to_string(root.join(rel))
            .unwrap_or_else(|e| panic!("lecture {rel} impossible : {e}"));
        for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
            for quote in ['"', '\'', '`'] {
                let bad_pattern = format!("api({quote}{method}{quote},");
                assert!(
                    !content.contains(&bad_pattern),
                    "appel api() avec arguments inversés détecté dans {rel} : {bad_pattern}"
                );
            }
        }
    }

    // 3. Unification du timer de reconnexion SSE sur state.sseReconnectTimer (plus de sseRetryTimer)
    assert!(
        !app_js.contains("sseRetryTimer"),
        "state.sseRetryTimer ne doit plus exister dans src/ui/app.js (unifié sur state.sseReconnectTimer)"
    );
    let connect_start = app_js
        .find("async function connectLiveEvents()")
        .expect("connectLiveEvents présent");
    let connect_end = app_js[connect_start..]
        .find("async function loadProjects(")
        .map(|offset| connect_start + offset)
        .unwrap_or(app_js.len());
    let connect_body = &app_js[connect_start..connect_end];
    assert!(
        connect_body.contains("clearTimeout(state.sseReconnectTimer)"),
        "connectLiveEvents() doit annuler state.sseReconnectTimer avant de replanifier"
    );
    assert!(
        connect_body.matches("state.sseReconnectTimer = setTimeout(").count() >= 2,
        "connectLiveEvents() doit utiliser state.sseReconnectTimer pour l'échec de ticket et l'erreur SSE"
    );
}
