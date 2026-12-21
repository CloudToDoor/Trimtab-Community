//! Tests d'intégration V1.18.0 :
//! - Rôle OIDC `viewer` lecture seule strict (HTTP 403 sur mutations, lecture autorisée,
//!   MCP `tools/list` limité aux outils `readOnlyHint: true`, MCP `tools/call` refusé sur écritures).
//! - Alignement du scoping OIDC `sub:` sur `claim_task` (HTTP & MCP).
//! - Rétrocompatibilité SQLite avec une base existante ayant déjà appliqué `0009_v1_15_fleet_bridge`.
//! - Retrait de `/v1/system/fleet` de l'édition publique `Trimtab-Community`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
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
use trimtab::pack::PackRegistry;
use trimtab::security::OidcConfig;
use trimtab::storage::Database;

struct KeyMaterial {
    kid: String,
    pkcs8: Vec<u8>,
    jwk: Value,
}

fn generate_ed25519_key(kid: &str) -> Result<KeyMaterial, Box<dyn std::error::Error>> {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| std::io::Error::other("echec generation cle Ed25519"))?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| std::io::Error::other("echec lecture pkcs8 Ed25519"))?;
    let pub_x = URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
    let jwk = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "use": "sig",
        "kid": kid,
        "x": pub_x,
    });
    Ok(KeyMaterial {
        kid: kid.to_string(),
        pkcs8: pkcs8.as_ref().to_vec(),
        jwk,
    })
}

fn sign_jwt(key: &KeyMaterial, claims: &Value) -> Result<String, Box<dyn std::error::Error>> {
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(key.kid.clone());
    let enc = EncodingKey::from_ed_der(&key.pkcs8);
    Ok(encode(&header, claims, &enc)?)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone)]
struct MockIdpState {
    issuer: String,
    jwk: Value,
}

async fn start_mock_idp(jwk: Value) -> Result<String, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let issuer = format!("http://{addr}");
    let state = MockIdpState {
        issuer: issuer.clone(),
        jwk,
    };

    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|State(st): State<MockIdpState>| async move {
                Json(json!({
                    "issuer": st.issuer,
                    "jwks_uri": format!("{}/oauth/v2/keys", st.issuer),
                }))
            }),
        )
        .route(
            "/oauth/v2/keys",
            get(|State(st): State<MockIdpState>| async move { Json(json!({ "keys": [st.jwk] })) }),
        )
        .with_state(state);

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    Ok(issuer)
}

async fn send_json(
    app: &Router,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> Result<(StatusCode, Value), Box<dyn std::error::Error>> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let req = if let Some(payload) = body {
        builder
            .header("content-type", "application/json")
            .body(Body::from(payload.to_string()))?
    } else {
        builder.body(Body::empty())?
    };

    let resp = app.clone().oneshot(req).await?;
    let status = resp.status();
    let bytes = resp.into_body().collect().await?.to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    Ok((status, val))
}

#[tokio::test]
async fn oidc_viewer_role_is_strictly_read_only_across_http_and_mcp() {
    let key = generate_ed25519_key("k-viewer").expect("key");
    let issuer = start_mock_idp(key.jwk.clone()).await.expect("mock idp");

    let dir = tempdir().expect("tempdir");
    let db = Database::open(&dir.path().join("trimtab.db")).expect("open db");
    let packs_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("packs");
    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir).expect("load packs"));
    db.sync_projects(&packs).expect("sync projects");

    let oidc_cfg = OidcConfig {
        enabled: true,
        issuer_url: Some(issuer.clone()),
        jwks_url: None,
        audience: Some("trimtab-api".to_string()),
        role_claim: "urn:zitadel:iam:org:project:roles".to_string(),
        human_role_value: "human".to_string(),
        agent_role_value: "agent".to_string(),
        viewer_role_value: "viewer".to_string(),
        ..OidcConfig::default()
    };

    let cfg = Arc::new(AppConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 7420)),
        db_path: dir.path().join("trimtab.db"),
        packs_dir,
        work_dir: dir.path().join("work"),
        qdrant_url: "http://127.0.0.1:6333".to_string(),
        llm_mode: "off".to_string(),
        oidc: oidc_cfg,
    });
    let state = AppState::new(cfg, db, packs).expect("app state");
    let app = router(state);

    let now = unix_now();
    let viewer_jwt = sign_jwt(
        &key,
        &json!({
            "iss": issuer,
            "sub": "viewer-sub-001",
            "aud": "trimtab-api",
            "name": "Observateur Externe",
            "exp": now + 600,
            "iat": now,
            "urn:zitadel:iam:org:project:roles": {
                "viewer": { "org": "demo" }
            }
        }),
    )
    .expect("viewer jwt");

    let agent_jwt = sign_jwt(
        &key,
        &json!({
            "iss": issuer,
            "sub": "agent-sub-002",
            "aud": "trimtab-api",
            "name": "Agent IA",
            "exp": now + 600,
            "iat": now,
            "urn:zitadel:iam:org:project:roles": {
                "agent": { "org": "demo" }
            }
        }),
    )
    .expect("agent jwt");

    // 0. /auth/config publie `viewer_role_value` et `/v1/system/fleet` n'existe plus (404)
    let (st_cfg, cfg_body) = send_json(&app, "GET", "/auth/config", None, None)
        .await
        .expect("auth config");
    assert_eq!(st_cfg, StatusCode::OK);
    assert_eq!(cfg_body["viewer_role_value"], "viewer");

    let (st_fleet, _) = send_json(&app, "GET", "/v1/system/fleet", Some(&agent_jwt), None)
        .await
        .expect("fleet removed");
    assert_eq!(st_fleet, StatusCode::NOT_FOUND);

    // 1. Agent crée une tâche pour qu'il y ait des données lisibles
    let (st_create, task_val) = send_json(
        &app,
        "POST",
        "/v1/projects/default/tasks",
        Some(&agent_jwt),
        Some(json!({ "title": "Tâche visible par viewer", "profile": "leger" })),
    )
    .await
    .expect("agent create");
    assert_eq!(st_create, StatusCode::CREATED, "body={task_val}");
    let task_id = task_val["id"].as_str().expect("task_id").to_string();

    // 2. Viewer : lectures HTTP & POST lecture seule autorisés (200)
    for (method, uri, body) in [
        ("GET", "/v1/projects", None),
        ("GET", "/v1/projects/default/tasks", None),
        ("GET", "/v1/projects/default/inbox", None),
        ("GET", "/v1/projects/default/waits", None),
        ("GET", "/v1/system/licence", None),
        (
            "POST",
            "/v1/projects/default/events/ticket",
            Some(json!({})),
        ),
    ] {
        let (st, resp) = send_json(&app, method, uri, Some(&viewer_jwt), body)
            .await
            .expect("viewer read");
        assert_eq!(
            st,
            StatusCode::OK,
            "viewer lecture {method} {uri} refusée: {resp}"
        );
    }

    // 3. Viewer : TOUTES les mutations HTTP et endpoints admin refusés en 403 Forbidden
    let forbidden_cases = vec![
        (
            "POST",
            "/v1/projects/default/tasks".to_string(),
            Some(json!({ "title": "Interdit", "profile": "leger" })),
        ),
        (
            "POST",
            format!("/v1/projects/default/tasks/{task_id}/claim"),
            Some(json!({ "session_id": "s-viewer", "expected_version": 1 })),
        ),
        (
            "POST",
            "/v1/projects/default/inbox".to_string(),
            Some(json!({ "title": "Capture interdite" })),
        ),
        (
            "POST",
            "/v1/projects/default/waits".to_string(),
            Some(json!({
                "task_id": task_id,
                "kind": "decision",
                "prompt": "Interdit",
                "session_id": "s-viewer"
            })),
        ),
        (
            "POST",
            "/v1/projects/default/graph/reindex".to_string(),
            Some(json!({ "all": true })),
        ),
        (
            "POST",
            "/v1/projects/default/exec".to_string(),
            Some(json!({ "target_id": "t", "command": "uname" })),
        ),
        (
            "POST",
            "/v1/projects/default/design/apply".to_string(),
            Some(json!({ "file": "a.op", "operations": [] })),
        ),
        (
            "PUT",
            "/v1/system/flags/module.radar".to_string(),
            Some(json!({ "enabled": false })),
        ),
        (
            "PUT",
            "/v1/admin/preferences".to_string(),
            Some(json!({ "default_project_id": "default" })),
        ),
        ("GET", "/v1/admin/backup/export".to_string(), None),
    ];
    for (method, uri, body) in forbidden_cases {
        let (st, resp) = send_json(&app, method, &uri, Some(&viewer_jwt), body)
            .await
            .expect("viewer forbidden");
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "viewer {method} {uri} aurait dû être 403, reçu {st}: {resp}"
        );
    }

    // 4. MCP `tools/list` pour `viewer` : uniquement des outils `readOnlyHint: true`
    let (st_list, list_resp) = send_json(
        &app,
        "POST",
        "/mcp",
        Some(&viewer_jwt),
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })),
    )
    .await
    .expect("mcp tools/list");
    assert_eq!(st_list, StatusCode::OK);
    let viewer_tools = list_resp["result"]["tools"]
        .as_array()
        .expect("viewer tools array");
    assert!(
        !viewer_tools.is_empty(),
        "viewer doit voir les outils MCP en lecture seule"
    );
    for tool in viewer_tools {
        assert_eq!(
            tool["annotations"]["readOnlyHint"].as_bool(),
            Some(true),
            "outil non lecture seule exposé au viewer : {}",
            tool["name"]
        );
    }
    assert!(viewer_tools.iter().any(|t| t["name"] == "list_tasks"));
    assert!(!viewer_tools.iter().any(|t| t["name"] == "create_task"));
    assert!(!viewer_tools.iter().any(|t| t["name"] == "capture_inbox"));

    // 5. MCP `tools/call` en lecture seule réussit pour `viewer`
    let (st_read_call, read_call_resp) = send_json(
        &app,
        "POST",
        "/mcp",
        Some(&viewer_jwt),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "list_tasks",
                "arguments": { "project_id": "default" }
            }
        })),
    )
    .await
    .expect("mcp list_tasks");
    assert_eq!(st_read_call, StatusCode::OK);
    assert_ne!(
        read_call_resp["result"]["isError"].as_bool(),
        Some(true),
        "list_tasks aurait dû réussir pour viewer: {read_call_resp}"
    );

    // 6. MCP `tools/call` en écriture est rejeté pour `viewer`
    for (tool_name, args) in [
        (
            "create_task",
            json!({ "project_id": "default", "title": "Nope", "profile": "leger" }),
        ),
        (
            "capture_inbox",
            json!({ "project_id": "default", "title": "Nope" }),
        ),
        (
            "claim_task",
            json!({ "project_id": "default", "task_id": task_id, "session_id": "s1", "expected_version": 1 }),
        ),
    ] {
        let (st_w, w_resp) = send_json(
            &app,
            "POST",
            "/mcp",
            Some(&viewer_jwt),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": tool_name, "arguments": args }
            })),
        )
        .await
        .expect("mcp write denied");
        assert_eq!(st_w, StatusCode::OK);
        assert_eq!(
            w_resp["result"]["isError"].as_bool(),
            Some(true),
            "MCP {tool_name} aurait dû être refusé pour viewer: {w_resp}"
        );
    }

    // 7. Correctif V1.18.0 : `claim_task` MCP scoppe bien `session_id` par `sub:` OIDC
    //    comme `open_wait` / `record_evidence`, sans conflit de session !
    let (st_claim, claim_resp) = send_json(
        &app,
        "POST",
        "/mcp",
        Some(&agent_jwt),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "claim_task",
                "arguments": {
                    "project_id": "default",
                    "task_id": task_id,
                    "session_id": "stable-sess-01",
                    "expected_version": 1
                }
            }
        })),
    )
    .await
    .expect("mcp claim");
    assert_eq!(st_claim, StatusCode::OK);
    assert_ne!(
        claim_resp["result"]["isError"].as_bool(),
        Some(true),
        "claim_task MCP a échoué : {claim_resp}"
    );
    let claimed_text = claim_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        claimed_text.contains("agent-sub-002:stable-sess-01"),
        "owner_session doit être scopé par sub OIDC : {claimed_text}"
    );

    // L'appel `open_wait` avec le MÊME `session_id` brut ("stable-sess-01") doit réussir !
    let (st_wait, wait_resp) = send_json(
        &app,
        "POST",
        "/mcp",
        Some(&agent_jwt),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "open_wait",
                "arguments": {
                    "project_id": "default",
                    "task_id": task_id,
                    "kind": "validation",
                    "prompt": "Validation test",
                    "blocking": true,
                    "session_id": "stable-sess-01"
                }
            }
        })),
    )
    .await
    .expect("mcp open_wait");
    assert_eq!(st_wait, StatusCode::OK);
    assert_ne!(
        wait_resp["result"]["isError"].as_bool(),
        Some(true),
        "open_wait après claim_task avec même session_id aurait dû réussir : {wait_resp}"
    );

    // Pause courte pour laisser le runtime Tokio nettoyer proprement
    tokio::time::sleep(Duration::from_millis(10)).await;
}

#[test]
fn database_open_remains_compatible_with_existing_0009_fleet_migration_row() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("legacy-v1-17.db");

    // 1. Ouvre et migre une base normale
    let db = Database::open(&db_path).expect("initial open");
    drop(db);

    // 2. Simule une base issue de v1.15–v1.17 ayant déjà appliqué 0009_v1_15_fleet_bridge
    let raw = rusqlite::Connection::open(&db_path).expect("raw sqlite open");
    raw.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
        ("0009_v1_15_fleet_bridge", "2026-12-15T00:00:00Z"),
    )
    .expect("insert legacy 0009 row");
    drop(raw);

    // 3. Ré-ouverture en v1.18.0 : aucune erreur et schéma intact
    let _reopened = Database::open(&db_path).expect("reopen legacy db cleanly");
    let raw2 = rusqlite::Connection::open(&db_path).expect("raw sqlite verify");
    let cnt: i64 = raw2
        .query_row(
            "SELECT COUNT(*) FROM schema_migrations WHERE version = '0008_v1_12_vault_git_cache'",
            [],
            |row| row.get(0),
        )
        .expect("query schema_migrations");
    assert!(cnt > 0);
}
