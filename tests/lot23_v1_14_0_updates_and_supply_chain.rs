//! Tests d'intégration V1.14.0 :
//! - Endpoint `GET /v1/system/update-check` (détection nouvelle version, filtrage pré-releases,
//!   assainissement `release_url`, cache, désactivation air-gapped).
//! - Assets UI Web (`#updatePill`, `#updateDialog`, `/v1/system/update-check`) et OpenAPI.
//! - Hygiène chaîne d'approvisionnement (`docs/rfc/RFC-0001`, `RFC-0002`, zéro exception RustSec).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;

use trimtab::api::update_check::UpdateChecker;
use trimtab::api::{router, AppState};
use trimtab::config::AppConfig;
use trimtab::pack::PackRegistry;
use trimtab::security::OidcConfig;
use trimtab::storage::Database;

fn test_state(tmp: &TempDir, checker: UpdateChecker) -> AppState {
    let packs_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("packs");
    let config = Arc::new(AppConfig {
        bind: "127.0.0.1:0".parse().expect("bind valide"),
        db_path: tmp.path().join("trimtab.db"),
        packs_dir: packs_dir.clone(),
        work_dir: tmp.path().join("work"),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let db = Database::open(&config.db_path).expect("ouverture sqlite");
    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir).expect("chargement packs"));
    db.sync_projects(&packs).expect("sync projets");
    AppState::new(config, db, packs)
        .expect("init AppState")
        .with_update_checker(checker)
}

async fn spawn_mock_releases_server(payload: Value) -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let app = Router::new().route(
        "/releases/latest",
        get(move || {
            let payload = payload.clone();
            let hits = Arc::clone(&hits_clone);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                Json(payload)
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("local_addr mock");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/releases/latest"), hits)
}

async fn get_json(app: &Router, uri: &str) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(uri)
                .header("x-trimtab-actor", "local-admin")
                .header("x-trimtab-role", "human")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let val = serde_json::from_slice(&bytes).expect("json valide");
    (status, val)
}

#[tokio::test]
async fn update_check_detects_newer_version_caches_and_sanitizes_url() {
    let tmp = TempDir::new().expect("tempdir");
    let (url, hits) = spawn_mock_releases_server(json!({
        "tag_name": "v9.99.1",
        "html_url": "https://evil.example/phish",
        "published_at": "2026-12-20T10:00:00Z",
        "draft": false,
        "prerelease": false
    }))
    .await;

    let checker = UpdateChecker::with_endpoint(url, "1.14.0".to_string(), true);
    let app = router(test_state(&tmp, checker));

    let (status, body) = get_json(&app, "/v1/system/update-check").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["current_version"], "1.14.0");
    assert_eq!(body["latest_version"], "9.99.1");
    assert_eq!(body["update_available"], true);
    assert_eq!(
        body["release_url"],
        "https://github.com/CloudToDoor/Trimtab-Community/releases/tag/v9.99.1"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Deuxième appel servi depuis le cache sans nouvelle requête sortante.
    let (status2, body2) = get_json(&app, "/v1/system/update-check").await;
    assert_eq!(status2, StatusCode::OK);
    assert_eq!(body2["latest_version"], "9.99.1");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn update_check_ignores_prereleases_older_versions_and_disabled_mode() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Pré-release ignorée
    let (url_pre, _) = spawn_mock_releases_server(json!({
        "tag_name": "v2.0.0-rc.1",
        "html_url": "https://github.com/CloudToDoor/Trimtab-Community/releases/tag/v2.0.0-rc.1",
        "draft": false,
        "prerelease": true
    }))
    .await;
    let app_pre = router(test_state(
        &tmp,
        UpdateChecker::with_endpoint(url_pre, "1.14.0".to_string(), true),
    ));
    let (st_pre, body_pre) = get_json(&app_pre, "/v1/system/update-check").await;
    assert_eq!(st_pre, StatusCode::OK);
    assert_eq!(body_pre["update_available"], false);
    assert!(body_pre["latest_version"].is_null());

    // 2. Version identique ou plus ancienne -> update_available = false
    let (url_eq, _) = spawn_mock_releases_server(json!({
        "tag_name": "v1.14.0",
        "html_url": "https://github.com/CloudToDoor/Trimtab-Community/releases/tag/v1.14.0",
        "draft": false,
        "prerelease": false
    }))
    .await;
    let app_eq = router(test_state(
        &tmp,
        UpdateChecker::with_endpoint(url_eq, "1.14.0".to_string(), true),
    ));
    let (st_eq, body_eq) = get_json(&app_eq, "/v1/system/update-check").await;
    assert_eq!(st_eq, StatusCode::OK);
    assert_eq!(body_eq["update_available"], false);
    assert_eq!(body_eq["latest_version"], "1.14.0");

    // 3. Mode désactivé (air-gapped) -> zéro requête réseau
    let (url_dis, hits_dis) = spawn_mock_releases_server(json!({
        "tag_name": "v9.0.0",
        "draft": false,
        "prerelease": false
    }))
    .await;
    let app_dis = router(test_state(
        &tmp,
        UpdateChecker::with_endpoint(url_dis, "1.14.0".to_string(), false),
    ));
    let (st_dis, body_dis) = get_json(&app_dis, "/v1/system/update-check").await;
    assert_eq!(st_dis, StatusCode::OK);
    assert_eq!(body_dis["enabled"], false);
    assert_eq!(body_dis["update_available"], false);
    assert_eq!(hits_dis.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn ui_assets_openapi_rfcs_and_audit_config_are_aligned() {
    let tmp = TempDir::new().expect("tempdir");
    let checker = UpdateChecker::with_endpoint(
        "http://127.0.0.1:1/unused".to_string(),
        "1.14.0".to_string(),
        false,
    );
    let app = router(test_state(&tmp, checker));

    // UI HTML et JS contiennent la notification de mise à jour
    let html_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("html");
    let html = String::from_utf8(
        html_resp
            .into_body()
            .collect()
            .await
            .expect("bytes")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    assert!(html.contains("id=\"updatePill\""));
    assert!(html.contains("id=\"updateDialog\""));

    let js_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/experience.js")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("js");
    let js = String::from_utf8(
        js_resp
            .into_body()
            .collect()
            .await
            .expect("bytes")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    assert!(js.contains("/v1/system/update-check"));

    // OpenAPI déclare /v1/system/update-check
    let (st_oa, oa) = get_json(&app, "/openapi.json").await;
    assert_eq!(st_oa, StatusCode::OK);
    assert!(oa["paths"]["/v1/system/update-check"]["get"].is_object());

    // RFC-0001 et zéro exception RustSec présents dans le dépôt (RFC-0002 transférée en privé Enterprise/Bridge)
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(root
        .join("docs/rfc/RFC-0001-semver-et-releases.md")
        .is_file());
    assert!(!root
        .join("docs/rfc/RFC-0002-fleet-control-plane.md")
        .exists());
    let audit_toml = std::fs::read_to_string(root.join(".cargo/audit.toml")).expect("audit.toml");
    assert!(
        !audit_toml.contains("RUSTSEC-2024-0449"),
        ".cargo/audit.toml ne doit plus ignorer RUSTSEC-2024-0449 après la migration serde-saphyr"
    );
}
