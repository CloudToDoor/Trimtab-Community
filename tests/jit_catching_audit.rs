//! Suite de *Catching Just-in-Time Tests* (paradigme Meta Engineering 2026) & tests d'invariants.
//! Chaque test cible une frontière critique (sécurité OIDC/rôles, path traversal, ReDoS glob,
//! isolation multi-projets, concurrence optimiste, profondeur AST, administration `human`-only).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
use trimtab::codegraph::parser::parse_source;
use trimtab::codegraph::CodeLanguage;
use trimtab::config::AppConfig;
use trimtab::pack::repos::matches_glob_pattern;
use trimtab::pack::{LoadedPack, PackError, PackRegistry};
use trimtab::security::{OidcConfig, OidcVerifier};
use trimtab::storage::Database;

async fn req_json(
    app: &Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Result<(StatusCode, Value), Box<dyn std::error::Error>> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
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
async fn catching_oidc_blocks_all_unauthenticated_reads_process_jobs_and_admin() {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("pkcs8");
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("pair");
    let jwk = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "use": "sig",
        "kid": "k1",
        "x": URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let issuer = format!("http://{addr}");
    let jwks_payload = json!({ "keys": [jwk] });
    let idp_app = Router::new()
        .route(
            "/jwks",
            get(|State(j): State<Value>| async move { Json(j) }),
        )
        .with_state(jwks_payload);
    tokio::spawn(async move {
        let _ = axum::serve(listener, idp_app).await;
    });

    let dir = tempdir().expect("tempdir");
    let db = Database::open(&dir.path().join("trimtab.db")).expect("db");
    let packs_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("packs");
    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir).expect("packs"));
    db.sync_projects(&packs).expect("sync");

    let oidc_cfg = OidcConfig {
        enabled: true,
        issuer_url: Some(issuer.clone()),
        jwks_url: Some(format!("{issuer}/jwks")),
        audience: Some("trimtab".to_string()),
        ..OidcConfig::default()
    };
    let config = Arc::new(AppConfig {
        bind: "127.0.0.1:0".parse::<SocketAddr>().expect("addr"),
        db_path: dir.path().join("trimtab.db"),
        packs_dir,
        work_dir: dir.path().join("work"),
        qdrant_url: "http://127.0.0.1:6333".to_string(),
        llm_mode: "off".to_string(),
        oidc: oidc_cfg.clone(),
    });
    let mut state = AppState::new(config, db, packs).expect("state");
    state.oidc = OidcVerifier::new(oidc_cfg).expect("verifier");
    let app = router(state);

    // Tous les endpoints /v1/* (y compris lecture et process-jobs) doivent refuser sans Bearer.
    let protected_gets = [
        "/v1/projects",
        "/v1/projects/trimtab/tasks",
        "/v1/projects/trimtab/waits",
        "/v1/projects/trimtab/inbox",
        "/v1/projects/trimtab/audit",
        "/v1/projects/trimtab/graph/search?q=test",
        "/v1/projects/trimtab/memory/search?q=test",
        "/v1/projects/trimtab/repos/status",
        "/v1/admin/overview",
        "/v1/admin/projects/trimtab/pack",
        "/v1/admin/bootstrap",
    ];
    for uri in protected_gets {
        let (status, _) = req_json(&app, "GET", uri, &[], None).await.expect("req");
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "endpoint GET {uri} doit exiger OIDC Bearer"
        );
    }

    let (status, _) = req_json(
        &app,
        "POST",
        "/v1/projects/trimtab/repos/process-jobs",
        &[],
        Some(json!({ "limit": 5 })),
    )
    .await
    .expect("process-jobs");
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Vérifie que le schéma `bearer` insensible à la casse (RFC 6750) fonctionne avec un JWT valide.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let mut hdr = Header::new(Algorithm::EdDSA);
    hdr.kid = Some("k1".to_string());
    let token = encode(
        &hdr,
        &json!({
            "iss": issuer,
            "aud": "trimtab",
            "sub": "u-1",
            "exp": now + 300,
            "roles": ["human"]
        }),
        &EncodingKey::from_ed_der(pkcs8.as_ref()),
    )
    .expect("encode");

    let lower_auth = format!("bearer {token}");
    let (status, _) = req_json(
        &app,
        "GET",
        "/v1/admin/overview",
        &[("authorization", &lower_auth)],
        None,
    )
    .await
    .expect("valid lowercase bearer");
    assert_eq!(status, StatusCode::OK);

    // Un jeton contenant un espace interne ou caractère de contrôle doit être rejeté.
    let bad_auth = format!("Bearer {token} injected");
    let (status, _) = req_json(
        &app,
        "GET",
        "/v1/admin/overview",
        &[("authorization", &bad_auth)],
        None,
    )
    .await
    .expect("bad bearer");
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[test]
fn catching_pack_path_traversal_glob_redos_and_sql_identifier_guard() {
    // 1. Path traversal dans pack.yaml -> rejeté.
    let dir = tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("pack.yaml"),
        "version: 1\nid: evil\nname: Evil\nfiles:\n  protocols: \"../../etc/passwd\"\n",
    )
    .expect("write evil pack");
    let err = LoadedPack::load_from_dir(dir.path()).expect_err("path traversal doit echouer");
    assert!(matches!(err, PackError::InvalidManifest(_)));

    // 2. Glob multi-jokers + résistance au backtracking exponentiel (DoS CPU).
    assert!(matches_glob_pattern("release/*/v*", "release/2026/v1.2.3"));
    assert!(matches_glob_pattern(
        "**/target/**",
        "crates/a/target/debug/x"
    ));
    assert!(!matches_glob_pattern("release/*/v*", "release/2026/beta1"));

    let bomb_value = format!("{}c", "a".repeat(250));
    let t0 = Instant::now();
    assert!(!matches_glob_pattern("a*a*a*a*a*a*a*a*a*b", &bomb_value));
    assert!(
        t0.elapsed() < Duration::from_millis(50),
        "le matcher glob ne doit jamais exploser en temps"
    );

    // 3. Garde-fou d'identifiant sur Database::table_columns.
    let db = Database::open_in_memory().expect("db");
    assert!(db.table_columns("tasks; DROP TABLE tasks;").is_err());
    assert!(db.table_columns("").is_err());
}

#[test]
fn catching_deeply_nested_ast_never_overflows_stack() {
    let depth = 200;
    let mut rust_src = String::from("pub fn deep() {\n");
    for _ in 0..depth {
        rust_src.push_str("{ ");
    }
    rust_src.push_str("leaf();");
    for _ in 0..depth {
        rust_src.push_str(" }");
    }
    rust_src.push_str("\n}\n");

    let parsed = parse_source("src/deep.rs", &rust_src, CodeLanguage::Rust).expect("parse deep");
    assert!(parsed.symbols.iter().any(|s| s.name == "deep"));
}

#[tokio::test]
async fn catching_cross_project_isolation_and_parallel_optimistic_lock() {
    let dir = tempdir().expect("tempdir");
    let db = Database::open(&dir.path().join("trimtab.db")).expect("db");
    let packs_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("packs");
    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir).expect("packs"));
    db.sync_projects(&packs).expect("sync");

    let config = Arc::new(AppConfig {
        bind: "127.0.0.1:0".parse::<SocketAddr>().expect("addr"),
        db_path: dir.path().join("trimtab.db"),
        packs_dir,
        work_dir: dir.path().join("work"),
        qdrant_url: "http://127.0.0.1:6333".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let app = router(AppState::new(config, db, packs).expect("state"));

    // Crée une tâche et une attente dans `trimtab`.
    let (st, task) = req_json(
        &app,
        "POST",
        "/v1/projects/trimtab/tasks",
        &[("x-trimtab-actor", "agent-a"), ("x-trimtab-role", "agent")],
        Some(json!({ "title": "Tache isolee", "profile": "standard" })),
    )
    .await
    .expect("create");
    assert_eq!(st, StatusCode::CREATED);
    let task_id = task
        .get("id")
        .and_then(Value::as_str)
        .expect("id")
        .to_string();

    // Attaque cross-project : tenter de lire ou revendiquer la tâche `trimtab` via `default` -> 404.
    let (st, _) = req_json(
        &app,
        "GET",
        &format!("/v1/projects/default/tasks/{task_id}"),
        &[],
        None,
    )
    .await
    .expect("cross get");
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Concurrence optimiste : 8 agents revendiquent simultanément la même version=1 -> exactement 1 succès.
    let mut handles = Vec::new();
    for i in 0..8 {
        let app_clone = app.clone();
        let tid = task_id.clone();
        handles.push(tokio::spawn(async move {
            let sess = format!("sess-{i}");
            let (status, _) = req_json(
                &app_clone,
                "POST",
                &format!("/v1/projects/trimtab/tasks/{tid}/claim"),
                &[
                    ("x-trimtab-actor", "agent"),
                    ("x-trimtab-role", "agent"),
                    ("x-trimtab-session", &sess),
                ],
                Some(json!({ "expected_version": 1, "session_id": sess })),
            )
            .await
            .expect("claim");
            status
        }));
    }

    let mut ok_count = 0_usize;
    let mut conflict_count = 0_usize;
    for h in handles {
        match h.await.expect("join") {
            StatusCode::OK => ok_count += 1,
            StatusCode::CONFLICT => conflict_count += 1,
            other => panic!("statut inattendu en concurrence optimiste : {other}"),
        }
    }
    assert_eq!(ok_count, 1, "exactement 1 agent doit obtenir le verrou");
    assert_eq!(
        conflict_count, 7,
        "les 7 autres doivent recevoir 409 Conflict"
    );
}

#[tokio::test]
async fn admin_api_enforces_human_role_hot_reloads_packs_and_runs_jit_advisor() {
    let dir = tempdir().expect("tempdir");
    let packs_dir = dir.path().join("packs");
    let p1 = packs_dir.join("alpha");
    std::fs::create_dir_all(&p1).expect("mkdir");
    std::fs::write(
        p1.join("pack.yaml"),
        "version: 1\nid: alpha-v1\nproject_id: alpha\nname: Alpha\nfiles:\n  protocols: protocols.yaml\n",
    )
    .expect("pack.yaml");
    std::fs::copy(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("packs/default/protocols.yaml"),
        p1.join("protocols.yaml"),
    )
    .expect("copy proto");

    let db = Database::open(&dir.path().join("trimtab.db")).expect("db");
    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir).expect("load"));
    db.sync_projects(&packs).expect("sync");

    let config = Arc::new(AppConfig {
        bind: "127.0.0.1:0".parse::<SocketAddr>().expect("addr"),
        db_path: dir.path().join("trimtab.db"),
        packs_dir: packs_dir.clone(),
        work_dir: dir.path().join("work"),
        qdrant_url: "http://127.0.0.1:6333".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let app = router(AppState::new(config, db, packs).expect("state"));

    // 1. Overview & inspection pack & kit bootstrap
    let (st, ov) = req_json(&app, "GET", "/v1/admin/overview", &[], None)
        .await
        .expect("overview");
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        ov.get("projects").and_then(Value::as_array).map(Vec::len),
        Some(1)
    );

    let (st_agent_pack, _) = req_json(&app, "GET", "/v1/admin/projects/alpha/pack", &[], None)
        .await
        .expect("pack agent");
    assert_eq!(st_agent_pack, StatusCode::FORBIDDEN);

    let (st, pack_info) = req_json(
        &app,
        "GET",
        "/v1/admin/projects/alpha/pack",
        &[("x-trimtab-actor", "thibaut"), ("x-trimtab-role", "human")],
        None,
    )
    .await
    .expect("pack");
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        pack_info.get("project_id").and_then(Value::as_str),
        Some("alpha")
    );
    assert!(pack_info
        .get("protocol")
        .and_then(|p| p.get("gates"))
        .and_then(Value::as_array)
        .is_some_and(|g| !g.is_empty()));
    assert!(pack_info
        .get("protocol")
        .and_then(|p| p.get("profiles"))
        .and_then(|p| p.get("standard"))
        .and_then(|p| p.get("required_gates"))
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty()));

    let (st_agent_boot, _) = req_json(
        &app,
        "GET",
        "/v1/admin/bootstrap?project_id=alpha&api_url=http://127.0.0.1:7420",
        &[],
        None,
    )
    .await
    .expect("bootstrap agent");
    assert_eq!(st_agent_boot, StatusCode::FORBIDDEN);

    let (st, boot) = req_json(
        &app,
        "GET",
        "/v1/admin/bootstrap?project_id=alpha&api_url=http://127.0.0.1:7420",
        &[("x-trimtab-actor", "thibaut"), ("x-trimtab-role", "human")],
        None,
    )
    .await
    .expect("bootstrap");
    assert_eq!(st, StatusCode::OK);
    assert!(boot
        .get("agents_md")
        .and_then(Value::as_str)
        .unwrap_or("")
        .contains("--project alpha"));

    // 2. Un agent ne peut PAS recharger les packs ni lancer wal_checkpoint (D010 -> 403).
    let (st, _) = req_json(
        &app,
        "POST",
        "/v1/admin/packs/reload",
        &[("x-trimtab-actor", "bot"), ("x-trimtab-role", "agent")],
        None,
    )
    .await
    .expect("agent reload");
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = req_json(
        &app,
        "POST",
        "/v1/admin/db/checkpoint",
        &[("x-trimtab-actor", "bot"), ("x-trimtab-role", "agent")],
        None,
    )
    .await
    .expect("agent checkpoint");
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. Ajout d'un second pack sur disque + hot-reload par un humain -> disponible immédiatement.
    let p2 = packs_dir.join("beta");
    std::fs::create_dir_all(&p2).expect("mkdir p2");
    std::fs::write(
        p2.join("pack.yaml"),
        "version: 1\nid: beta-v1\nproject_id: beta\nname: Beta\n",
    )
    .expect("write p2");

    let (st, rel) = req_json(
        &app,
        "POST",
        "/v1/admin/packs/reload",
        &[("x-trimtab-actor", "thibaut"), ("x-trimtab-role", "human")],
        None,
    )
    .await
    .expect("human reload");
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rel.get("projects_count").and_then(Value::as_u64), Some(2));

    let (st, _) = req_json(
        &app,
        "GET",
        "/v1/admin/projects/beta/pack",
        &[("x-trimtab-actor", "thibaut"), ("x-trimtab-role", "human")],
        None,
    )
    .await
    .expect("beta pack live");
    assert_eq!(st, StatusCode::OK);

    let (st, cp) = req_json(
        &app,
        "POST",
        "/v1/admin/db/checkpoint",
        &[("x-trimtab-actor", "thibaut"), ("x-trimtab-role", "human")],
        None,
    )
    .await
    .expect("checkpoint");
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        cp.get("executed_by").and_then(Value::as_str),
        Some("thibaut")
    );

    // 4. Conseiller JiT Catching Tests (lecture seule)
    let (st, task) = req_json(
        &app,
        "POST",
        "/v1/projects/alpha/tasks",
        &[("x-trimtab-actor", "thibaut"), ("x-trimtab-role", "human")],
        Some(json!({ "title": "Durcir OIDC", "profile": "critique" })),
    )
    .await
    .expect("create task");
    assert_eq!(st, StatusCode::CREATED);
    let tid = task.get("id").and_then(Value::as_str).expect("tid");

    let (st, jit_rep) = req_json(
        &app,
        "POST",
        &format!("/v1/projects/alpha/advisor/tasks/{tid}/jit-tests"),
        &[("x-trimtab-actor", "thibaut"), ("x-trimtab-role", "human")],
        None,
    )
    .await
    .expect("jit tests");
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        jit_rep.get("advisory_only").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        jit_rep.get("role").and_then(Value::as_str),
        Some("jit_catching_tests")
    );
}
