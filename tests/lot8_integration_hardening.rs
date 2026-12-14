//! Tests d'intégration — durcissement multi-forges, OIDC PKCE, CLI D010, /metrics Prometheus,
//! worker de réplication, ergonomie multi-dépôts et `vault_dir` (zéro couplage métier, D001).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::tempdir;
use tower::ServiceExt;

use trimtab::api::{router, AppState};
use trimtab::codegraph::{CodeGraphEngine, ReindexRequest};
use trimtab::config::AppConfig;
use trimtab::domain::ActorContext;
use trimtab::forge::transport::replicate_ref_ephemeral;
use trimtab::forge::GitProviderKind;
use trimtab::pack::repos::{ForgeEndpointDef, MirrorDef, RepoCodegraphDef, RepoDef};
use trimtab::pack::PackRegistry;
use trimtab::security::OidcConfig;
use trimtab::storage::Database;

/// URL `file://` portable : sous Windows, `C:\…` devient `file:///C:/…`. Les barres inverses
/// seraient lues comme des échappements dans un scalaire YAML entre guillemets.
fn file_url(path: &Path) -> String {
    let unix_like = path.display().to_string().replace('\\', "/");
    format!("file:///{}", unix_like.trim_start_matches('/'))
}

fn setup_default_pack(root: &Path) -> Arc<PackRegistry> {
    let packs_dir = root.join("packs");
    let proj_dir = packs_dir.join("default");
    std::fs::create_dir_all(&proj_dir).expect("mkdir pack");
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    std::fs::copy(
        manifest_dir.join("packs/default/protocols.yaml"),
        proj_dir.join("protocols.yaml"),
    )
    .expect("copy proto");
    std::fs::copy(
        manifest_dir.join("packs/default/rules.yaml"),
        proj_dir.join("rules.yaml"),
    )
    .expect("copy rules");
    std::fs::write(
        proj_dir.join("pack.yaml"),
        "version: 1\nid: default-v1\nproject_id: default\nname: Demo\nfiles:\n  protocols: protocols.yaml\n  rules: rules.yaml\n",
    )
    .expect("write pack");
    Arc::new(PackRegistry::load_from_path(&packs_dir).expect("load pack"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn git_https_uses_basic_auth_and_never_bearer_or_leaks_secret() {
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    async fn capture_auth(
        State(captured): State<Arc<Mutex<Vec<String>>>>,
        headers: HeaderMap,
    ) -> StatusCode {
        if let Some(val) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
            captured.lock().expect("lock").push(val.to_string());
        }
        StatusCode::UNAUTHORIZED
    }

    let app = Router::new()
        .route("/org/private.git/info/refs", get(capture_auth))
        .route("/gitlab/private.git/info/refs", get(capture_auth))
        .with_state(Arc::clone(&captured));

    let listener =
        tokio::net::TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = tempdir().expect("tempdir");
    let packs = setup_default_pack(tmp.path());
    let db = Database::open(&tmp.path().join("trimtab.db")).expect("db");
    db.sync_projects(&packs).expect("sync");
    let cg = CodeGraphEngine::new(db, packs, tmp.path().join("work"));

    let secret_tok = "pat_secret_git_basic_999";
    let env_name = "TRIMTAB_TEST_GIT_BASIC_TOK";
    std::env::set_var(env_name, secret_tok);

    // 1. CodeGraph shallow clone vers serveur HTTP (Forgejo / GitHub -> x-access-token:<tok>)
    let err = cg
        .reindex_remote(
            &ActorContext::agent("tester", "s1"),
            &ReindexRequest {
                project_id: "default".to_string(),
                repo_id: "private".to_string(),
                clone_url: format!("http://{addr}/org/private.git"),
                branch: None,
                auth_token_env: Some(env_name.to_string()),
                optional: false,
            },
        )
        .expect_err("mock returns 401");
    let err_msg = err.to_string();
    assert!(
        !err_msg.contains(secret_tok),
        "le secret ne doit jamais fuiter dans l'erreur Git : {err_msg}"
    );

    // 2. Replicator fetch vers serveur HTTP GitLab -> oauth2:<tok>
    let repo = RepoDef {
        id: "gl-repo".to_string(),
        source: ForgeEndpointDef {
            provider: GitProviderKind::Gitlab,
            base_url: None,
            clone_url: format!("http://{addr}/gitlab/private.git"),
            repo: "gitlab/private".to_string(),
            webhook_secret_env: None,
            token_env: Some(env_name.to_string()),
        },
        mirrors: vec![],
        codegraph: RepoCodegraphDef::default(),
    };
    let mirror = MirrorDef {
        id: "m1".to_string(),
        provider: GitProviderKind::Github,
        base_url: None,
        clone_url: format!("http://{addr}/org/private.git"),
        repo: "org/private".to_string(),
        token_env: None,
        triggers: vec![],
        branches: vec![],
        tags: vec![],
        sync_releases: false,
        on_diverged: trimtab::forge::DivergencePolicy::BlockWithUserWait,
        retry_max_attempts: 1,
    };
    let _ = replicate_ref_ephemeral(
        &tmp.path().join("work"),
        "default",
        &repo,
        &mirror,
        "refs/heads/main",
    )
    .expect("outcome");

    std::env::remove_var(env_name);
    srv.abort();

    let seen = captured.lock().expect("lock").clone();
    assert!(
        seen.len() >= 2,
        "git doit avoir envoyé les en-têtes Authorization : {seen:?}"
    );
    let expected_default = format!(
        "Basic {}",
        BASE64_STANDARD.encode(format!("x-access-token:{secret_tok}"))
    );
    let expected_gitlab = format!(
        "Basic {}",
        BASE64_STANDARD.encode(format!("oauth2:{secret_tok}"))
    );
    assert!(
        seen.iter().any(|h| h == &expected_default),
        "attendu Authorization Basic x-access-token, reçu : {seen:?}"
    );
    assert!(
        seen.iter().any(|h| h == &expected_gitlab),
        "attendu Authorization Basic oauth2 pour GitLab, reçu : {seen:?}"
    );
    assert!(
        seen.iter()
            .all(|h| !h.to_ascii_lowercase().starts_with("bearer")),
        "aucun en-tête bearer ne doit être envoyé à Git Smart HTTP : {seen:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oidc_auth_config_discovers_pkce_endpoints_and_callback_serves_ui() {
    let idp_listener =
        tokio::net::TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind idp");
    let idp_addr = idp_listener.local_addr().expect("idp addr");
    let issuer = format!("http://{idp_addr}");
    let issuer_cl = issuer.clone();

    let idp_app = Router::new().route(
        "/.well-known/openid-configuration",
        get(move || {
            let iss = issuer_cl.clone();
            async move {
                Json(json!({
                    "issuer": iss,
                    "jwks_uri": format!("{iss}/oauth/v2/keys"),
                    "authorization_endpoint": format!("{iss}/oauth/v2/authorize"),
                    "token_endpoint": format!("{iss}/oauth/v2/token"),
                    "end_session_endpoint": format!("{iss}/oidc/v1/end_session")
                }))
            }
        }),
    );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(idp_listener, idp_app).await;
    });

    let tmp = tempdir().expect("tempdir");
    let packs = setup_default_pack(tmp.path());
    let db = Database::open(&tmp.path().join("trimtab.db")).expect("db");
    db.sync_projects(&packs).expect("sync");

    let oidc_cfg = OidcConfig {
        enabled: true,
        issuer_url: Some(issuer.clone()),
        client_id: Some("trimtab-spa-client".to_string()),
        role_claim: "urn:zitadel:iam:org:project:roles".to_string(),
        ..OidcConfig::default()
    };
    let config = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path: tmp.path().join("trimtab.db"),
        packs_dir: tmp.path().join("packs"),
        work_dir: tmp.path().join("work"),
        qdrant_url: "http://127.0.0.1:6333".to_string(),
        llm_mode: "off".to_string(),
        oidc: oidc_cfg,
    });
    let state = AppState::new(config, db, packs).expect("state");
    let app = router(state);

    // 1. /auth/config est public et découvre les endpoints PKCE + ajoute automatiquement le scope Zitadel
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/config")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.expect("b").to_bytes();
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(body["oidc_enabled"], true);
    assert_eq!(body["client_id"], "trimtab-spa-client");
    assert_eq!(body["redirect_uri_path"], "/auth/callback");
    assert_eq!(
        body["authorization_endpoint"],
        format!("{issuer}/oauth/v2/authorize")
    );
    assert_eq!(body["token_endpoint"], format!("{issuer}/oauth/v2/token"));
    assert!(
        body["scopes"]
            .as_str()
            .unwrap_or("")
            .contains("urn:zitadel:iam:org:project:roles"),
        "le scope Zitadel doit être ajouté automatiquement : {body}"
    );

    // 2. /auth/callback sert la SPA et /assets/app.js porte le flux PKCE sans 401
    let cb = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/callback?code=abc&state=xyz")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(cb.status(), StatusCode::OK);
    let html = String::from_utf8(
        cb.into_body()
            .collect()
            .await
            .expect("b")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    assert!(html.contains("btnOidcLogin"));
    assert!(html.contains("/assets/app.js"));

    let app_js_resp = app
        .oneshot(
            Request::builder()
                .uri("/assets/app.js")
                .body(Body::empty())
                .expect("app.js req"),
        )
        .await
        .expect("app.js resp");
    assert_eq!(app_js_resp.status(), StatusCode::OK);
    let app_js = String::from_utf8(
        app_js_resp
            .into_body()
            .collect()
            .await
            .expect("app.js body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    assert!(app_js.contains("code_challenge_method"));
    assert!(app_js.contains("handleOidcCallbackIfPresent"));

    srv.abort();
}

#[tokio::test]
async fn cli_blocks_as_human_direct_sqlite_when_oidc_enabled() {
    use clap::Parser;
    use trimtab::cli::{run, Cli};
    use trimtab::domain::{OpenWaitCmd, ProtocolEngine, WaitKind};

    let tmp = tempdir().expect("tempdir");
    let packs = setup_default_pack(tmp.path());
    let db_path = tmp.path().join("trimtab.db");
    let packs_dir = tmp.path().join("packs");
    let db = Database::open(&db_path).expect("db");
    db.sync_projects(&packs).expect("sync");

    let engine = ProtocolEngine::new(db.clone(), packs);
    let wait = engine
        .open_wait(
            &ActorContext::agent("bot", "s1"),
            OpenWaitCmd {
                project_id: "default".to_string(),
                task_id: None,
                kind: WaitKind::Validation,
                blocking: true,
                prompt: "Validation humaine requise".to_string(),
                options_json: None,
            },
        )
        .expect("open wait");

    // 1. Avec --oidc-issuer actif : `wait resolve --as-human` est strictement refusé (D010)
    let cli_wait = Cli::try_parse_from([
        "trimtab",
        "--db-path",
        &db_path.display().to_string(),
        "--packs-dir",
        &packs_dir.display().to_string(),
        "--oidc-issuer",
        "https://auth.example.com",
        "wait",
        "resolve",
        "--project",
        "default",
        &wait.id,
        "--as-human",
        "--note",
        "tentative contournement",
    ])
    .expect("parse wait cli");
    let err = run(cli_wait)
        .await
        .expect_err("doit refuser --as-human en mode OIDC");
    assert!(
        err.to_string().contains("D010") && err.to_string().contains("OIDC"),
        "message d'erreur attendu explicite D010/OIDC : {err}"
    );

    // L'attente bloquante doit être restée ouverte dans SQLite !
    let still_open = engine
        .list_open_waits("default", None, 10)
        .expect("list waits");
    assert_eq!(still_open.len(), 1);
    assert_eq!(still_open[0].id, wait.id);

    // 2. Avec --oidc-issuer actif : `task evidence --as-human` est également refusé (D010)
    let cli_ev = Cli::try_parse_from([
        "trimtab",
        "--db-path",
        &db_path.display().to_string(),
        "--packs-dir",
        &packs_dir.display().to_string(),
        "--oidc-issuer",
        "https://auth.example.com",
        "task",
        "evidence",
        "--project",
        "default",
        "default-T-0001",
        "--gate",
        "plan_valide",
        "--as-human",
    ])
    .expect("parse evidence cli");
    assert!(run(cli_ev).await.is_err());

    // 3. Sans OIDC (mode local) : `wait resolve --as-human` reste fonctionnel
    let cli_local = Cli::try_parse_from([
        "trimtab",
        "--db-path",
        &db_path.display().to_string(),
        "--packs-dir",
        &packs_dir.display().to_string(),
        "wait",
        "resolve",
        "--project",
        "default",
        &wait.id,
        "--as-human",
        "--note",
        "validé localement",
    ])
    .expect("parse local wait cli");
    run(cli_local)
        .await
        .expect("résolution locale --as-human autorisée sans OIDC");
    assert!(engine
        .list_open_waits("default", None, 10)
        .expect("list waits")
        .is_empty());
}

#[tokio::test]
async fn metrics_endpoint_exposes_prometheus_004_series() {
    use trimtab::domain::{CaptureInboxCmd, CreateTaskCmd, OpenWaitCmd, RigourProfile, WaitKind};

    let tmp = tempdir().expect("tempdir");
    let packs = setup_default_pack(tmp.path());
    let db_path = tmp.path().join("trimtab.db");
    let db = Database::open(&db_path).expect("db");
    db.sync_projects(&packs).expect("sync");

    let config = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path,
        packs_dir: tmp.path().join("packs"),
        work_dir: tmp.path().join("work"),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let state = AppState::new(config, db, packs).expect("state");
    let actor = ActorContext::agent("bot", "s1");

    let _ = state
        .engine
        .create_task(
            &actor,
            CreateTaskCmd {
                project_id: "default".to_string(),
                title: "Tâche métrique".to_string(),
                description: String::new(),
                profile: RigourProfile::Leger,
                domains: vec![],
                parent_task_id: None,
                git_branch: None,
                base_commit: None,
                next_action: None,
            },
        )
        .expect("task");
    let _ = state
        .engine
        .open_wait(
            &actor,
            OpenWaitCmd {
                project_id: "default".to_string(),
                task_id: None,
                kind: WaitKind::Validation,
                blocking: true,
                prompt: "Bloquant".to_string(),
                options_json: None,
            },
        )
        .expect("wait");
    let _ = state
        .engine
        .capture_inbox(
            &actor,
            CaptureInboxCmd {
                project_id: "default".to_string(),
                title: "Idée".to_string(),
                body: String::new(),
                source: "test".to_string(),
            },
        )
        .expect("inbox");

    let app = router(state);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");

    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(ct, "text/plain; version=0.0.4; charset=utf-8");

    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");

    for expected in [
        "trimtab_up 1",
        "trimtab_tasks_total{project=\"default\",state=\"triage\"} 1",
        "trimtab_waits_open{project=\"default\",blocking=\"true\"} 1",
        "trimtab_waits_open{project=\"default\",blocking=\"false\"} 0",
        "trimtab_inbox_open{project=\"default\"} 1",
        "trimtab_code_files{project=\"default\"} 0",
        "trimtab_code_symbols{project=\"default\"} 0",
        "trimtab_code_edges{project=\"default\"} 0",
        "# TYPE trimtab_replication_jobs gauge",
        "# TYPE trimtab_repo_sync_status gauge",
        "trimtab_qdrant_reachable 0",
        "trimtab_sqlite_db_bytes ",
        "trimtab_sqlite_wal_bytes ",
    ] {
        assert!(
            body.contains(expected),
            "métrique attendue manquante '{expected}' dans :\n{body}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replication_worker_processes_due_retries_and_shuts_down_cleanly() {
    use std::process::Command;
    use std::time::Duration;
    use trimtab::forge::spawn_replication_worker;

    let tmp = tempdir().expect("tempdir");
    let src_bare = tmp.path().join("src.git");
    let src_work = tmp.path().join("src-work");
    let mir_bare = tmp.path().join("mir.git");
    std::fs::create_dir_all(&src_bare).expect("mkdir");
    std::fs::create_dir_all(&src_work).expect("mkdir");

    let run_git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&src_bare, &["init", "--bare"]);
    run_git(&src_work, &["init", "-b", "main"]);
    run_git(&src_work, &["config", "user.email", "t@trimtab.local"]);
    run_git(&src_work, &["config", "user.name", "Trimtab"]);
    std::fs::write(src_work.join("main.rs"), "fn main() {}\n").expect("write");
    run_git(&src_work, &["add", "."]);
    run_git(&src_work, &["commit", "-m", "init"]);
    run_git(
        &src_work,
        &["remote", "add", "origin", &src_bare.to_string_lossy()],
    );
    run_git(&src_work, &["push", "origin", "main"]);

    let packs_dir = tmp.path().join("packs");
    let proj_dir = packs_dir.join("default");
    std::fs::create_dir_all(&proj_dir).expect("mkdir");
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    std::fs::copy(
        manifest_dir.join("packs/default/protocols.yaml"),
        proj_dir.join("protocols.yaml"),
    )
    .expect("proto");
    std::fs::copy(
        manifest_dir.join("packs/default/rules.yaml"),
        proj_dir.join("rules.yaml"),
    )
    .expect("rules");
    std::fs::write(
        proj_dir.join("pack.yaml"),
        "version: 1\nid: default-v1\nproject_id: default\nname: Demo\nfiles:\n  protocols: protocols.yaml\n  rules: rules.yaml\n  repos: repos.yaml\n",
    )
    .expect("pack");
    std::fs::write(
        proj_dir.join("repos.yaml"),
        format!(
            "version: 1\nrepositories:\n  - id: app\n    source:\n      provider: generic_git\n      clone_url: \"{}\"\n      repo: \"org/app\"\n    mirrors:\n      - id: m1\n        provider: generic_git\n        clone_url: \"{}\"\n        repo: \"backup/app\"\n        triggers: [push]\n        branches: [\"main\"]\n        retry_max_attempts: 3\n",
            file_url(&src_bare),
            file_url(&mir_bare)
        ),
    )
    .expect("repos");

    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir).expect("load"));
    let db_path = tmp.path().join("trimtab.db");
    let db = Database::open(&db_path).expect("db");
    db.sync_projects(&packs).expect("sync");
    let config = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path: db_path.clone(),
        packs_dir,
        work_dir: tmp.path().join("work"),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let state = AppState::new(config, db, packs).expect("state");

    // 1. Miroir absent -> le premier traitement échoue en erreur transitoire et planifie un retry
    state
        .forge
        .enqueue_manual_sync(
            &ActorContext::agent("bot", "s1"),
            "default",
            "app",
            "refs/heads/main",
            "abc",
        )
        .expect("enqueue");
    let first = state
        .forge
        .process_pending_jobs("default", 10)
        .await
        .expect("process");
    assert_eq!(first.failed, 1);

    // 2. Le miroir redevient disponible et le retry est rendu échu (`next_retry_at` dans le passé)
    std::fs::create_dir_all(&mir_bare).expect("mkdir mir");
    run_git(&mir_bare, &["init", "--bare"]);
    {
        let raw_conn = rusqlite::Connection::open(&db_path).expect("conn");
        raw_conn
            .execute(
                "UPDATE replication_jobs SET next_retry_at = '2020-01-01T00:00:00.000Z' WHERE project_id = 'default'",
                [],
            )
            .expect("backdate retry");
    }

    // 3. Le worker Tokio dépile automatiquement le retry et s'arrête proprement au signal shutdown
    let (tx, rx) = tokio::sync::watch::channel(false);
    let handle =
        spawn_replication_worker(state.forge.clone(), Duration::from_millis(50), rx, || true);

    let mut synced = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let states = state
            .forge
            .list_sync_states("default", 10)
            .expect("list states");
        if states.first().is_some_and(|s| s.sync_status == "synced") {
            synced = true;
            break;
        }
    }
    assert!(
        synced,
        "le worker Tokio doit avoir réessayé et synchronisé le job"
    );

    let _ = tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("arrêt propre dans les 2s")
        .expect("join ok");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graph_reindex_supports_repo_id_from_repos_yaml_and_all_batch_and_vault_dir_guard() {
    use std::process::Command;

    let tmp = tempdir().expect("tempdir");

    let make_repo = |name: &str, code: &str| -> std::path::PathBuf {
        let bare = tmp.path().join(format!("{name}.git"));
        let work = tmp.path().join(format!("{name}-work"));
        std::fs::create_dir_all(&bare).expect("mkdir");
        std::fs::create_dir_all(&work).expect("mkdir");
        for (dir, args) in [
            (&bare, vec!["init", "--bare", "-b", "main"]),
            (&work, vec!["init", "-b", "main"]),
            (&work, vec!["config", "user.email", "t@trimtab.local"]),
            (&work, vec!["config", "user.name", "Trimtab"]),
        ] {
            let out = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(&args)
                .output()
                .expect("git");
            assert!(out.status.success());
        }
        std::fs::write(work.join("lib.rs"), code).expect("write");
        let bare_str = bare.to_string_lossy().into_owned();
        for args in [
            vec!["add", "."],
            vec!["commit", "-m", "init"],
            vec!["remote", "add", "origin", bare_str.as_str()],
            vec!["push", "origin", "main"],
        ] {
            let out = Command::new("git")
                .arg("-C")
                .arg(&work)
                .args(&args)
                .output()
                .expect("git");
            assert!(out.status.success());
        }
        bare
    };

    let r1 = make_repo("repo1", "pub fn alpha_service() -> i32 { 1 }\n");
    let r2 = make_repo("repo2", "pub fn beta_service() -> i32 { 2 }\n");
    let r3 = make_repo("repo3", "pub fn disabled_service() -> i32 { 3 }\n");

    let packs_dir = tmp.path().join("packs");
    let proj_dir = packs_dir.join("multi");
    std::fs::create_dir_all(proj_dir.join("my-vault")).expect("mkdir vault");
    std::fs::write(
        proj_dir.join("my-vault/00-Accueil.md"),
        "# Accueil\nNote de test\n",
    )
    .expect("write note");
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    std::fs::copy(
        manifest_dir.join("packs/default/protocols.yaml"),
        proj_dir.join("protocols.yaml"),
    )
    .expect("proto");
    std::fs::copy(
        manifest_dir.join("packs/default/rules.yaml"),
        proj_dir.join("rules.yaml"),
    )
    .expect("rules");
    std::fs::write(
        proj_dir.join("pack.yaml"),
        "version: 1\nid: multi-v1\nproject_id: multi\nname: Multi\nvault_dir: my-vault\nfiles:\n  protocols: protocols.yaml\n  rules: rules.yaml\n  repos: repos.yaml\n",
    )
    .expect("pack");
    std::fs::write(
        proj_dir.join("repos.yaml"),
        format!(
            r#"version: 1
repositories:
  - id: repo-one
    source:
      provider: generic_git
      clone_url: "{}"
      repo: "org/repo-one"
    codegraph:
      enabled: true
      branch: main
  - id: repo-two
    source:
      provider: generic_git
      clone_url: "{}"
      repo: "org/repo-two"
    codegraph:
      enabled: true
  - id: repo-disabled
    source:
      provider: generic_git
      clone_url: "{}"
      repo: "org/repo-disabled"
    codegraph:
      enabled: false
"#,
            file_url(&r1),
            file_url(&r2),
            file_url(&r3)
        ),
    )
    .expect("repos");

    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir).expect("load"));
    assert_eq!(
        packs.get("multi").expect("pack").vault_dir.as_deref(),
        Some(proj_dir.join("my-vault").as_path())
    );

    let db_path = tmp.path().join("trimtab.db");
    let db = Database::open(&db_path).expect("db");
    db.sync_projects(&packs).expect("sync");
    let config = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path,
        packs_dir: packs_dir.clone(),
        work_dir: tmp.path().join("work"),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let state = AppState::new(config, db, packs).expect("state");
    let app = router(state.clone());

    // 1. POST /graph/reindex avec uniquement {"repo_id": "repo-one"} -> lit repos.yaml
    let resp1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/projects/multi/graph/reindex")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "repo_id": "repo-one", "wait": true }).to_string(),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp1.status(), StatusCode::OK);
    let b1: Value =
        serde_json::from_slice(&resp1.into_body().collect().await.expect("b").to_bytes())
            .expect("json");
    assert_eq!(b1["status"], "succeeded", "{b1}");
    assert_eq!(b1["result"]["reports"][0]["repo_id"], "repo-one");
    assert_eq!(b1["result"]["reports"][0]["files_indexed"], 1);

    // 2. POST /graph/reindex avec {"all": true} -> indexe repo-one et repo-two, ignore repo-disabled
    let resp_all = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/projects/multi/graph/reindex")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "all": true, "wait": true }).to_string()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp_all.status(), StatusCode::OK);
    let ball: Value =
        serde_json::from_slice(&resp_all.into_body().collect().await.expect("b").to_bytes())
            .expect("json");
    assert_eq!(ball["result"]["total_repos"], 2, "{ball}");
    assert_eq!(ball["result"]["succeeded"], 2);
    assert_eq!(ball["result"]["failed"], 0);

    let syms = state
        .codegraph
        .search_symbols("multi", "service", None, 20)
        .expect("search");
    assert!(syms.iter().any(|s| s.name == "alpha_service"));
    assert!(syms.iter().any(|s| s.name == "beta_service"));
    assert!(!syms.iter().any(|s| s.name == "disabled_service"));

    // 3. POST /memory/index-vault avec corps vide `{}` résout `vault_dir` de `pack.yaml`
    // (et échoue proprement sur `inference_error` puisque embeddings=off, pas `missing_vault_dir`!)
    let resp_v = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/projects/multi/memory/index-vault")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp_v.status(), StatusCode::BAD_REQUEST);
    let bv: Value =
        serde_json::from_slice(&resp_v.into_body().collect().await.expect("b").to_bytes())
            .expect("json");
    assert_eq!(bv["error"], "inference_error");

    // 4. Anti-path-traversal sur `vault_dir` dans `pack.yaml` (`..` et chemin absolu hors `/vault`)
    let bad_pack_dir = tmp.path().join("bad-pack");
    std::fs::create_dir_all(&bad_pack_dir).expect("mkdir");
    std::fs::write(
        bad_pack_dir.join("pack.yaml"),
        "version: 1\nid: bad-v1\nname: Bad\nvault_dir: \"../outside\"\n",
    )
    .expect("write");
    assert!(trimtab::pack::LoadedPack::load_from_dir(&bad_pack_dir).is_err());

    std::fs::write(
        bad_pack_dir.join("pack.yaml"),
        "version: 1\nid: bad-v2\nname: Bad2\nvault_dir: \"/etc/passwd\"\n",
    )
    .expect("write");
    assert!(trimtab::pack::LoadedPack::load_from_dir(&bad_pack_dir).is_err());

    // Chemin absolu autorisé sous `/vault`
    std::fs::write(
        bad_pack_dir.join("pack.yaml"),
        "version: 1\nid: ok-v3\nname: OkVault\nvault_dir: \"/vault/mon-projet\"\n",
    )
    .expect("write");
    let ok_loaded = trimtab::pack::LoadedPack::load_from_dir(&bad_pack_dir).expect("ok /vault");
    assert_eq!(
        ok_loaded.vault_dir.as_deref(),
        Some(Path::new("/vault/mon-projet"))
    );
}

#[tokio::test]
async fn cli_init_and_doctor_work_end_to_end() {
    use trimtab::cli::doctor::{run_doctor, CheckStatus, DoctorArgs};
    use trimtab::cli::init::{run_init, InitArgs};

    let tmp = tempdir().expect("tempdir");

    // 1. `trimtab init` génère .env, packs/demo/* et GUIDE-BOOTSTRAP.md, puis est idempotent
    let init_args = InitArgs {
        project: "demo".to_string(),
        name: Some("Projet Demo".to_string()),
        dir: tmp.path().to_path_buf(),
        vault: None,
        with_oidc: true,
        with_openbao: true,
        force: false,
        json: false,
        ..InitArgs::default()
    };
    let rep1 = run_init(&init_args).expect("init 1");
    assert_eq!(rep1.project_id, "demo");
    assert_eq!(rep1.created.len(), 8);
    assert!(rep1.skipped.is_empty());
    assert!(tmp.path().join(".env").is_file());
    assert!(tmp.path().join("packs/demo/pack.yaml").is_file());
    assert!(tmp.path().join("packs/demo/resources.yaml").is_file());
    assert!(tmp.path().join("packs/demo/GUIDE-BOOTSTRAP.md").is_file());

    // Second appel sans --force : aucun écrasement
    let rep2 = run_init(&init_args).expect("init 2");
    assert!(rep2.created.is_empty());
    assert_eq!(rep2.skipped.len(), 8);

    // 2. `trimtab doctor` valide SQLite WAL, le pack généré, inférence off, OIDC désactivé, secrets et git
    let cfg = AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path: tmp.path().join("data/trimtab.db"),
        packs_dir: tmp.path().join("packs"),
        work_dir: tmp.path().join("work"),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    };
    let doctor_args = DoctorArgs {
        json: false,
        check_git: None,
        git_url: None,
        git_token_env: None,
    };

    // v1.8.0 : base encore absente => avertissement explicite, et doctor ne crée aucun fichier.
    let before = run_doctor(&cfg, &doctor_args).await;
    assert!(
        before.healthy,
        "base absente = avertissement seulement : {before:?}"
    );
    assert!(before.checks.iter().any(|c| c.name == "sqlite_wal"
        && c.status == CheckStatus::Warn
        && c.details.contains("non créée par doctor")));
    assert!(!cfg.db_path.exists(), "doctor ne doit pas créer la base");

    // Base créée (comme par `trimtab serve`) => contrôle WAL complet.
    drop(Database::open(&cfg.db_path).expect("création base"));
    let doc = run_doctor(&cfg, &doctor_args).await;
    assert!(doc.healthy, "doctor doit être sain en mode local : {doc:?}");
    assert!(doc
        .checks
        .iter()
        .any(|c| c.name == "sqlite_wal" && c.status == CheckStatus::Ok));
    assert!(doc
        .checks
        .iter()
        .any(|c| c.name == "packs" && c.status == CheckStatus::Ok));
}
