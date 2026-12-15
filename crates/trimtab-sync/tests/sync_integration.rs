#![allow(clippy::expect_used)]

use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tower::ServiceExt;

use trimtab_sync::config::{
    ensure_disjoint_paths, validate_git_branch_name, validate_git_remote_name,
    validate_local_abs_path, validate_remote_url, validate_slug, RemoteServer, SyncMode,
    SyncTarget, TargetKind,
};
use trimtab_sync::engine::SyncEngine;
use trimtab_sync::git::SyncHealth;
use trimtab_sync::web::{build_router, WebState};
use trimtab_sync::windows::{
    build_target_from_windows_task, disable_windows_task, parse_scheduled_tasks_json,
};

fn run_git_cmd(args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .output()
        .expect("git command");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_bare_remote(bare_dir: &Path) {
    let p = bare_dir.to_string_lossy().to_string();
    run_git_cmd(&["init", "--bare", "-b", "main", &p]);
}

fn init_separated_vault(work_tree: &Path, git_dir: &Path, remote_bare: &Path) {
    std::fs::create_dir_all(work_tree).expect("mkdir work_tree");
    std::fs::create_dir_all(git_dir.parent().expect("parent")).expect("mkdir git_dir parent");
    let wt = work_tree.to_string_lossy().to_string();
    let gd = git_dir.to_string_lossy().to_string();
    let rm = remote_bare.to_string_lossy().to_string();
    let gd_arg = format!("--git-dir={gd}");
    let wt_arg = format!("--work-tree={wt}");

    run_git_cmd(&[&gd_arg, &wt_arg, "init", "-b", "main"]);
    run_git_cmd(&[&gd_arg, "config", "user.name", "Trimtab Sync Test"]);
    run_git_cmd(&[&gd_arg, "config", "user.email", "sync@trimtab.local"]);
    run_git_cmd(&[&gd_arg, "remote", "add", "origin", &rm]);

    std::fs::write(work_tree.join("00-Accueil.md"), "# Vault Test\n").expect("write note");
    run_git_cmd(&[&gd_arg, &wt_arg, "add", "-A"]);
    run_git_cmd(&[&gd_arg, &wt_arg, "commit", "-m", "init vault"]);
    run_git_cmd(&[&gd_arg, &wt_arg, "push", "-u", "origin", "main"]);
}

#[tokio::test]
async fn vault_sync_commits_pushes_notifies_remote_and_blocks_on_divergence_d013() {
    let tmp = tempdir().expect("tempdir");
    let bare_remote = tmp.path().join("remote-vault.git");
    let vault_wt = tmp.path().join("cloud-drive").join("MyVault");
    let vault_gd = tmp.path().join("outside-cloud").join("myvault.git");
    init_bare_remote(&bare_remote);
    init_separated_vault(&vault_wt, &vault_gd, &bare_remote);

    // Mini serveur Trimtab déporté mock pour vérifier ?refresh=true
    let refresh_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&refresh_hits);
    let mock_remote = Router::new()
        .route(
            "/v1/projects",
            get(|| async {
                Json(json!([
                    { "project_id": "alpha", "name": "Projet Alpha", "is_default": true }
                ]))
            }),
        )
        .route(
            "/v1/projects/alpha/vault/list",
            get(move || {
                let hits = Arc::clone(&hits_clone);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    Json(json!({ "vaults": [], "notes": [] }))
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let mock_addr = listener.local_addr().expect("mock addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_remote).await;
    });

    let cfg_path = tmp.path().join("sync-cfg").join("config.yaml");
    let engine = SyncEngine::open(cfg_path).expect("open engine");
    engine
        .upsert_remote(RemoteServer {
            id: "prod".to_string(),
            name: "Trimtab Prod".to_string(),
            url: format!("http://{mock_addr}"),
            token_env: None,
            oidc_secret_env: None,
            oidc_issuer: None,
            oidc_scopes: None,
        })
        .expect("upsert remote");

    engine
        .upsert_target(SyncTarget {
            id: "vault-alpha".to_string(),
            name: "Vault Alpha".to_string(),
            kind: TargetKind::Vault,
            work_tree: vault_wt.display().to_string(),
            git_dir: Some(vault_gd.display().to_string()),
            remote: "origin".to_string(),
            branch: "main".to_string(),
            mode: SyncMode::AutoCommitPush,
            interval_secs: 600,
            watch_fs: false,
            debounce_secs: 15,
            paused: false,
            project_id: Some("alpha".to_string()),
            remote_server_id: Some("prod".to_string()),
            vault_id: Some("obsidian".to_string()),
            notify_remote_refresh: true,
            imported_from_task: None,
        })
        .expect("upsert target");

    // 1. Modification d'une note -> commit + push + notification Trimtab distant (?refresh=true)
    std::fs::write(vault_wt.join("Note.md"), "# Note 1\nContenu modifié.\n").expect("write note");
    let rt1 = engine
        .sync_target_now("vault-alpha", "test")
        .await
        .expect("sync 1");
    assert_eq!(rt1.health, SyncHealth::Synced, "rt1={rt1:?}");
    assert_eq!(refresh_hits.load(Ordering::SeqCst), 1);

    // 2. Deuxième synchro sans changement -> reste à jour sans re-pousser ni re-notifier
    let rt2 = engine
        .sync_target_now("vault-alpha", "test")
        .await
        .expect("sync 2");
    assert_eq!(rt2.health, SyncHealth::Synced);
    assert_eq!(refresh_hits.load(Ordering::SeqCst), 1);

    // 3. Divergence simulée : un autre clone pousse sur le bare remote pendant qu'on modifie en local
    let other_clone = tmp.path().join("other-clone");
    let bare_s = bare_remote.to_string_lossy().to_string();
    let other_s = other_clone.to_string_lossy().to_string();
    run_git_cmd(&["clone", &bare_s, &other_s]);
    run_git_cmd(&["-C", &other_s, "config", "user.name", "Other"]);
    run_git_cmd(&["-C", &other_s, "config", "user.email", "other@local"]);
    std::fs::write(
        other_clone.join("Autre.md"),
        "# Commit concurrent distant\n",
    )
    .expect("write");
    run_git_cmd(&["-C", &other_s, "add", "-A"]);
    run_git_cmd(&["-C", &other_s, "commit", "-m", "concurrent remote"]);
    run_git_cmd(&["-C", &other_s, "push", "origin", "main"]);

    std::fs::write(vault_wt.join("LocalOnly.md"), "# Commit local divergent\n").expect("write");
    let rt3 = engine
        .sync_target_now("vault-alpha", "test")
        .await
        .expect("sync 3");
    assert_eq!(
        rt3.health,
        SyncHealth::Diverged,
        "D013 : une divergence doit bloquer sans force-push : {rt3:?}"
    );
    // Le commit concurrent distant ne doit pas avoir été écrasé
    let remote_log = Command::new("git")
        .args(["--git-dir", &bare_s, "log", "-n", "1", "--pretty=%s"])
        .output()
        .expect("git log bare");
    assert_eq!(
        String::from_utf8_lossy(&remote_log.stdout).trim(),
        "concurrent remote"
    );
}

#[tokio::test]
async fn repo_monitor_and_pull_ff_only_preserve_dirty_worktree() {
    let tmp = tempdir().expect("tempdir");
    let bare = tmp.path().join("code-remote.git");
    init_bare_remote(&bare);
    let repo_dir = tmp.path().join("my-repo");
    let bare_s = bare.to_string_lossy().to_string();
    let repo_s = repo_dir.to_string_lossy().to_string();
    run_git_cmd(&["init", "-b", "main", &repo_s]);
    run_git_cmd(&["-C", &repo_s, "config", "user.name", "Dev"]);
    run_git_cmd(&["-C", &repo_s, "config", "user.email", "dev@local"]);
    run_git_cmd(&["-C", &repo_s, "remote", "add", "origin", &bare_s]);
    std::fs::write(repo_dir.join("lib.rs"), "pub fn a() {}\n").expect("write");
    run_git_cmd(&["-C", &repo_s, "add", "."]);
    run_git_cmd(&["-C", &repo_s, "commit", "-m", "init code"]);
    run_git_cmd(&["-C", &repo_s, "push", "-u", "origin", "main"]);

    let engine = SyncEngine::open(tmp.path().join("cfg.yaml")).expect("engine");
    engine
        .upsert_target(SyncTarget {
            id: "repo-code".to_string(),
            name: "Mon Code".to_string(),
            kind: TargetKind::Repo,
            work_tree: repo_s.clone(),
            git_dir: None,
            remote: "origin".to_string(),
            branch: "main".to_string(),
            mode: SyncMode::PullFfOnly,
            interval_secs: 300,
            watch_fs: false,
            debounce_secs: 10,
            paused: false,
            project_id: None,
            remote_server_id: None,
            vault_id: None,
            notify_remote_refresh: false,
            imported_from_task: None,
        })
        .expect("upsert repo");

    // Modification locale non commitée -> PullFfOnly passe en Dirty sans toucher aux fichiers
    std::fs::write(repo_dir.join("lib.rs"), "pub fn a() { /* wip */ }\n").expect("write wip");
    let rt = engine
        .sync_target_now("repo-code", "test")
        .await
        .expect("sync");
    assert_eq!(rt.health, SyncHealth::Dirty);
    assert_eq!(rt.snapshot.expect("snap").dirty_count, 1);
}

#[tokio::test]
async fn local_web_api_enforces_csrf_host_origin_and_serves_ui() {
    let tmp = tempdir().expect("tempdir");
    let engine = SyncEngine::open(tmp.path().join("cfg.yaml")).expect("engine");
    let web_state = WebState::new(engine, "127.0.0.1:7421".parse().expect("addr"));
    let csrf = web_state.csrf_token.as_str().to_string();
    let app = build_router(web_state);

    // 1. Page d'accueil embarque le jeton CSRF et les en-têtes sécurité
    let idx_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header("host", "127.0.0.1:7421")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(idx_resp.status(), StatusCode::OK);
    assert_eq!(
        idx_resp
            .headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    let html_bytes = idx_resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let html = String::from_utf8(html_bytes.to_vec()).expect("utf8");
    assert!(html.contains(&csrf));

    // 2. DNS rebinding : Host non loopback refusé (403)
    let bad_host = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/state")
                .header("host", "evil.example.com:7421")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

    // 3. Mutation sans jeton CSRF refusée (403)
    let no_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/global-pause")
                .header("host", "127.0.0.1:7421")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "paused": true }).to_string()))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // 4. Mutation cross-origin refusée même avec jeton (403)
    let bad_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/global-pause")
                .header("host", "127.0.0.1:7421")
                .header("origin", "https://attacker.example.com")
                .header("x-trimtab-sync-token", &csrf)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "paused": true }).to_string()))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    // 4b. Host absent, Host IPv6 spoofé, port différent et Sec-Fetch-Site: cross-site refusés (H2)
    let missing_host = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/state")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(missing_host.status(), StatusCode::FORBIDDEN);

    let spoofed_v6 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/state")
                .header("host", "[::1].evil.com")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(spoofed_v6.status(), StatusCode::FORBIDDEN);

    let wrong_port_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/global-pause")
                .header("host", "127.0.0.1:7421")
                .header("origin", "http://127.0.0.1:3000")
                .header("x-trimtab-sync-token", &csrf)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "paused": true }).to_string()))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(wrong_port_origin.status(), StatusCode::FORBIDDEN);

    let cross_site = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/state")
                .header("host", "127.0.0.1:7421")
                .header("sec-fetch-site", "cross-site")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

    // 5. Mutation valide acceptée (200)
    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/global-pause")
                .header("host", "127.0.0.1:7421")
                .header("origin", "http://127.0.0.1:7421")
                .header("x-trimtab-sync-token", &csrf)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "paused": true }).to_string()))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let body_bytes = ok_resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let val: Value = serde_json::from_slice(&body_bytes).expect("json");
    assert_eq!(val["global_paused"], true);
}

#[test]
fn windows_task_migration_builds_valid_vault_target_from_script() {
    let tmp = tempdir().expect("tempdir");
    let script_path = tmp.path().join("sync-lockheed.ps1");
    let wt = tmp.path().join("drive").join("Lockheed Obsidian");
    let gd = tmp.path().join("git-dirs").join("lockheed.git");
    std::fs::write(
        &script_path,
        format!(
            "git --git-dir='{}' --work-tree='{}' add -A\n",
            gd.display(),
            wt.display()
        ),
    )
    .expect("write script");

    let json_raw = json!([{
        "TaskName": "TrimtabVaultSync-lockheed",
        "State": "Ready",
        "Execute": "powershell.exe",
        "Arguments": format!("-NoProfile -WindowStyle Hidden -File \"{}\"", script_path.display())
    }])
    .to_string();

    let tasks = parse_scheduled_tasks_json(&json_raw);
    assert_eq!(tasks.len(), 1);
    let target = build_target_from_windows_task(&tasks[0]).expect("build target");
    assert_eq!(target.kind, TargetKind::Vault);
    assert_eq!(target.project_id.as_deref(), Some("lockheed"));
    assert_eq!(target.work_tree, wt.display().to_string());
    assert_eq!(
        target.git_dir.as_deref(),
        Some(gd.to_string_lossy().as_ref())
    );
    assert_eq!(
        target.imported_from_task.as_deref(),
        Some("TrimtabVaultSync-lockheed")
    );
}

#[tokio::test]
async fn security_audit_regressions_c1_h1_h3_m3_are_blocked() {
    // C1 : refspecs malveillants et noms de remote contenant une URL
    assert!(validate_git_branch_name("+HEAD:main").is_err());
    assert!(validate_git_branch_name(":main").is_err());
    assert!(validate_git_branch_name("main@{0}").is_err());
    assert!(validate_git_branch_name("feat/v1.13").is_ok());
    assert!(validate_git_remote_name("https://evil.tld/r.git").is_err());
    assert!(validate_git_remote_name("origin").is_ok());

    // H1 : path traversal project_id / vault_id et query string dans remote.url
    assert!(validate_slug("../admin", "project_id").is_err());
    assert!(validate_slug("a&b=1", "vault_id").is_err());
    assert!(validate_remote_url("https://trimtab.example.com?foo=bar").is_err());
    assert!(validate_remote_url("https://trimtab.example.com#frag").is_err());

    // H3 : interdiction de désactiver une tâche Windows hors Trimtab
    assert!(disable_windows_task("WindowsUpdateTask").await.is_err());

    // M3 : chemins UNC et contournement lexical '..' dans ensure_disjoint_paths
    assert!(validate_local_abs_path(r"\\evil-smb\share\vault", "work_tree", "v1").is_err());
    assert!(validate_local_abs_path("relative/path", "work_tree", "v1").is_err());
    assert!(ensure_disjoint_paths(
        Path::new("C:/Drive/Other/../Vault"),
        Path::new("C:/Drive/Vault/.git"),
        "v1"
    )
    .is_err());
}

#[tokio::test]
async fn lot_m3_bridge_fleet_monitoring_tray_healthz_and_enroll_assistant() {
    use std::sync::Mutex;

    // Serveur Trimtab mock dont l'état de conformité Bridge évolue (expiring_soon -> revoked)
    let compliance = Arc::new(Mutex::new(("compliant".to_string(), true, Some(7200i64))));
    let c_clone = Arc::clone(&compliance);
    let mock_trimtab = Router::new()
        .route(
            "/v1/system/fleet",
            get(move || {
                let st = c_clone
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_else(|_| ("unmanaged".to_string(), false, None));
                async move {
                    Json(json!({
                        "managed": true,
                        "source": "bridge_enrolled",
                        "compliance_state": st.0,
                        "fleet_id": "cloudtodoor-consultants",
                        "instance_id": "inst_01M3TEST",
                        "bridge_url": "https://bridge.example.com",
                        "policy_revision": 4,
                        "expires_at": "2027-01-01T00:00:00Z",
                        "lease_remaining_secs": st.2,
                        "expiring_soon": st.1,
                        "offline_grace_mode": "read_only",
                        "revoked": st.0 == "revoked",
                        "restrictions": {
                            "deny_mcp_tools": ["exec_*"],
                            "mandatory_rules_count": 2,
                            "signed_license_active": true
                        }
                    }))
                }
            }),
        )
        .route(
            "/v1/system/licence",
            get(|| async {
                Json(json!({
                    "license_status": "valid",
                    "license": {
                        "edition": "commercial",
                        "verification": "signed",
                        "licensee": "Acme Consulting",
                        "expires_at": "2027-12-31"
                    }
                }))
            }),
        )
        .route(
            "/v1/system/update-check",
            get(|| async {
                Json(json!({
                    "enabled": true,
                    "update_available": false,
                    "current_version": "1.16.0",
                    "latest_version": "1.16.0"
                }))
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let mock_addr = listener.local_addr().expect("mock addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_trimtab).await;
    });

    let tmp = tempdir().expect("tempdir");
    let engine = SyncEngine::open(tmp.path().join("cfg.yaml")).expect("engine");
    engine
        .upsert_remote(RemoteServer {
            id: "local-tt".to_string(),
            name: "Poste Consultant".to_string(),
            url: format!("http://{mock_addr}"),
            token_env: None,
            oidc_secret_env: None,
            oidc_issuer: None,
            oidc_scopes: None,
        })
        .expect("upsert remote");

    let web_state = WebState::new(engine, "127.0.0.1:7421".parse().expect("addr"));
    let csrf = web_state.csrf_token.as_str().to_string();
    let app = build_router(web_state);

    // 1. Rafraîchissement flotte : bail expirant bientôt -> warning + licence signée détectée
    let ref_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/fleet/refresh")
                .header("host", "127.0.0.1:7421")
                .header("origin", "http://127.0.0.1:7421")
                .header("content-type", "application/json")
                .header("x-trimtab-sync-token", &csrf)
                .body(Body::from("{}"))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(ref_resp.status(), StatusCode::OK);
    let ref_bytes = ref_resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let ref_json: Value = serde_json::from_slice(&ref_bytes).expect("json");
    let first = ref_json
        .get("fleet")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .expect("first fleet item");
    assert_eq!(first.get("managed").and_then(Value::as_bool), Some(true));
    assert_eq!(
        first.get("signed_license_active").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        first.get("alert_level").and_then(Value::as_str),
        Some("warning")
    );

    // /healthz remonte l'alerte flotte pour le System Tray Windows
    let hz_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .header("host", "127.0.0.1:7421")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(hz_resp.status(), StatusCode::OK);
    let hz_bytes = hz_resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let hz_json: Value = serde_json::from_slice(&hz_bytes).expect("json");
    assert_eq!(
        hz_json.get("fleet_alerts_count").and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        hz_json.get("fleet_alert_level").and_then(Value::as_str),
        Some("warning")
    );

    // 2. Passage en état révoqué -> alerte critique remontée sur /healthz
    if let Ok(mut g) = compliance.lock() {
        *g = ("revoked".to_string(), false, Some(-60));
    }
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/fleet/refresh")
                .header("host", "127.0.0.1:7421")
                .header("origin", "http://127.0.0.1:7421")
                .header("content-type", "application/json")
                .header("x-trimtab-sync-token", &csrf)
                .body(Body::from("{}"))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    let hz2_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .header("host", "127.0.0.1:7421")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    let hz2_bytes = hz2_resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let hz2_json: Value = serde_json::from_slice(&hz2_bytes).expect("json");
    assert_eq!(
        hz2_json.get("fleet_alert_level").and_then(Value::as_str),
        Some("critical")
    );

    // 3. Assistant d'enrôlement 1-clic : dry_run génère la commande + rejette HTTP distant / binaire arbitraire
    let dry_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/fleet/enroll")
                .header("host", "127.0.0.1:7421")
                .header("origin", "http://127.0.0.1:7421")
                .header("content-type", "application/json")
                .header("x-trimtab-sync-token", &csrf)
                .body(Body::from(
                    json!({
                        "bridge_url": "https://bridge.example.com",
                        "token": "tok_oneshot_abc",
                        "dry_run": true
                    })
                    .to_string(),
                ))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(dry_resp.status(), StatusCode::OK);
    let dry_bytes = dry_resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let dry_json: Value = serde_json::from_slice(&dry_bytes).expect("json");
    assert_eq!(
        dry_json.get("executed").and_then(Value::as_bool),
        Some(false)
    );
    assert!(dry_json
        .get("enroll_command")
        .and_then(Value::as_str)
        .is_some_and(|s| s.contains("trimtab enroll --bridge https://bridge.example.com")));

    let bad_http_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/fleet/enroll")
                .header("host", "127.0.0.1:7421")
                .header("origin", "http://127.0.0.1:7421")
                .header("content-type", "application/json")
                .header("x-trimtab-sync-token", &csrf)
                .body(Body::from(
                    json!({
                        "bridge_url": "http://bridge.example.com",
                        "token": "tok_oneshot_abc",
                        "dry_run": true
                    })
                    .to_string(),
                ))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(bad_http_resp.status(), StatusCode::BAD_REQUEST);

    let bad_bin_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/fleet/enroll")
                .header("host", "127.0.0.1:7421")
                .header("origin", "http://127.0.0.1:7421")
                .header("content-type", "application/json")
                .header("x-trimtab-sync-token", &csrf)
                .body(Body::from(
                    json!({
                        "bridge_url": "https://bridge.example.com",
                        "token": "tok_oneshot_abc",
                        "trimtab_bin": "powershell.exe",
                        "dry_run": true
                    })
                    .to_string(),
                ))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(bad_bin_resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn fleet_reports_clear_404_upgrade_hint_for_pre_v115_servers() {
    let mock_old = Router::new().route(
        "/healthz",
        get(|| async { Json(json!({ "status": "ok" })) }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_old).await;
    });

    let tmp = tempdir().expect("tempdir");
    let engine = SyncEngine::open(tmp.path().join("cfg.yaml")).expect("engine");
    engine
        .upsert_remote(RemoteServer {
            id: "old".to_string(),
            name: "Trimtab v1.13".to_string(),
            url: format!("http://{addr}"),
            token_env: None,
            oidc_secret_env: None,
            oidc_issuer: None,
            oidc_scopes: None,
        })
        .expect("upsert");

    let statuses = engine.refresh_fleet_statuses(Some("old")).await;
    assert_eq!(statuses.len(), 1);
    let st = statuses.first().expect("status");
    assert!(!st.reachable);
    let err = st.last_error.as_deref().unwrap_or("");
    assert!(
        err.contains("HTTP 404") && err.contains("v1.15.0"),
        "message 404 inattendu : {err}"
    );
}

#[tokio::test]
async fn oidc_zitadel_jwt_profile_authenticates_caches_and_renews_on_401() {
    use axum::http::HeaderMap;
    use axum::routing::post;
    use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
    use rsa::pkcs1::{EncodeRsaPrivateKey, EncodeRsaPublicKey};
    use rsa::pkcs8::LineEnding;
    use rsa::PrivateKey;

    struct TestRng;
    impl rsa::rand_core::TryRng for TestRng {
        type Error = getrandom::Error;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut b = [0u8; 4];
            getrandom::fill(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut b = [0u8; 8];
            getrandom::fill(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            getrandom::fill(dest)
        }
    }
    impl rsa::rand_core::TryCryptoRng for TestRng {}

    let mut rng = TestRng;
    let priv_key = PrivateKey::new(&mut rng, 2048).expect("gen rsa 2048");
    let priv_pem = priv_key
        .to_pkcs1_pem(LineEnding::LF)
        .expect("priv pem")
        .to_string();
    let pub_der = priv_key.to_public_key().to_pkcs1_der().expect("pub der");

    let token_hits = Arc::new(AtomicUsize::new(0));
    let active_generation = Arc::new(AtomicUsize::new(1));

    let hits_oidc = Arc::clone(&token_hits);
    let gen_oidc = Arc::clone(&active_generation);
    let pub_der_oidc = pub_der.as_bytes().to_vec();
    let mock_oidc = Router::new().route(
        "/oauth/v2/token",
        post(move |body: String| {
            let hits = Arc::clone(&hits_oidc);
            let gen_ref = Arc::clone(&gen_oidc);
            let pub_der = pub_der_oidc.clone();
            async move {
                assert!(body
                    .contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"));
                let assertion = body
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("assertion="))
                    .expect("assertion param");
                let mut val = Validation::new(Algorithm::RS256);
                val.validate_aud = false;
                let dec = decode::<Value>(assertion, &DecodingKey::from_rsa_der(&pub_der), &val)
                    .expect("valid RS256 jwt-bearer assertion");
                assert_eq!(dec.header.kid.as_deref(), Some("kid-test-01"));
                assert_eq!(
                    dec.claims.get("sub").and_then(Value::as_str),
                    Some("4029558909")
                );

                hits.fetch_add(1, Ordering::SeqCst);
                let g = gen_ref.load(Ordering::SeqCst);
                Json(json!({
                    "access_token": format!("zitadel-jwt-gen-{g}"),
                    "token_type": "Bearer",
                    "expires_in": 3600
                }))
            }
        }),
    );
    let oidc_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind oidc");
    let oidc_addr = oidc_listener.local_addr().expect("oidc addr");
    let issuer_url = format!("http://{oidc_addr}");
    tokio::spawn(async move {
        let _ = axum::serve(oidc_listener, mock_oidc).await;
    });

    let iss_cfg = issuer_url.clone();
    let gen_api = Arc::clone(&active_generation);
    let mock_trimtab = Router::new()
        .route(
            "/auth/config",
            get(move || {
                let iss = iss_cfg.clone();
                async move {
                    Json(json!({
                        "oidc_enabled": true,
                        "issuer_url": iss,
                        "token_endpoint": format!("{iss}/oauth/v2/token"),
                        "scopes": "openid profile email urn:zitadel:iam:org:project:roles"
                    }))
                }
            }),
        )
        .route(
            "/v1/system/fleet",
            get(move |headers: HeaderMap| {
                let gen_ref = Arc::clone(&gen_api);
                async move {
                    let expected =
                        format!("Bearer zitadel-jwt-gen-{}", gen_ref.load(Ordering::SeqCst));
                    let provided = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if provided != expected {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({ "error": "unauthorized" })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "managed": false,
                            "source": "unmanaged",
                            "compliance_state": "unmanaged",
                            "revoked": false
                        })),
                    )
                }
            }),
        );
    let tt_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tt");
    let tt_addr = tt_listener.local_addr().expect("tt addr");
    tokio::spawn(async move {
        let _ = axum::serve(tt_listener, mock_trimtab).await;
    });

    let tmp = tempdir().expect("tempdir");
    let profile_path = tmp.path().join("zitadel-test-sa.json");
    std::fs::write(
        &profile_path,
        json!({
            "type": "serviceaccount",
            "keyId": "kid-test-01",
            "key": priv_pem,
            "userId": "4029558909"
        })
        .to_string(),
    )
    .expect("write profile json");

    let env_name = "TRIMTAB_SYNC_TEST_ZITADEL_OIDC";
    let env_file_var = format!("{env_name}_FILE");
    std::env::set_var(&env_file_var, &profile_path);

    let engine = SyncEngine::open(tmp.path().join("cfg.yaml")).expect("engine");
    engine
        .upsert_remote(RemoteServer {
            id: "zitadel-prod".to_string(),
            name: "Trimtab Zitadel".to_string(),
            url: format!("http://{tt_addr}"),
            token_env: None,
            oidc_secret_env: Some(env_name.to_string()),
            oidc_issuer: None,
            oidc_scopes: None,
        })
        .expect("upsert");

    // 1. Premier appel : échange OIDC + succès 200
    let st1 = engine.refresh_fleet_statuses(Some("zitadel-prod")).await;
    assert!(st1.first().expect("st1").reachable);
    assert_eq!(token_hits.load(Ordering::SeqCst), 1);

    // 2. Deuxième appel : jeton réutilisé depuis le cache (0 nouvel appel /oauth/v2/token)
    let st2 = engine.refresh_fleet_statuses(Some("zitadel-prod")).await;
    assert!(st2.first().expect("st2").reachable);
    assert_eq!(token_hits.load(Ordering::SeqCst), 1);

    // 3. Rotation côté serveur -> ancien jeton renvoie 401 -> invalidation + renouvellement auto
    active_generation.store(2, Ordering::SeqCst);
    let st3 = engine.refresh_fleet_statuses(Some("zitadel-prod")).await;
    assert!(st3.first().expect("st3").reachable);
    assert_eq!(token_hits.load(Ordering::SeqCst), 2);

    std::env::remove_var(&env_file_var);
}
