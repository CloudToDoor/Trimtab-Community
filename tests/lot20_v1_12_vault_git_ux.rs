//! Lot 20 (v1.12.0) :
//! - `trimtab-I-0009` : Vault Git natif dans `pack.yaml` (`vaults[].git_url`, `branch`, `token_env`,
//!   `subdir`, clonage éphémère `EphemeralWorkspace` D012, cache SQLite WAL `vault_notes_cache`,
//!   `vault_list`/`vault_read` + refresh, rejets zéro-secret D010) et CLI `trimtab init --remote <url>`.
//! - `trimtab-I-0007` : Projet par défaut réglable (`GET /v1/projects` avec `name` + `is_default`,
//!   `PUT /v1/admin/preferences` réservé `human`, `GET /v1/system/preferences`), suppression du jargon
//!   PKCE de l'écran de connexion et fin du hardcoding `"trimtab"` dans `app.js`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard};

struct AllowFileGitUrlGuard {
    _lock: MutexGuard<'static, ()>,
    prev: Option<String>,
}

impl AllowFileGitUrlGuard {
    fn set(val: Option<&str>) -> Self {
        static ENV_LOCK: Mutex<()> = Mutex::new(());
        let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var("TRIMTAB_ALLOW_FILE_GIT_URL").ok();
        match val {
            Some(v) => std::env::set_var("TRIMTAB_ALLOW_FILE_GIT_URL", v),
            None => std::env::remove_var("TRIMTAB_ALLOW_FILE_GIT_URL"),
        }
        Self { _lock: lock, prev }
    }
}

impl Drop for AllowFileGitUrlGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => std::env::set_var("TRIMTAB_ALLOW_FILE_GIT_URL", v),
            None => std::env::remove_var("TRIMTAB_ALLOW_FILE_GIT_URL"),
        }
    }
}

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tower::ServiceExt;

use trimtab::api::{router, AppState};
use trimtab::cli::init::{run_init_async, InitArgs};
use trimtab::config::AppConfig;
use trimtab::pack::{LoadedPack, PackRegistry};
use trimtab::security::OidcConfig;
use trimtab::storage::Database;

fn file_url(path: &Path) -> String {
    let unix_like = path.to_string_lossy().replace('\\', "/");
    format!("file:///{}", unix_like.trim_start_matches('/'))
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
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

fn init_git_vault_repo(dir: &Path) {
    std::fs::create_dir_all(dir.join("04-Decisions")).expect("mkdir decisions");
    std::fs::create_dir_all(dir.join("90-Archives")).expect("mkdir archives");
    std::fs::write(
        dir.join("00-Accueil.md"),
        "# Accueil Vault Distant\n\nNotes synchronisées nativement depuis Git.\n",
    )
    .expect("write accueil");
    std::fs::write(
        dir.join("04-Decisions/Registre.md"),
        "# Registre des décisions\n\n- D001 : Vault Git natif sans sidecar.\n",
    )
    .expect("write registre");
    std::fs::write(
        dir.join("90-Archives/Ancienne.md"),
        "# Archive ignorée\n\nNe doit jamais être listée.\n",
    )
    .expect("write archive");

    let init = Command::new("git")
        .arg("init")
        .arg("-b")
        .arg("main")
        .arg(dir)
        .output()
        .expect("git init");
    assert!(init.status.success(), "git init vault");
    run_git(dir, &["config", "user.name", "Trimtab Test"]);
    run_git(dir, &["config", "user.email", "test@trimtab.local"]);
    run_git(dir, &["add", "."]);
    run_git(dir, &["commit", "-m", "init vault"]);
}

async fn send_req(
    app: &Router,
    method: Method,
    uri: &str,
    role: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-trimtab-actor", "test-user")
        .header("x-trimtab-role", role)
        .header("content-type", "application/json");
    let req = match body {
        Some(v) => builder.body(Body::from(v.to_string())).expect("req"),
        None => builder.body(Body::empty()).expect("req"),
    };
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, val)
}

#[tokio::test]
async fn native_git_vault_syncs_ephemerally_serves_list_read_and_enforces_d010() {
    let tmp = tempdir().expect("tempdir");
    let vault_repo = tmp.path().join("remote-vault-repo");
    init_git_vault_repo(&vault_repo);
    let git_url = file_url(&vault_repo);

    // 1. Contrôle D010 + durcissement sécurité (C1/C3/H1/M7) : secrets en clair, file:// sans opt-in,
    // option SSH malveillante, token_env invalide ou subdir interdit sont refusés.
    let bad_dir = tmp.path().join("bad-pack");
    std::fs::create_dir_all(&bad_dir).expect("mkdir bad");
    {
        let _deny_file = AllowFileGitUrlGuard::set(None);
        let file_pack_yaml = format!("  - id: v1\n    git_url: \"{git_url}\"\n");
        for bad_vault_yaml in [
            "  - id: v1\n    git_url: \"https://user:secret_pass@git.example.com/org/vault.git\"\n",
            "  - id: v1\n    git_url: \"https://ghp_token_without_colon@git.example.com/org/vault.git\"\n",
            "  - id: v1\n    git_url: \"git@-oProxyCommand=id:org/vault.git\"\n",
            "  - id: v1\n    git_url: \"https://git.example.com/org/vault.git\"\n    token_env: \"ghp_1234567890-raw\"\n",
            "  - id: v1\n    git_url: \"https://git.example.com/org/vault.git\"\n    subdir: \"../etc\"\n",
            "  - id: v1\n    git_url: \"https://git.example.com/org/vault.git\"\n    subdir: \"90-Archives\"\n",
            "  - id: v1\n    git_url: \"https://git.example.com/org/vault.git\"\n    subdir: \".git\"\n",
            "  - id: v1\n    path: \"/vault\"\n    git_url: \"https://git.example.com/org/vault.git\"\n",
            file_pack_yaml.as_str(),
        ] {
            std::fs::write(
                bad_dir.join("pack.yaml"),
                format!(
                    "version: 1\nid: bad-v1\nproject_id: bad\nname: Bad\nvaults:\n{bad_vault_yaml}"
                ),
            )
            .expect("write bad pack");
            assert!(
                LoadedPack::load_from_dir(&bad_dir).is_err(),
                "la config invalide aurait dû être rejetée : {bad_vault_yaml}"
            );
        }
    }

    // Opt-in explicite pour les tests locaux utilisant file://
    let _allow_file = AllowFileGitUrlGuard::set(Some("1"));

    // 2. Pack valide avec Vault Git natif (sans aucun bind-mount ni `path:`)
    let packs_root = tmp.path().join("packs");
    let proj_dir = packs_root.join("alpha");
    std::fs::create_dir_all(&proj_dir).expect("mkdir proj");
    std::fs::write(
        proj_dir.join("pack.yaml"),
        format!(
            "version: 1\nid: alpha-v1\nproject_id: alpha\nname: \"Projet Alpha\"\nvaults:\n  - id: obsidian\n    name: \"Vault Alpha Git\"\n    git_url: \"{git_url}\"\n    branch: \"main\"\n    role: docs\nfiles:\n  protocols: protocols.yaml\n  rules: rules.yaml\n"
        ),
    )
    .expect("write pack.yaml");
    std::fs::write(
        proj_dir.join("protocols.yaml"),
        include_str!("../packs/default/protocols.yaml"),
    )
    .expect("write protocols");
    std::fs::write(
        proj_dir.join("rules.yaml"),
        include_str!("../packs/default/rules.yaml"),
    )
    .expect("write rules");

    let work_dir = tmp.path().join("work");
    std::fs::create_dir_all(&work_dir).expect("mkdir work");
    let packs = Arc::new(PackRegistry::load_from_path(&packs_root).expect("load packs"));
    let db = Database::open(&tmp.path().join("trimtab.db")).expect("open db");
    db.sync_projects(&packs).expect("sync projects");
    let cfg = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path: tmp.path().join("trimtab.db"),
        packs_dir: packs_root,
        work_dir: work_dir.clone(),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let state = AppState::new(cfg, db, packs).expect("app state");
    let app = router(state);

    // 3. vault_list déclenche la synchro éphémère D012, exclut 90-Archives et nettoie work_dir
    let (st, list_body) = send_req(
        &app,
        Method::GET,
        "/v1/projects/alpha/vault/list",
        "agent",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "list={list_body}");
    assert_eq!(list_body["vaults"][0]["source"], "git");
    assert_eq!(list_body["vaults"][0]["available"], true);
    let sha1 = list_body["vaults"][0]["commit_sha"]
        .as_str()
        .expect("commit_sha")
        .to_string();
    assert!(!sha1.is_empty());

    let note_paths: Vec<&str> = list_body["notes"]
        .as_array()
        .expect("notes")
        .iter()
        .filter_map(|n| n["path"].as_str())
        .collect();
    assert!(
        note_paths.contains(&"00-Accueil.md"),
        "notes={note_paths:?}"
    );
    assert!(
        note_paths.contains(&"04-Decisions/Registre.md"),
        "notes={note_paths:?}"
    );
    assert!(
        !note_paths.iter().any(|p| p.contains("90-Archives")),
        "90-Archives doit être exclu"
    );

    // Preuve D012 : aucun répertoire temporaire résiduel dans work_dir après le Drop !
    let remaining: Vec<_> = std::fs::read_dir(&work_dir)
        .expect("read work_dir")
        .filter_map(Result::ok)
        .collect();
    assert!(
        remaining.is_empty(),
        "EphemeralWorkspace aurait dû nettoyer work_dir : {remaining:?}"
    );

    // 4. vault_read (HTTP + MCP) sert la note depuis le cache SQLite WAL
    let (st, read_body) = send_req(
        &app,
        Method::GET,
        "/v1/projects/alpha/vault/read?vault_id=obsidian&path=04-Decisions/Registre.md",
        "agent",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "read={read_body}");
    assert!(read_body["content"]
        .as_str()
        .unwrap_or("")
        .contains("D001 : Vault Git natif sans sidecar"));

    let (st, mcp_read) = send_req(
        &app,
        Method::POST,
        "/mcp",
        "agent",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "vault_read",
                "arguments": {
                    "project_id": "alpha",
                    "path": "00-Accueil.md"
                }
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mcp_read["result"]["isError"], false, "mcp={mcp_read}");
    assert!(mcp_read["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("Notes synchronisées nativement depuis Git"));

    // 5. Nouveau commit dans le dépôt distant + refresh=true -> nouvelle note détectée et commit_sha mis à jour
    std::fs::create_dir_all(vault_repo.join("06-Journal")).expect("mkdir journal");
    std::fs::write(
        vault_repo.join("06-Journal/Journal.md"),
        "# Journal\n\nNouvelle entrée post-commit.\n",
    )
    .expect("write journal");
    run_git(&vault_repo, &["add", "."]);
    run_git(&vault_repo, &["commit", "-m", "ajout journal"]);

    let (st, refreshed) = send_req(
        &app,
        Method::GET,
        "/v1/projects/alpha/vault/list?refresh=true",
        "agent",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "refreshed={refreshed}");
    let sha2 = refreshed["vaults"][0]["commit_sha"]
        .as_str()
        .expect("sha2")
        .to_string();
    assert_ne!(sha1, sha2, "commit_sha doit refléter le nouveau HEAD");
    assert!(
        refreshed["notes"]
            .as_array()
            .expect("notes")
            .iter()
            .filter_map(|n| n["path"].as_str())
            .any(|p| p == "06-Journal/Journal.md"),
        "la note ajoutée après commit doit apparaître après refresh=true"
    );

    // 6. Régression C2 : import_json_snapshot(replace=true) ne doit pas échouer sur les FK
    // de vault_notes_cache / vault_sync_state lorsque le projet alpha est remplacé.
    let empty_db = Database::open(&tmp.path().join("empty-snapshot.db")).expect("open empty db");
    let empty_snap = empty_db
        .export_json_snapshot(None)
        .expect("export empty snapshot");
    let (st, import_body) = send_req(
        &app,
        Method::POST,
        "/v1/admin/backup/restore",
        "human",
        Some(json!({ "replace": true, "snapshot": empty_snap })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "restore replace=true doit nettoyer le cache vault Git : {import_body}"
    );
}

#[tokio::test]
async fn cli_init_remote_bootstraps_repo_separated_vault_git_dir_and_sync_scripts() {
    // Mini serveur Trimtab mock exposant /v1/admin/bootstrap
    let mock_app = Router::new().route(
        "/v1/admin/bootstrap",
        get(|| async {
            Json(json!({
                "project_id": "chalet",
                "project_name": "Le Chalet",
                "agents_md": "# Protocole Trimtab — Le Chalet\n",
                "mcp_config_json": "{\"mcpServers\":{\"trimtab\":{\"url\":\"https://trimtab.test/mcp\"}}}",
                "sync_script_bash": "#!/usr/bin/env bash\necho sync chalet\n",
                "sync_script_ps1": "Write-Output 'sync chalet'\n"
            }))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_app).await;
    });

    let tmp = tempdir().expect("tempdir");
    let repo_dir = tmp.path().join("code-repo");
    let vault_dir = tmp.path().join("cloud-drive-vault");
    let vault_git_dir = tmp.path().join("outside-cloud").join("chalet.git");

    let args = InitArgs {
        project: "chalet".to_string(),
        name: None,
        dir: repo_dir.clone(),
        vault: Some(vault_dir.clone()),
        remote: Some(format!("http://{addr}")),
        vault_git_url: Some("https://git.example.com/org/chalet-vault.git".to_string()),
        vault_git_dir: Some(vault_git_dir.clone()),
        vault_branch: Some("main".to_string()),
        vault_token_env: Some("TRIMTAB_VAULT_TOKEN".to_string()),
        ..InitArgs::default()
    };

    let rep = run_init_async(&args).await.expect("run_init_async remote");
    assert!(rep.remote_bootstrap_fetched);
    assert_eq!(rep.project_id, "chalet");
    assert!(repo_dir.join(".git").exists(), "dépôt code git initialisé");
    assert!(repo_dir.join("AGENTS.md").is_file());
    assert!(repo_dir.join("CLAUDE.md").is_file());
    assert!(repo_dir.join(".mcp.json").is_file());
    assert!(repo_dir.join(".trimtab/sync-chalet.sh").is_file());
    assert!(repo_dir.join(".trimtab/sync-chalet.ps1").is_file());

    // Le vault Obsidian est instancié sans dossier .git interne ; son --git-dir est hors dossier cloud !
    assert!(vault_dir.join("00-Accueil.md").is_file());
    assert!(
        !vault_dir.join(".git").exists(),
        "aucun .git dans le dossier cloud du vault"
    );
    assert!(
        vault_git_dir.join("HEAD").is_file(),
        "--git-dir initialisé hors cloud"
    );

    let origin_out = Command::new("git")
        .arg("--git-dir")
        .arg(&vault_git_dir)
        .args(["remote", "get-url", "origin"])
        .output()
        .expect("git remote get-url");
    assert!(origin_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&origin_out.stdout).trim(),
        "https://git.example.com/org/chalet-vault.git"
    );

    // Le pack généré est valide et déclare le vault Git natif (sans secret brut)
    let loaded =
        LoadedPack::load_from_dir(&repo_dir.join("packs/chalet")).expect("load generated pack");
    assert_eq!(loaded.manifest.name, "Le Chalet");
    assert_eq!(loaded.vaults.len(), 1);
    assert!(loaded.vaults[0].is_git());
    assert_eq!(
        loaded.vaults[0].token_env.as_deref(),
        Some("TRIMTAB_VAULT_TOKEN")
    );

    // Garde-fou : refuser un --vault-git-dir placé à l'intérieur du dossier vault
    let bad_args = InitArgs {
        project: "chalet".to_string(),
        dir: tmp.path().join("code-bad"),
        vault: Some(vault_dir.clone()),
        remote: Some(format!("http://{addr}")),
        vault_git_dir: Some(vault_dir.join("inside.git")),
        ..InitArgs::default()
    };
    assert!(run_init_async(&bad_args).await.is_err());
}

#[tokio::test]
async fn default_project_preferences_readable_names_and_no_pkce_jargon_on_login_screen() {
    let tmp = tempdir().expect("tempdir");
    let packs_root = tmp.path().join("packs");
    for (pid, pname) in [
        ("trimtab", "Trimtab Moteur"),
        ("lockheed", "Projet Lockheed"),
    ] {
        let dir = packs_root.join(pid);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(
            dir.join("pack.yaml"),
            format!("version: 1\nid: {pid}-v1\nproject_id: {pid}\nname: \"{pname}\"\nfiles:\n  protocols: protocols.yaml\n  rules: rules.yaml\n"),
        )
        .expect("pack.yaml");
        std::fs::write(
            dir.join("protocols.yaml"),
            include_str!("../packs/default/protocols.yaml"),
        )
        .expect("protocols");
        std::fs::write(
            dir.join("rules.yaml"),
            include_str!("../packs/default/rules.yaml"),
        )
        .expect("rules");
    }

    let packs = Arc::new(PackRegistry::load_from_path(&packs_root).expect("packs"));
    let db = Database::open(&tmp.path().join("trimtab.db")).expect("db");
    db.sync_projects(&packs).expect("sync");
    let cfg = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path: tmp.path().join("trimtab.db"),
        packs_dir: packs_root,
        work_dir: tmp.path().join("work"),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let state = AppState::new(cfg, db, packs).expect("state");
    let app = router(state);

    // 1. GET /v1/projects expose `name` lisible + `is_default`
    let (st, projs) = send_req(&app, Method::GET, "/v1/projects", "agent", None).await;
    assert_eq!(st, StatusCode::OK);
    let arr = projs.as_array().expect("projects array");
    let lk = arr
        .iter()
        .find(|p| p["project_id"] == "lockheed")
        .expect("lockheed");
    assert_eq!(lk["name"], "Projet Lockheed");
    assert_eq!(lk["is_default"], false);

    // 2. PUT /v1/admin/preferences refusé aux agents (D010)
    let (st, _) = send_req(
        &app,
        Method::PUT,
        "/v1/admin/preferences",
        "agent",
        Some(json!({ "default_project_id": "lockheed" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. PUT /v1/admin/preferences 404 sur projet inexistant
    let (st, _) = send_req(
        &app,
        Method::PUT,
        "/v1/admin/preferences",
        "human",
        Some(json!({ "default_project_id": "inexistant" })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 4. PUT /v1/admin/preferences accepté par human -> reflété dans /v1/projects et /v1/system/preferences
    let (st, pref) = send_req(
        &app,
        Method::PUT,
        "/v1/admin/preferences",
        "human",
        Some(json!({ "default_project_id": "lockheed" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "pref={pref}");
    assert_eq!(pref["default_project_id"], "lockheed");

    let (st, sys_pref) = send_req(&app, Method::GET, "/v1/system/preferences", "agent", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sys_pref["default_project_id"], "lockheed");

    let (st, projs_after) = send_req(&app, Method::GET, "/v1/projects", "agent", None).await;
    assert_eq!(st, StatusCode::OK);
    let lk_after = projs_after
        .as_array()
        .expect("arr")
        .iter()
        .find(|p| p["project_id"] == "lockheed")
        .expect("lockheed");
    assert_eq!(lk_after["is_default"], true);

    // 5. Écran de connexion & JS : plus de jargon PKCE, plus de hardcoding "trimtab"
    let html_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("ui");
    let html = String::from_utf8(
        html_resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    assert!(html.contains("btnOidcLogin"));
    assert!(
        !html.contains("OIDC PKCE"),
        "l'écran de connexion ne doit plus afficher 'OIDC PKCE'"
    );

    let js_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/app.js")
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
            .expect("body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    assert!(
        !js.contains("PKCE S256"),
        "app.js ne doit plus afficher le badge 'PKCE S256'"
    );
    assert!(
        !js.contains("État PKCE"),
        "app.js ne doit plus afficher 'État PKCE'"
    );
    assert!(
        !js.contains("p.project_id === \"trimtab\""),
        "app.js ne doit plus forcer le projet 'trimtab' en dur"
    );
}
