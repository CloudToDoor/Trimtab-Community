//! Lot 18 — V1.9.0 : suivi et administration de la réindexation.
//!
//! 1. `graph_reindex` répond tout de suite (job_id) et le serveur reste disponible : `/healthz`
//!    répond en moins de 200 ms pendant une réindexation complète.
//! 2. Avancement en direct sur le bus SSE (`codegraph_reindex_progress`), historique des jobs.
//! 3. Administration réservée et auditée : pause, reprise, annulation, relance d'un dépôt,
//!    réglages (plafonds, dépôts inclus ou exclus, motifs ignorés), essai du moteur
//!    d'embeddings, profils d'inférence en lecture seule, planification de nuit et
//!    revectorisation au changement de modèle, reprise après redémarrage.
//! 4. Métriques Prometheus de la réindexation et de la latence des embeddings.
//! 5. Outils MCP `graph_reindex`, `graph_reindex_status`, `graph_reindex_cancel`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::{tempdir, TempDir};
use tokio::net::TcpListener;
use tower::ServiceExt;

use trimtab::api::{router, AppState};
use trimtab::config::AppConfig;
use trimtab::pack::PackRegistry;
use trimtab::security::OidcConfig;
use trimtab::storage::Database;

const HUMAN: &[(&str, &str)] = &[("x-trimtab-role", "human"), ("x-trimtab-actor", "alice")];
const AGENT: &[(&str, &str)] = &[("x-trimtab-role", "agent"), ("x-trimtab-actor", "bot")];

fn file_url(path: &Path) -> String {
    let unix_like = path.display().to_string().replace('\\', "/");
    format!("file:///{}", unix_like.trim_start_matches('/'))
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?} : {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Dépôt Git local avec `files` fichiers Rust (plus `gen/` si demandé).
fn make_repo(root: &Path, name: &str, files: usize, with_generated: bool) -> PathBuf {
    let work = root.join(format!("{name}-src"));
    std::fs::create_dir_all(work.join("src")).expect("mkdir");
    git(&work, &["init", "-q", "-b", "main"]);
    git(&work, &["config", "user.email", "ci@example.org"]);
    git(&work, &["config", "user.name", "CI"]);
    for i in 0..files {
        let body = format!(
            "/// Service {i}.\npub fn {name}_service_{i}(x: i32) -> i32 {{ helper_{i}(x) + 1 }}\nfn helper_{i}(x: i32) -> i32 {{ x * 2 }}\npub struct Item{i} {{ pub v: i32 }}\nimpl Item{i} {{ pub fn get(&self) -> i32 {{ self.v }} }}\n"
        );
        std::fs::write(work.join(format!("src/m{i}.rs")), body).expect("write");
    }
    if with_generated {
        std::fs::create_dir_all(work.join("gen")).expect("mkdir gen");
        std::fs::write(work.join("gen/out.rs"), "pub fn generated_noise() {}\n").expect("gen");
    }
    git(&work, &["add", "."]);
    git(&work, &["commit", "-q", "-m", "init"]);
    work
}

struct Fixture {
    _tmp: TempDir,
    state: AppState,
    app: Router,
}

fn fixture(repos: &[(&str, usize, bool, bool)], inference_yaml: Option<String>) -> Fixture {
    let tmp = tempdir().expect("tempdir");
    let mut repos_yaml = String::from("version: 1\nrepositories:\n");
    for (name, files, enabled, gen) in repos {
        let dir = make_repo(tmp.path(), name, *files, *gen);
        repos_yaml.push_str(&format!(
            "  - id: {name}\n    source:\n      provider: generic_git\n      clone_url: \"{}\"\n      repo: \"org/{name}\"\n    codegraph:\n      enabled: {enabled}\n      branch: main\n",
            file_url(&dir)
        ));
    }
    let packs_dir = tmp.path().join("packs");
    let proj = packs_dir.join("big");
    std::fs::create_dir_all(&proj).expect("mkdir");
    let mut pack = String::from(
        "version: 1\nid: big-v1\nproject_id: big\nname: Big\nfiles:\n  repos: repos.yaml\n",
    );
    if let Some(inf) = inference_yaml {
        std::fs::write(proj.join("inference.yaml"), inf).expect("inf");
        pack.push_str("  inference: inference.yaml\n");
    }
    std::fs::write(proj.join("pack.yaml"), pack).expect("pack");
    std::fs::write(proj.join("repos.yaml"), repos_yaml).expect("repos");

    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir).expect("load"));
    let db_path = tmp.path().join("data/trimtab.db");
    let db = Database::open(&db_path).expect("db");
    db.sync_projects(&packs).expect("sync");
    let config = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path,
        packs_dir,
        work_dir: tmp.path().join("work"),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let state = AppState::new(config, db, packs).expect("state");
    let app = router(state.clone());
    Fixture {
        _tmp: tmp,
        state,
        app,
    }
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    }
    .expect("req");
    let resp = app.clone().oneshot(req).await.expect("resp");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, value)
}

async fn mcp(app: &Router, headers: &[(&str, &str)], name: &str, args: Value) -> (bool, Value) {
    let (status, resp) = call(
        app,
        Method::POST,
        "/mcp",
        headers,
        Some(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": name, "arguments": args }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let is_err = resp["result"]["isError"].as_bool().unwrap_or(true);
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string();
    (
        is_err,
        serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text })),
    )
}

async fn wait_finished(state: &AppState, job_id: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let snap = state.reindex.get(job_id).expect("get").expect("job");
        if !snap.status.is_active() {
            return serde_json::to_value(snap).expect("json");
        }
        assert!(Instant::now() < deadline, "job jamais terminé : {job_id}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn put_settings(app: &Router, settings: Value) -> (StatusCode, Value) {
    call(
        app,
        Method::PUT,
        "/v1/admin/projects/big/reindex/settings",
        HUMAN,
        Some(settings),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graph_reindex_runs_in_background_and_healthz_stays_fast() {
    let fx = fixture(
        &[("core", 600, true, false), ("extra", 300, true, false)],
        None,
    );
    // Petits lots : beaucoup de transactions courtes, comme sur un gros projet.
    let (st, _) = put_settings(
        &fx.app,
        json!({ "limits": { "batch_files": 10, "cpu_cores": 2, "parallel_repos": 2 } }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let mut bus = fx.state.events.subscribe();
    let started = Instant::now();
    let (status, job) = call(
        &fx.app,
        Method::POST,
        "/v1/projects/big/graph/reindex",
        AGENT,
        Some(json!({ "all": true })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{job}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "graph/reindex doit répondre tout de suite"
    );
    let job_id = job["job_id"].as_str().expect("job_id").to_string();
    assert_eq!(job["trigger"], "agent");
    assert_eq!(job["already_running"], false);

    // Un second lancement pendant le job renvoie le job actif.
    let (_, again) = call(
        &fx.app,
        Method::POST,
        "/v1/projects/big/graph/reindex",
        AGENT,
        Some(json!({ "repo_id": "core" })),
    )
    .await;
    assert_eq!(again["job_id"], job_id.as_str());
    assert_eq!(again["already_running"], true);

    // Pendant la réindexation : /healthz < 200 ms, l'API reste utilisable.
    let mut probes = 0;
    let mut worst = Duration::ZERO;
    let mut saw_running = false;
    while fx
        .state
        .reindex
        .get(&job_id)
        .expect("get")
        .is_some_and(|j| j.status.is_active())
    {
        let t = Instant::now();
        let (hs, health) = call(&fx.app, Method::GET, "/healthz", &[], None).await;
        let el = t.elapsed();
        assert_eq!(hs, StatusCode::OK);
        if health["reindex_running"].as_u64() == Some(1) {
            saw_running = true;
        }
        worst = worst.max(el);
        let (ts, _) = call(&fx.app, Method::GET, "/v1/projects/big/tasks", AGENT, None).await;
        assert_eq!(ts, StatusCode::OK);
        probes += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        probes > 0,
        "le job doit durer assez longtemps pour être sondé"
    );
    assert!(saw_running, "/healthz doit signaler le job en cours");
    assert!(
        worst < Duration::from_millis(200),
        "/healthz trop lent pendant la réindexation : {worst:?} ({probes} sondes)"
    );

    let done = wait_finished(&fx.state, &job_id).await;
    assert_eq!(done["status"], "succeeded", "{done}");
    assert_eq!(done["files_total"], 900);
    assert_eq!(done["files_done"], 900);
    assert_eq!(done["result"]["succeeded"], 2);
    assert!(done["duration_ms"].as_u64().is_some());

    // Événements d'avancement en direct, avec phase et compteurs par dépôt, puis fin.
    let mut phases = std::collections::BTreeSet::new();
    let mut finished = false;
    while let Ok(ev) = bus.try_recv() {
        if ev.entity_id.as_deref() != Some(job_id.as_str()) {
            continue;
        }
        if ev.action == "codegraph_reindex_finished" {
            finished = true;
        }
        if ev.action == "codegraph_reindex_progress" {
            let data = ev.data.expect("données d'avancement");
            for r in data["repos"].as_array().expect("repos") {
                phases.insert(r["phase"].as_str().unwrap_or_default().to_string());
                assert!(r["files_total"].is_u64());
            }
        }
    }
    assert!(finished, "événement de fin attendu");
    assert!(phases.contains("parse"), "phases vues : {phases:?}");
    assert!(phases.contains("done"), "phases vues : {phases:?}");

    // Historique : début, fin, résultat, déclencheur.
    let (_, list) = call(
        &fx.app,
        Method::GET,
        "/v1/projects/big/graph/reindex/jobs",
        AGENT,
        None,
    )
    .await;
    let hist = list["history"].as_array().expect("history");
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0]["job_id"], job_id.as_str());
    assert_eq!(hist[0]["trigger"], "agent");
    assert!(hist[0]["started_at"].is_string() && hist[0]["finished_at"].is_string());
    assert!(list["active"].as_array().expect("active").is_empty());

    let (gs, detail) = call(
        &fx.app,
        Method::GET,
        &format!("/v1/projects/big/graph/reindex/jobs/{job_id}"),
        AGENT,
        None,
    )
    .await;
    assert_eq!(gs, StatusCode::OK);
    assert_eq!(
        detail["result"]["reports"][0]["files_indexed"]
            .as_u64()
            .map(|n| n > 0),
        Some(true)
    );

    // Métriques après réussite.
    let (_, metrics) = call(&fx.app, Method::GET, "/metrics", &[], None).await;
    let text = metrics["raw"].as_str().expect("texte");
    assert!(text.contains("trimtab_reindex_running 0"));
    assert!(text.contains("trimtab_reindex_last_success_timestamp{project=\"big\"}"));
    assert!(text.contains("trimtab_reindex_duration_seconds{project=\"big\"}"));
    assert!(text.contains("trimtab_reindex_errors_total{project=\"big\"} 0"));
    assert!(text.contains("trimtab_embeddings_request_duration_seconds_bucket{le=\"+Inf\"}"));
    assert!(text.contains("# TYPE trimtab_reindex_progress_ratio gauge"));
    assert!(text.contains("# TYPE trimtab_reindex_files_done gauge"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_controls_pause_resume_cancel_are_reserved_and_audited() {
    let fx = fixture(&[("core", 1500, true, false)], None);
    let (st, _) = put_settings(
        &fx.app,
        json!({ "limits": { "batch_files": 5, "cpu_cores": 1 } }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Un agent ne peut ni régler ni piloter.
    let (st, _) = call(
        &fx.app,
        Method::PUT,
        "/v1/admin/projects/big/reindex/settings",
        AGENT,
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(
        &fx.app,
        Method::POST,
        "/v1/admin/projects/big/reindex/jobs",
        AGENT,
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, job) = call(
        &fx.app,
        Method::POST,
        "/v1/admin/projects/big/reindex/jobs",
        HUMAN,
        Some(json!({ "repo_id": "core" })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{job}");
    assert_eq!(job["trigger"], "human");
    assert_eq!(job["scope"], "repo");
    let job_id = job["job_id"].as_str().expect("id").to_string();

    let (st, _) = call(
        &fx.app,
        Method::POST,
        &format!("/v1/admin/reindex/jobs/{job_id}/pause"),
        AGENT,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Laisse le job démarrer l'analyse, puis pause.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let snap = fx.state.reindex.get(&job_id).expect("g").expect("j");
        if snap.files_done > 0 {
            break;
        }
        assert!(Instant::now() < deadline, "l'analyse n'a pas démarré");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (st, paused) = call(
        &fx.app,
        Method::POST,
        &format!("/v1/admin/reindex/jobs/{job_id}/pause"),
        HUMAN,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{paused}");
    assert_eq!(paused["status"], "paused");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let a = fx
        .state
        .reindex
        .get(&job_id)
        .expect("g")
        .expect("j")
        .files_done;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let b = fx
        .state
        .reindex
        .get(&job_id)
        .expect("g")
        .expect("j")
        .files_done;
    assert_eq!(a, b, "aucun fichier ne doit avancer pendant la pause");
    assert!(a < 1500, "le job ne doit pas être fini pendant la pause");

    let (st, resumed) = call(
        &fx.app,
        Method::POST,
        &format!("/v1/admin/reindex/jobs/{job_id}/resume"),
        HUMAN,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(resumed["status"], "running");

    let (st, _) = call(
        &fx.app,
        Method::POST,
        &format!("/v1/admin/reindex/jobs/{job_id}/cancel"),
        HUMAN,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let done = wait_finished(&fx.state, &job_id).await;
    assert_eq!(done["status"], "cancelled", "{done}");
    assert_eq!(done["repos"][0]["phase"], "cancelled");

    // Job terminé : plus pilotable.
    let (st, _) = call(
        &fx.app,
        Method::POST,
        &format!("/v1/admin/reindex/jobs/{job_id}/resume"),
        HUMAN,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, _) = call(
        &fx.app,
        Method::POST,
        &format!("/v1/admin/reindex/jobs/{job_id}/explode"),
        HUMAN,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Chaque action d'administration est auditée.
    let (_, audit) = call(
        &fx.app,
        Method::GET,
        "/v1/projects/big/audit?limit=100",
        HUMAN,
        None,
    )
    .await;
    let actions: Vec<String> = audit
        .as_array()
        .or_else(|| audit["events"].as_array())
        .or_else(|| audit["audit"].as_array())
        .expect("audit")
        .iter()
        .filter_map(|e| e["action"].as_str().map(str::to_string))
        .collect();
    for expected in [
        "admin_reindex_settings_updated",
        "admin_reindex_started",
        "admin_reindex_pause",
        "admin_reindex_resume",
        "admin_reindex_cancel",
    ] {
        assert!(
            actions.iter().any(|a| a == expected),
            "{expected} absent : {actions:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settings_filter_repos_branches_and_ignored_files() {
    let fx = fixture(
        &[
            ("alpha", 3, true, true),
            ("beta", 2, true, false),
            ("gamma", 2, false, false),
        ],
        None,
    );
    // Réglages invalides refusés.
    for bad in [
        json!({ "limits": { "batch_files": 0 } }),
        json!({ "schedule": { "window_start": "25:00" } }),
        json!({ "schedule": { "timezone": "Mars/Olympus" } }),
        json!({ "branch_overrides": { "alpha": "--upload-pack=evil" } }),
    ] {
        let (st, body) = put_settings(&fx.app, bad.clone()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad} -> {body}");
    }
    let (st, saved) = put_settings(
        &fx.app,
        json!({
            "exclude_repos": ["beta"],
            "ignore_patterns": ["gen/**"],
            "reembed_on_model_change": "never",
            "schedule": { "enabled": false, "window_start": "01:00", "window_end": "06:00", "timezone": "Europe/Paris" }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{saved}");
    assert_eq!(saved["settings"]["exclude_repos"][0], "beta");
    assert_eq!(saved["updated_by"], "alice");

    let (st, _) = call(
        &fx.app,
        Method::GET,
        "/v1/admin/projects/big/reindex/settings",
        AGENT,
        None,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "réglages réservés au groupe administrateur"
    );
    let (st, read) = call(
        &fx.app,
        Method::GET,
        "/v1/admin/projects/big/reindex/settings",
        HUMAN,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(read["can_admin"], true);
    assert_eq!(read["settings"]["schedule"]["timezone"], "Europe/Paris");
    assert_eq!(read["repos"].as_array().map(Vec::len), Some(3));

    // Une requête ne peut nommer qu'une variable de jeton déclarée dans repos.yaml, et une adresse
    // de clonage qui ressemble à une option de git est refusée.
    let (st, err) = call(
        &fx.app,
        Method::POST,
        "/v1/projects/big/graph/reindex",
        AGENT,
        Some(json!({ "repo_id": "evil", "clone_url": "https://example.org/x.git", "auth_token_env": "PATH" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
    let (st, err_agent_url) = call(
        &fx.app,
        Method::POST,
        "/v1/projects/big/graph/reindex",
        AGENT,
        Some(json!({ "repo_id": "evil", "clone_url": "--upload-pack=touch /tmp/x", "wait": true })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err_agent_url}");

    let (st, job) = call(
        &fx.app,
        Method::POST,
        "/v1/projects/big/graph/reindex",
        HUMAN,
        Some(json!({ "repo_id": "evil", "clone_url": "--upload-pack=touch /tmp/x", "wait": true })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{job}");
    assert!(
        job.to_string().contains("URL Git invalide")
            || job.to_string().contains("adresse de clonage refusée"),
        "{job}"
    );

    let (st, job) = call(
        &fx.app,
        Method::POST,
        "/v1/projects/big/graph/reindex",
        HUMAN,
        Some(json!({ "all": true, "wait": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{job}");
    assert_eq!(job["status"], "succeeded");
    assert_eq!(job["repo_ids"], json!(["alpha"]));
    let syms = fx
        .state
        .codegraph
        .search_symbols("big", "", None, 500)
        .expect("search");
    assert!(syms.iter().any(|s| s.name == "alpha_service_0"));
    assert!(
        !syms.iter().any(|s| s.name == "generated_noise"),
        "gen/** doit être ignoré"
    );
    assert!(
        !syms.iter().any(|s| s.name.starts_with("beta_")),
        "beta est exclu"
    );

    // Tous les dépôts exclus : refus clair.
    let (st, _) = put_settings(&fx.app, json!({ "include_repos": ["gamma"] })).await;
    assert_eq!(st, StatusCode::OK);
    let (st, err) = call(
        &fx.app,
        Method::POST,
        "/v1/projects/big/graph/reindex",
        HUMAN,
        Some(json!({ "all": true })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_tools_return_job_id_status_and_cancel() {
    let fx = fixture(&[("core", 400, true, false)], None);
    let (st, _) = put_settings(
        &fx.app,
        json!({ "limits": { "batch_files": 4, "cpu_cores": 1 } }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (_, tools) = call(
        &fx.app,
        Method::POST,
        "/mcp",
        AGENT,
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })),
    )
    .await;
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for t in [
        "graph_reindex",
        "graph_reindex_status",
        "graph_reindex_cancel",
    ] {
        assert!(names.contains(&t), "{t} absent du catalogue MCP");
    }

    let t = Instant::now();
    let (err, started) = mcp(
        &fx.app,
        AGENT,
        "graph_reindex",
        json!({ "project_id": "big", "all": true }),
    )
    .await;
    assert!(!err, "{started}");
    assert!(t.elapsed() < Duration::from_secs(2));
    let job_id = started["job_id"].as_str().expect("job_id").to_string();

    let (err, status) = mcp(
        &fx.app,
        AGENT,
        "graph_reindex_status",
        json!({ "job_id": job_id }),
    )
    .await;
    assert!(!err, "{status}");
    assert_eq!(status["job_id"], job_id.as_str());
    assert!(status["repos"][0]["phase"].is_string());

    // Un autre agent ne peut pas annuler le job de « bot ».
    let other: &[(&str, &str)] = &[("x-trimtab-role", "agent"), ("x-trimtab-actor", "intrus")];
    let (err, _) = mcp(
        &fx.app,
        other,
        "graph_reindex_cancel",
        json!({ "job_id": job_id }),
    )
    .await;
    assert!(err, "annulation refusée attendue");

    let (err, cancel) = mcp(
        &fx.app,
        AGENT,
        "graph_reindex_cancel",
        json!({ "job_id": job_id }),
    )
    .await;
    assert!(!err, "{cancel}");
    assert_eq!(cancel["cancel_requested"], true);
    let done = wait_finished(&fx.state, &job_id).await;
    assert_eq!(done["status"], "cancelled");

    let (err, _) = mcp(
        &fx.app,
        AGENT,
        "graph_reindex_cancel",
        json!({ "job_id": job_id }),
    )
    .await;
    assert!(err, "un job terminé n'est plus annulable");
    let (err, _) = mcp(
        &fx.app,
        AGENT,
        "graph_reindex_status",
        json!({ "job_id": "rj-inconnu" }),
    )
    .await;
    assert!(err);
}

async fn spawn_fake_embeddings() -> SocketAddr {
    let app = Router::new().route(
        "/v1/embeddings",
        post(|Json(body): Json<Value>| async move {
            let n = body["input"].as_array().map_or(1, Vec::len);
            let data: Vec<Value> = (0..n)
                .map(|i| json!({ "index": i, "embedding": [0.1f32, 0.2, 0.3, 0.4, 0.5, 0.6] }))
                .collect();
            Json(json!({ "data": data }))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn embeddings_probe_profiles_scheduler_model_change_and_restart_recovery() {
    // Sans moteur : essai clair, profils en lecture seule.
    let off = fixture(&[("core", 2, true, false)], None);
    let (st, probe) = call(
        &off.app,
        Method::POST,
        "/v1/admin/projects/big/reindex/test-embeddings",
        HUMAN,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(probe["enabled"], false);
    assert_eq!(probe["ok"], false);
    let (st, _) = call(
        &off.app,
        Method::POST,
        "/v1/admin/projects/big/reindex/test-embeddings",
        AGENT,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Avec un moteur compatible OpenAI : latence et dimensions.
    let emb = spawn_fake_embeddings().await;
    let fx = fixture(
        &[("core", 2, true, false)],
        Some(format!(
            "version: 1\ninference:\n  code_embeddings:\n    preset: custom\n    protocol: openai_compat\n    base_url: \"http://{emb}/v1\"\n    model: \"embed-test\"\n    api_key_env: TRIMTAB_TEST_EMBED_KEY\n"
        )),
    );
    let (st, probe) = call(
        &fx.app,
        Method::POST,
        "/v1/admin/projects/big/reindex/test-embeddings",
        HUMAN,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{probe}");
    assert_eq!(probe["ok"], true, "{probe}");
    assert_eq!(probe["dimensions"], 6);
    assert!(probe["latency_ms"].is_u64());

    let (st, _) = call(
        &fx.app,
        Method::GET,
        "/v1/admin/projects/big/inference/profiles",
        AGENT,
        None,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "profils réservés au groupe administrateur"
    );
    let (st, profiles) = call(
        &fx.app,
        Method::GET,
        "/v1/admin/projects/big/inference/profiles",
        HUMAN,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(profiles["editable"], false);
    assert!(profiles["origin"]["file"]
        .as_str()
        .is_some_and(|f| f.ends_with("inference.yaml")));
    let code = &profiles["profiles"][0];
    assert_eq!(code["role"], "code_embeddings");
    assert_eq!(code["model"], "embed-test");
    assert_eq!(code["api_key_env"], "TRIMTAB_TEST_EMBED_KEY");

    // Planification : un seul lancement par créneau.
    let (st, _) = put_settings(
        &fx.app,
        json!({
            "reembed_on_model_change": "never",
            "schedule": { "enabled": true, "window_start": "01:00", "window_end": "06:00", "timezone": "UTC" }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let night: jiff::Timestamp = "2026-12-13T02:00:00Z".parse().expect("ts");
    let day: jiff::Timestamp = "2026-12-13T12:00:00Z".parse().expect("ts");
    assert!(fx.state.reindex.scheduler_tick(day).is_empty());
    let launched = fx.state.reindex.scheduler_tick(night);
    assert_eq!(launched.len(), 1);
    let job = wait_finished(&fx.state, &launched[0]).await;
    assert_eq!(job["trigger"], "schedule");
    assert_eq!(job["status"], "succeeded", "{job}");
    assert!(
        fx.state.reindex.scheduler_tick(night).is_empty(),
        "un seul job par créneau"
    );

    // Changement de modèle d'embeddings : revectorisation immédiate.
    let (st, _) = put_settings(&fx.app, json!({ "reembed_on_model_change": "immediate" })).await;
    assert_eq!(st, StatusCode::OK);
    let db_path = fx.state.config.db_path.clone();
    {
        let conn = rusqlite::Connection::open(&db_path).expect("conn");
        conn.execute(
            "INSERT INTO index_cursors (project_id, source_id, source_kind, collection_alias, active_collection, model_fingerprint, last_fingerprint)
             VALUES ('big', 'codevec:core', 'code', 'a', 'a', 'ancien-modele', 'x')
             ON CONFLICT(project_id, source_id) DO UPDATE SET model_fingerprint = 'ancien-modele'",
            [],
        )
        .expect("cursor");
    }
    let launched = fx.state.reindex.scheduler_tick(day);
    assert_eq!(launched.len(), 1, "revectorisation attendue");
    let job = wait_finished(&fx.state, &launched[0]).await;
    assert_eq!(job["trigger"], "model_change");
    assert!(
        fx.state.reindex.scheduler_tick(day).is_empty(),
        "le même changement n'est traité qu'une fois"
    );

    // Reprise après redémarrage : un job resté « running » passe en « interrupted ».
    {
        let conn = rusqlite::Connection::open(&db_path).expect("conn");
        conn.execute(
            "INSERT INTO reindex_jobs (id, project_id, scope, trigger, actor, status, summary_json)
             VALUES ('rj-orphelin', 'big', 'all', 'agent', 'bot', 'running', '{}')",
            [],
        )
        .expect("orphan");
    }
    assert_eq!(
        fx.state.reindex.recover_after_restart().expect("recover"),
        1
    );
    let conn = rusqlite::Connection::open(&db_path).expect("conn");
    let status: String = conn
        .query_row(
            "SELECT status FROM reindex_jobs WHERE id = 'rj-orphelin'",
            [],
            |r| r.get(0),
        )
        .expect("status");
    assert_eq!(status, "interrupted");
}

/// L'interface embarquée porte la barre d'avancement de l'en-tête, le détail par dépôt, le panneau
/// d'administration, et suit les jobs par le flux SSE sans sondage.
#[test]
fn ui_ships_reindex_progress_and_admin_panels() {
    let html = include_str!("../src/ui/index.html");
    let app = include_str!("../src/ui/app.js");
    let explorer = include_str!("../src/ui/graph_explorer.js");
    let css = include_str!("../src/ui/experience.css");

    for marker in [
        "id=\"reindexPill\"",
        "id=\"reindexPillBar\"",
        "id=\"reindexPanel\"",
        "id=\"reindexRepos\"",
        "id=\"reindexHistory\"",
        "id=\"reindexAdminPanel\"",
        "id=\"raBtnPause\"",
        "id=\"raBtnResume\"",
        "id=\"raBtnCancel\"",
        "id=\"raBtnStartRepo\"",
        "id=\"raSchedStart\"",
        "id=\"raReembed\"",
        "id=\"raRate\"",
        "id=\"raIgnore\"",
        "id=\"raBtnTestEmbed\"",
        "id=\"raProfiles\"",
        concat!("?v=", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(html.contains(marker), "index.html : {marker}");
    }
    assert!(
        !html.contains("?v=1.8.1"),
        "index.html : ancienne version de cache"
    );

    // Avancement poussé par SSE : aucun setInterval de sondage des jobs.
    assert!(app.contains("codegraph_reindex_progress"));
    assert!(app.contains("codegraph_reindex_finished"));
    assert!(app.contains("/graph/reindex/jobs"));
    assert!(app.contains("/reindex/settings"));
    // Le panneau d'administration se charge à l'ouverture de « Projets & Setup ».
    assert!(app.contains("    loadReindexAdmin().catch(() => {});"));
    assert!(!app.contains("setInterval(loadReindexJobs"));
    // Les boutons de réindexation lisent la réponse de job, plus l'ancien rapport synchrone.
    assert!(app.contains("job.already_running"));
    assert!(explorer.contains("job.already_running"));
    assert!(!explorer.contains("batch.succeeded"));
    assert!(css.contains(".reindex-pill"));
    assert!(css.contains("prefers-reduced-motion"));
}
