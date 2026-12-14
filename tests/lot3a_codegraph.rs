use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::tempdir;
use tower::ServiceExt;

use trimtab::api::{router, AppState};
use trimtab::codegraph::ReindexRequest;
use trimtab::config::AppConfig;
use trimtab::domain::{ActorContext, CreateTaskCmd, RigourProfile};
use trimtab::pack::PackRegistry;
use trimtab::security::OidcConfig;
use trimtab::storage::Database;

fn setup_state() -> Result<(tempfile::TempDir, AppState), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let db_path = dir.path().join("trimtab.db");
    let work_dir = dir.path().join("ephemeral-work");
    let packs_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs");

    let db = Database::open(&db_path)?;
    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir)?);
    db.sync_projects(&packs)?;

    let config = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7420),
        db_path,
        packs_dir,
        work_dir,
        qdrant_url: "http://qdrant:6334".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    Ok((dir, AppState::new(config, db, packs)?))
}

fn run_git(repo: &Path, args: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    let status = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .status()?;
    if !status.success() {
        return Err(format!("git {:?} a échoué", args).into());
    }
    Ok(())
}

async fn send_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> Result<(StatusCode, Value), Box<dyn std::error::Error>> {
    let builder = Request::builder().method(method).uri(uri);
    let req = match body {
        Some(v) => builder
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))?,
        None => builder.body(Body::empty())?,
    };
    let resp = app.clone().oneshot(req).await?;
    let status = resp.status();
    let bytes = resp.into_body().collect().await?.to_bytes();
    Ok((status, serde_json::from_slice(&bytes)?))
}

#[test]
fn ephemeral_git_clone_incremental_reindex_and_cleanup() {
    let (tmp, state) = setup_state().expect("setup");
    let repo_dir = tmp.path().join("sample-repo");
    std::fs::create_dir_all(repo_dir.join("src")).expect("mkdir");

    run_git(&repo_dir, &["init"]).expect("git init");
    run_git(&repo_dir, &["config", "user.email", "test@trimtab.local"]).expect("git email");
    run_git(&repo_dir, &["config", "user.name", "Trimtab Test"]).expect("git name");

    std::fs::write(
        repo_dir.join("src/lib.rs"),
        "pub fn compute_hash() -> u32 { 42 }\n",
    )
    .expect("write rs");
    std::fs::write(
        repo_dir.join("src/client.ts"),
        "export function fetchData() { return compute_hash(); }\n",
    )
    .expect("write ts");
    std::fs::write(
        repo_dir.join("src/script.py"),
        "def run_job():\n    return fetchData()\n",
    )
    .expect("write py");

    run_git(&repo_dir, &["add", "."]).expect("git add");
    run_git(&repo_dir, &["commit", "-m", "initial"]).expect("git commit");

    let actor = ActorContext::system("indexer");
    let clone_url = format!("file://{}", repo_dir.display());
    let req = ReindexRequest {
        project_id: "default".to_string(),
        repo_id: "sample".to_string(),
        clone_url,
        branch: None,
        auth_token_env: None,
        optional: false,
    };

    // 1er passage : 3 fichiers indexés + nettoyage complet de work_dir (D012)
    let r1 = state
        .codegraph
        .reindex_remote(&actor, &req)
        .expect("reindex 1");
    assert_eq!(r1.files_scanned, 3);
    assert_eq!(r1.files_indexed, 3);
    assert_eq!(r1.files_skipped, 0);
    assert_eq!(r1.files_removed, 0);
    assert!(r1.head_commit.is_some());
    assert!(r1.symbols_indexed >= 6);
    let remaining_entries = std::fs::read_dir(&state.config.work_dir)
        .expect("read work_dir")
        .count();
    assert_eq!(
        remaining_entries, 0,
        "le clone éphémère doit être intégralement nettoyé après indexation (D012)"
    );

    // 2e passage sans changement : 0 fichier re-parsé, 3 skippés (blob_sha)
    let r2 = state
        .codegraph
        .reindex_remote(&actor, &req)
        .expect("reindex 2");
    assert_eq!(r2.files_indexed, 0);
    assert_eq!(r2.files_skipped, 3);
    assert_eq!(r2.files_removed, 0);

    // 3e passage : 1 modifié, 1 supprimé, 1 inchangé
    std::fs::write(
        repo_dir.join("src/lib.rs"),
        "pub fn compute_hash() -> u32 { 99 }\npub fn extra_fn() {}\n",
    )
    .expect("modify rs");
    std::fs::remove_file(repo_dir.join("src/script.py")).expect("remove py");
    run_git(&repo_dir, &["add", "-A"]).expect("git add 2");
    run_git(&repo_dir, &["commit", "-m", "update"]).expect("git commit 2");

    let r3 = state
        .codegraph
        .reindex_remote(&actor, &req)
        .expect("reindex 3");
    assert_eq!(r3.files_scanned, 2);
    assert_eq!(r3.files_indexed, 1);
    assert_eq!(r3.files_skipped, 1);
    assert_eq!(r3.files_removed, 1);
}

#[tokio::test]
async fn graph_queries_impact_http_mcp_and_jit_enrichment() {
    let (tmp, state) = setup_state().expect("setup");
    let src_dir = tmp.path().join("demo-code");
    std::fs::create_dir_all(src_dir.join("src")).expect("mkdir src");
    std::fs::create_dir_all(src_dir.join("tests")).expect("mkdir tests");

    std::fs::write(
        src_dir.join("src/scoring.rs"),
        "/// Calcule le score métier\npub fn calculate_score(x: i32) -> i32 { x * 2 }\n",
    )
    .expect("write scoring");
    std::fs::write(
        src_dir.join("src/pipeline.rs"),
        "pub fn run_pipeline() -> i32 { calculate_score(21) }\n",
    )
    .expect("write pipeline");
    std::fs::write(
        src_dir.join("tests/pipeline_test.rs"),
        "#[test]\nfn test_run_pipeline() { let _ = run_pipeline(); }\n",
    )
    .expect("write test");

    let actor = ActorContext::system("indexer");
    state
        .codegraph
        .reindex_directory(
            &actor,
            "default",
            "demo",
            &src_dir,
            Some("deadbeef".to_string()),
        )
        .expect("reindex dir");

    // Impact multi-sauts : calculate_score -> run_pipeline -> test_run_pipeline
    let impact = state
        .codegraph
        .impact("default", "calculate_score", 2, 50)
        .expect("impact");
    assert!(impact
        .impacted_symbols
        .iter()
        .any(|s| s.name == "run_pipeline"));
    assert!(impact
        .related_tests
        .iter()
        .any(|s| s.name == "test_run_pipeline"));

    // Création d'une tâche mentionnant `calculate_score` -> paquet JIT enrichi automatiquement !
    let task = state
        .engine
        .create_task(
            &actor,
            CreateTaskCmd {
                project_id: "default".to_string(),
                title: "Optimiser calculate_score dans le pipeline".to_string(),
                description: String::new(),
                profile: RigourProfile::Standard,
                domains: vec!["rust".to_string()],
                parent_task_id: None,
                git_branch: None,
                base_commit: None,
                next_action: Some("Vérifier run_pipeline".to_string()),
            },
        )
        .expect("create task");

    let app = router(state);

    let (status, jit) = send_json(
        &app,
        Method::GET,
        &format!("/v1/projects/default/tasks/{}/context", task.id),
        None,
    )
    .await
    .expect("jit");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(jit["context_bundle"]["source"], "codegraph_sqlite");
    assert!(jit["context_bundle"]["symbols"]
        .as_array()
        .expect("symbols")
        .iter()
        .any(|s| s["name"] == "calculate_score"));

    // Endpoints HTTP /graph/callers et /graph/impact
    let (status, callers_json) = send_json(
        &app,
        Method::GET,
        "/v1/projects/default/graph/callers?symbol=calculate_score",
        None,
    )
    .await
    .expect("http callers");
    assert_eq!(status, StatusCode::OK);
    assert!(!callers_json["callers"].as_array().expect("arr").is_empty());

    // Outil MCP `graph_impact`
    let (status, mcp_resp) = send_json(
        &app,
        Method::POST,
        "/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "graph_impact",
                "arguments": { "project_id": "default", "target": "calculate_score", "depth": 2 }
            }
        })),
    )
    .await
    .expect("mcp impact");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(mcp_resp["result"]["isError"], false);
    let payload_text = mcp_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(payload_text.contains("test_run_pipeline"));
}
