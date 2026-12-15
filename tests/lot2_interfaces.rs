use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::tempdir;
use tower::ServiceExt;

use trimtab::api::{router, AppState};
use trimtab::config::AppConfig;
use trimtab::domain::{
    ActorContext, AmendTaskCmd, CaptureInboxCmd, CreateTaskCmd, EvidenceKind, EvidenceSource,
    EvidenceStatus, InboxStatus, PromoteInboxCmd, PushUrgentCmd, RecordEvidenceCmd, RigourProfile,
    TaskState, TransitionTaskCmd,
};
use trimtab::pack::PackRegistry;
use trimtab::security::OidcConfig;
use trimtab::storage::Database;

fn setup_state() -> Result<(tempfile::TempDir, AppState), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let db_path = dir.path().join("trimtab.db");
    let packs_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs");

    let db = Database::open(&db_path)?;
    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir)?);
    db.sync_projects(&packs)?;

    let config = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7420),
        db_path,
        packs_dir,
        work_dir: dir.path().join("work"),
        qdrant_url: "http://qdrant:6334".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    Ok((dir, AppState::new(config, db, packs)?))
}

async fn send_json(
    app: &axum::Router,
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

#[test]
fn amend_and_push_pop_urgent_auto_resumes_parent() {
    let (_dir, state) = setup_state().expect("setup");
    let engine = &state.engine;
    let agent = ActorContext::agent("dev-1", "sess-1");

    let parent = engine
        .create_task(
            &agent,
            CreateTaskCmd {
                project_id: "default".to_string(),
                title: "Chantier principal".to_string(),
                description: "Initial".to_string(),
                profile: RigourProfile::Leger,
                domains: vec!["rust".to_string()],
                parent_task_id: None,
                git_branch: Some("feat/main".to_string()),
                base_commit: Some("abc1234".to_string()),
                next_action: Some("Écrire les tests".to_string()),
            },
        )
        .expect("create parent");

    // Amendement de la tâche parent
    let parent = engine
        .amend_task(
            &agent,
            AmendTaskCmd {
                project_id: "default".to_string(),
                task_id: parent.id,
                expected_version: parent.version,
                title: None,
                description_append: Some("Ajouter un cas limite".to_string()),
                domains: None,
                git_branch: None,
                base_commit: None,
                next_action: Some("Finaliser le cas limite".to_string()),
            },
        )
        .expect("amend");
    assert!(parent.description.contains("[Amendement]"));

    // Passage en Plan puis Push urgence
    let parent = engine
        .transition_task(
            &agent,
            TransitionTaskCmd {
                project_id: "default".to_string(),
                task_id: parent.id,
                expected_version: parent.version,
                target_state: TaskState::Plan,
                next_action: None,
            },
        )
        .expect("to plan");

    let (suspended, urgent) = engine
        .push_urgent_task(
            &agent,
            PushUrgentCmd {
                project_id: "default".to_string(),
                parent_task_id: parent.id.clone(),
                parent_expected_version: parent.version,
                parent_git_branch: Some("feat/main".to_string()),
                parent_base_commit: Some("def5678".to_string()),
                parent_next_action: Some("Reprendre après hotfix".to_string()),
                urgent_title: "Hotfix urgent prod".to_string(),
                urgent_description: "Corriger crash".to_string(),
                urgent_profile: RigourProfile::Leger,
                urgent_domains: vec!["rust".to_string()],
            },
        )
        .expect("push urgent");

    assert_eq!(suspended.state, TaskState::Suspendue);
    assert_eq!(suspended.previous_state, Some(TaskState::Plan));
    assert_eq!(urgent.parent_task_id.as_deref(), Some(parent.id.as_str()));

    // Clôture de l'urgence (profil `leger`) -> Pop automatique du parent vers `Plan` !
    let mut cur = urgent;
    for next in [
        TaskState::Plan,
        TaskState::Execution,
        TaskState::Verification,
    ] {
        cur = engine
            .transition_task(
                &agent,
                TransitionTaskCmd {
                    project_id: "default".to_string(),
                    task_id: cur.id,
                    expected_version: cur.version,
                    target_state: next,
                    next_action: None,
                },
            )
            .expect("advance urgent");
    }
    engine
        .record_evidence(
            &agent,
            RecordEvidenceCmd {
                project_id: "default".to_string(),
                task_id: cur.id.clone(),
                gate_id: "tests_unitaires".to_string(),
                kind: EvidenceKind::Test,
                status: EvidenceStatus::Passed,
                summary: "hotfix test ok".to_string(),
                payload_json: "{}".to_string(),
                source: EvidenceSource::Cli,
            },
        )
        .expect("evidence");

    let closed_urgent = engine
        .transition_task(
            &agent,
            TransitionTaskCmd {
                project_id: "default".to_string(),
                task_id: cur.id,
                expected_version: cur.version,
                target_state: TaskState::Clos,
                next_action: None,
            },
        )
        .expect("close urgent");
    assert_eq!(closed_urgent.state, TaskState::Clos);

    let resumed_parent = engine
        .get_task("default", &parent.id)
        .expect("get resumed parent");
    assert_eq!(resumed_parent.state, TaskState::Plan);
    assert_eq!(resumed_parent.previous_state, None);
    assert_eq!(
        resumed_parent.next_action.as_deref(),
        Some("Reprendre après hotfix")
    );
}

#[test]
fn inbox_capture_promote_and_dismiss_flow() {
    let (_dir, state) = setup_state().expect("setup");
    let engine = &state.engine;
    let human = ActorContext::human("thibaut");

    let item1 = engine
        .capture_inbox(
            &human,
            CaptureInboxCmd {
                project_id: "default".to_string(),
                title: "Idée métrique latence".to_string(),
                body: "Mesurer p99".to_string(),
                source: "user".to_string(),
            },
        )
        .expect("capture 1");
    let item2 = engine
        .capture_inbox(
            &human,
            CaptureInboxCmd {
                project_id: "default".to_string(),
                title: "Doublon".to_string(),
                body: String::new(),
                source: "user".to_string(),
            },
        )
        .expect("capture 2");

    let (promoted, task) = engine
        .promote_inbox(
            &human,
            PromoteInboxCmd {
                project_id: "default".to_string(),
                item_id: item1.id,
                profile: RigourProfile::Standard,
                domains: vec!["rust".to_string()],
            },
        )
        .expect("promote");
    assert_eq!(promoted.status, InboxStatus::Promoted);
    assert_eq!(promoted.promoted_task_id.as_deref(), Some(task.id.as_str()));

    let dismissed = engine
        .dismiss_inbox(&human, "default", &item2.id)
        .expect("dismiss");
    assert_eq!(dismissed.status, InboxStatus::Dismissed);
    assert!(engine.dismiss_inbox(&human, "default", &item2.id).is_err());
}

#[tokio::test]
async fn http_api_openapi_ui_and_human_wait_guard() {
    let (_dir, state) = setup_state().expect("setup");
    let app = router(state);

    // Micro-UI HTML sur GET /
    let ui_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("ui resp");
    assert_eq!(ui_resp.status(), StatusCode::OK);
    let ui_bytes = ui_resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let ui_html = String::from_utf8_lossy(&ui_bytes);
    assert!(ui_html.contains("Trimtab"));

    // OpenAPI 3.1
    let (status, spec) = send_json(&app, Method::GET, "/openapi.json", &[], None)
        .await
        .expect("openapi");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(spec["openapi"], "3.1.0");

    // Création tâche via HTTP
    let (status, created) = send_json(
        &app,
        Method::POST,
        "/v1/projects/default/tasks",
        &[
            ("x-trimtab-actor", "agent-http"),
            ("x-trimtab-session", "s1"),
        ],
        Some(json!({
            "title": "Test HTTP JIT",
            "profile": "standard",
            "domains": ["rust"]
        })),
    )
    .await
    .expect("create");
    assert_eq!(status, StatusCode::CREATED);
    let task_id = created["id"].as_str().expect("id").to_string();

    // Paquet JSON Just-In-Time
    let (status, jit) = send_json(
        &app,
        Method::GET,
        &format!("/v1/projects/default/tasks/{task_id}/context"),
        &[],
        None,
    )
    .await
    .expect("jit");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(jit["schema_version"], 1);
    assert_eq!(jit["task"]["id"], task_id);
    assert_eq!(jit["gates_next"]["target_state"], "plan");

    // Ouverture d'attente bloquante puis tentative de résolution par un agent -> 403 Forbidden
    let (status, wait) = send_json(
        &app,
        Method::POST,
        "/v1/projects/default/waits",
        &[
            ("x-trimtab-actor", "agent-http"),
            ("x-trimtab-session", "s1"),
        ],
        Some(json!({
            "task_id": task_id,
            "kind": "validation",
            "blocking": true,
            "prompt": "Confirmer déploiement ?"
        })),
    )
    .await
    .expect("open wait");
    assert_eq!(status, StatusCode::CREATED);
    let wait_id = wait["id"].as_str().expect("wait id").to_string();

    let (status, _) = send_json(
        &app,
        Method::POST,
        &format!("/v1/projects/default/waits/{wait_id}/resolve"),
        &[("x-trimtab-actor", "agent-http")],
        Some(json!({ "resolution_note": "tentative agent" })),
    )
    .await
    .expect("agent resolve");
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Résolution par humain -> 200 OK
    let (status, resolved) = send_json(
        &app,
        Method::POST,
        &format!("/v1/projects/default/waits/{wait_id}/resolve"),
        &[("x-trimtab-actor", "thibaut"), ("x-trimtab-role", "human")],
        Some(json!({ "resolution_note": "Validé" })),
    )
    .await
    .expect("human resolve");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resolved["status"], "resolved");
}

#[tokio::test]
async fn mcp_http_initialize_list_and_call_tools() {
    let (_dir, state) = setup_state().expect("setup");
    let app = router(state);

    let (status, init) = send_json(
        &app,
        Method::POST,
        "/mcp",
        &[],
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} })),
    )
    .await
    .expect("mcp init");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(init["result"]["serverInfo"]["name"], "trimtab");

    let (status, tools) = send_json(
        &app,
        Method::POST,
        "/mcp",
        &[],
        Some(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} })),
    )
    .await
    .expect("mcp tools");
    assert_eq!(status, StatusCode::OK);
    let tools_array = tools["result"]["tools"].as_array().expect("array");
    let tool_names: Vec<&str> = tools_array
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"get_task_context"));
    assert!(tool_names.contains(&"push_urgent_task"));
    assert!(!tool_names.contains(&"resolve_wait"));

    for tool in tools_array {
        let name = tool["name"].as_str().expect("nom outil");
        let ann = tool["annotations"]
            .as_object()
            .unwrap_or_else(|| panic!("outil '{name}' sans annotations MCP"));
        for hint in [
            "readOnlyHint",
            "destructiveHint",
            "idempotentHint",
            "openWorldHint",
        ] {
            assert!(
                ann.get(hint).and_then(|v| v.as_bool()).is_some(),
                "outil '{name}' : hint '{hint}' absent ou non booléen"
            );
        }
    }
    let list_projects_tool = tools_array
        .iter()
        .find(|t| t["name"] == "list_projects")
        .expect("list_projects présent");
    assert_eq!(list_projects_tool["annotations"]["readOnlyHint"], true);
    assert_eq!(list_projects_tool["annotations"]["destructiveHint"], false);
    assert_eq!(list_projects_tool["annotations"]["idempotentHint"], true);
    assert_eq!(list_projects_tool["annotations"]["openWorldHint"], false);

    let exec_run_tool = tools_array
        .iter()
        .find(|t| t["name"] == "exec_run")
        .expect("exec_run présent");
    assert_eq!(exec_run_tool["annotations"]["readOnlyHint"], false);
    assert_eq!(exec_run_tool["annotations"]["destructiveHint"], true);
    assert_eq!(exec_run_tool["annotations"]["idempotentHint"], false);
    assert_eq!(exec_run_tool["annotations"]["openWorldHint"], true);

    let (status, created_resp) = send_json(
        &app,
        Method::POST,
        "/mcp",
        &[
            ("x-trimtab-actor", "mcp-agent"),
            ("x-trimtab-session", "mcp-1"),
        ],
        Some(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "create_task",
                "arguments": {
                    "project_id": "default",
                    "title": "Tâche MCP",
                    "profile": "standard"
                }
            }
        })),
    )
    .await
    .expect("mcp create");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(created_resp["result"]["isError"], false);
    let created_text = created_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    let created_json: Value = serde_json::from_str(created_text).expect("parse task");
    let task_id = created_json["id"].as_str().expect("id");

    let (status, ctx_resp) = send_json(
        &app,
        Method::POST,
        "/mcp",
        &[],
        Some(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "get_task_context",
                "arguments": { "project_id": "default", "task_id": task_id }
            }
        })),
    )
    .await
    .expect("mcp ctx");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ctx_resp["result"]["isError"], false);
}
