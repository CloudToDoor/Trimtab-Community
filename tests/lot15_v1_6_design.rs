use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine as _;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tower::ServiceExt;

use trimtab::api::{router, AppState};
use trimtab::config::AppConfig;
use trimtab::domain::{ActorContext, CreateTaskCmd, RigourProfile};
use trimtab::pack::PackRegistry;
use trimtab::security::OidcConfig;
use trimtab::storage::Database;

const MOCK_TOKEN: &str = "op-test-token-v160";
const MINIMAL_PNG_BYTES: &[u8] = &[
    0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R',
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0A, b'I', b'D', b'A', b'T', 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xAE,
    0x42, 0x60, 0x82,
];

async fn spawn_mock_openpencil_server() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let app = Router::new().route("/mcp", post(mock_openpencil_mcp));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(addr)
}

async fn mock_openpencil_mcp(
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let id = req.get("id").cloned().unwrap_or(json!(1));
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");

    match method {
        "ping" => (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "_meta": {
                        "server": "openpencil-mcp",
                        "mode": "live",
                        "token": MOCK_TOKEN
                    }
                }
            })),
        ),
        "initialize" => (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": {
                        "name": "openpencil-mcp",
                        "version": "0.9.1"
                    }
                }
            })),
        ),
        "tools/call" => {
            let provided_tok = headers
                .get("x-openpencil-token")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if provided_tok != MOCK_TOKEN {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32001, "message": "missing or invalid X-OpenPencil-Token" }
                    })),
                );
            }

            let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
            let tool = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            match tool {
                "get_editor_state" | "read_nodes" => (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": false,
                            "content": [{
                                "type": "text",
                                "text": json!({
                                    "tool": tool,
                                    "document": { "pageCount": 1, "nodeCount": 4 },
                                    "pages": [{ "id": "p1", "name": "Accueil" }],
                                    "variables": [{ "name": "color-brand", "value": "#0a84ff" }],
                                    "echoArgs": args
                                }).to_string()
                            }]
                        }
                    })),
                ),
                "get_screenshot" => {
                    let b64 = base64::engine::general_purpose::STANDARD.encode(MINIMAL_PNG_BYTES);
                    let node_id = args.get("nodeId").and_then(Value::as_str).unwrap_or("root");
                    (
                        StatusCode::OK,
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "isError": false,
                                "content": [
                                    { "type": "image", "data": b64, "mimeType": "image/png" },
                                    { "type": "text", "text": json!({ "nodeId": node_id, "format": "png" }).to_string() }
                                ]
                            }
                        })),
                    )
                }
                "export_nodes" => {
                    let b64 = base64::engine::general_purpose::STANDARD.encode(MINIMAL_PNG_BYTES);
                    let fmt = args.get("format").and_then(Value::as_str).unwrap_or("png");
                    (
                        StatusCode::OK,
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "isError": false,
                                "content": [{
                                    "type": "text",
                                    "text": json!({
                                        "files": [{ "nodeId": "card-1", "bytes_base64": b64, "format": fmt }]
                                    }).to_string()
                                }]
                            }
                        })),
                    )
                }
                "batch_design" => (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": false,
                            "content": [{
                                "type": "text",
                                "text": json!({
                                    "wrote": true,
                                    "nodeCount": 2,
                                    "results": [{ "binding": "card", "nodeId": "n_card_1" }]
                                }).to_string()
                            }]
                        }
                    })),
                ),
                "finalize_design" => (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": false,
                            "content": [{
                                "type": "text",
                                "text": json!({
                                    "complete": true,
                                    "blockingAdvisoryCount": 0,
                                    "advisories": []
                                }).to_string()
                            }]
                        }
                    })),
                ),
                "lint_document" => (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": false,
                            "content": [{
                                "type": "text",
                                "text": json!({
                                    "score": 100,
                                    "issues": []
                                }).to_string()
                            }]
                        }
                    })),
                ),
                "codegen_export" => {
                    let fw = args
                        .get("framework")
                        .and_then(Value::as_str)
                        .unwrap_or("react-tailwind");
                    (
                        StatusCode::OK,
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "isError": false,
                                "content": [{
                                    "type": "text",
                                    "text": json!({
                                        "framework": fw,
                                        "files": {
                                            "Card.tsx": "export function Card() { return <div />; }\n",
                                            "styles/globals.css": ":root { --brand: #0a84ff; }\n"
                                        }
                                    }).to_string()
                                }]
                            }
                        })),
                    )
                }
                "get_guidelines" => (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": false,
                            "content": [{
                                "type": "text",
                                "text": json!({ "topic": "dashboard", "contrastMin": 4.5 }).to_string()
                            }]
                        }
                    })),
                ),
                "get_slow_probe" => {
                    tokio::time::sleep(Duration::from_millis(1200)).await;
                    (
                        StatusCode::OK,
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "content": [{ "type": "text", "text": "{}" }] }
                        })),
                    )
                }
                other => (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": true,
                            "content": [{ "type": "text", "text": format!("unknown mock tool '{other}'") }]
                        }
                    })),
                ),
            }
        }
        _ => (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": "method not found" }
            })),
        ),
    }
}

fn write_pack(
    packs_root: &Path,
    project_id: &str,
    design_yaml: Option<&str>,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = packs_root.join(project_id);
    std::fs::create_dir_all(dir.join("design/ui"))?;
    std::fs::write(
        dir.join("design/ui/home.op"),
        r#"{"version":1,"pages":[{"id":"p1","name":"Accueil","children":[]}]}"#,
    )?;
    std::fs::write(dir.join("design/mockup.fig"), b"fig-kiwi-stub")?;

    let files_block = if design_yaml.is_some() {
        "files:\n  protocols: protocols.yaml\n  rules: rules.yaml\n  design: design.yaml\n"
    } else {
        "files:\n  protocols: protocols.yaml\n  rules: rules.yaml\n"
    };

    std::fs::write(
        dir.join("pack.yaml"),
        format!(
            "version: 1\nid: {project_id}-v1\nproject_id: {project_id}\nname: \"Projet {project_id}\"\n{files_block}"
        ),
    )?;
    let mut proto = include_str!("../packs/default/protocols.yaml").to_string();
    if project_id == "live_proj" {
        proto.push_str(
            "\n  - id: revue_visuelle\n    kind: probe\n    description: \"Capture visuelle OpenPencil vérifiée.\"\n",
        );
    }
    std::fs::write(dir.join("protocols.yaml"), proto)?;
    std::fs::write(
        dir.join("rules.yaml"),
        include_str!("../packs/default/rules.yaml"),
    )?;
    if let Some(yaml) = design_yaml {
        std::fs::write(dir.join("design.yaml"), yaml)?;
    }
    Ok(dir)
}

fn build_app_state(
    packs_root: &Path,
    db_path: &Path,
    work_dir: &Path,
) -> Result<AppState, Box<dyn std::error::Error>> {
    let packs = Arc::new(PackRegistry::load_from_path(packs_root)?);
    let db = Database::open(db_path)?;
    db.sync_projects(&packs)?;
    let cfg = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path: db_path.to_path_buf(),
        packs_dir: packs_root.to_path_buf(),
        work_dir: work_dir.to_path_buf(),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    Ok(AppState::new(cfg, db, packs)?)
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let req_builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-trimtab-session", "sess-live");
    let req = match body {
        Some(v) => req_builder
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))
            .expect("req"),
        None => req_builder.body(Body::empty()).expect("req"),
    };
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let parsed = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).to_string() }));
    (status, parsed)
}

#[cfg(unix)]
fn create_portable_headless_stub(dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("mock-openpencil-desktop.sh");
    let script = r#"#!/bin/sh
if [ "$1" != "--mcp" ] || [ -z "$2" ]; then
  echo "invalid args" >&2
  exit 2
fi
TARGET="$2"
while IFS= read -r line; do
  case "$line" in
    *'"id":1'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"openpencil-mcp","version":"0.9.1-headless"}}}\n'
      ;;
    *'"id":2'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"isError":false,"content":[{"type":"text","text":"{\"headless\":true,\"file\":\"%s\",\"pages\":1}"}]}}\n' "$TARGET"
      ;;
  esac
done
"#;
    std::fs::write(&path, script)?;
    let mut perms = std::fs::metadata(&path)?.permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms)?;
    Ok(path)
}

#[cfg(windows)]
fn create_portable_headless_stub(dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let path = dir.join("mock-openpencil-desktop.cmd");
    let script = "@echo off\r\n\
echo {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2024-11-05\",\"serverInfo\":{\"name\":\"openpencil-mcp\",\"version\":\"0.9.1-headless\"}}}\r\n\
echo {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"isError\":false,\"content\":[{\"type\":\"text\",\"text\":\"{\\\"headless\\\":true,\\\"pages\\\":1}\"}]}}\r\n";
    std::fs::write(&path, script)?;
    Ok(path)
}

#[cfg(unix)]
fn create_portable_cli_stub(dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("mock-op-cli.sh");
    let script = r#"#!/bin/sh
if [ "$1" != "import:figma" ] || [ "$3" != "--out" ]; then
  echo "bad cli args" >&2
  exit 2
fi
OUT="$4"
printf '{"version":1,"importedFromFigma":true,"pages":[{"id":"p1","children":[]}]}' > "$OUT"
printf '{"ok":true,"filePath":"%s","pageCount":1,"nodeCount":3,"warnings":[]}\n' "$OUT"
"#;
    std::fs::write(&path, script)?;
    let mut perms = std::fs::metadata(&path)?.permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms)?;
    Ok(path)
}

#[cfg(windows)]
fn create_portable_cli_stub(dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let path = dir.join("mock-op-cli.cmd");
    let script = "@echo off\r\n\
echo {\"version\":1,\"importedFromFigma\":true} > \"%~4\"\r\n\
echo {\"ok\":true,\"pageCount\":1,\"nodeCount\":3,\"warnings\":[]}\r\n";
    std::fs::write(&path, script)?;
    Ok(path)
}

#[tokio::test]
async fn design_disabled_and_unreachable_degrade_cleanly_without_breaking_healthz() {
    std::env::set_var("TRIMTAB_ALLOW_CUSTOM_DESIGN_BINARY", "1");
    let tmp = tempdir().expect("tempdir");
    let packs_root = tmp.path().join("packs");
    write_pack(&packs_root, "off_proj", None).expect("off pack");
    write_pack(
        &packs_root,
        "down_proj",
        Some(
            "version: 1\nenabled: true\nprovider: openpencil\nworkspace_roots:\n  - design\nmcp_url: \"http://127.0.0.1:1/mcp\"\ndesktop_binary: \"definitely-nonexistent-openpencil-bin\"\ntimeout_ms: 500\n",
        ),
    )
    .expect("down pack");

    let state = build_app_state(
        &packs_root,
        &tmp.path().join("trimtab.db"),
        &tmp.path().join("work"),
    )
    .expect("state");
    let app = router(state);

    let (hz_status, hz) = send_json(&app, Method::GET, "/healthz", None).await;
    assert_eq!(hz_status, StatusCode::OK);
    assert_eq!(hz["status"], "ok");
    assert_eq!(hz["design"]["enabled_projects"], 1);

    let (st_off, body_off) = send_json(
        &app,
        Method::GET,
        "/v1/projects/off_proj/design/status",
        None,
    )
    .await;
    assert_eq!(st_off, StatusCode::OK);
    assert_eq!(body_off["state"], "disabled");
    assert_eq!(body_off["enabled"], false);

    let (insp_off, _) = send_json(
        &app,
        Method::POST,
        "/v1/projects/off_proj/design/inspect",
        Some(json!({})),
    )
    .await;
    assert_eq!(insp_off, StatusCode::SERVICE_UNAVAILABLE);

    let (st_down, body_down) = send_json(
        &app,
        Method::GET,
        "/v1/projects/down_proj/design/status",
        None,
    )
    .await;
    assert_eq!(st_down, StatusCode::OK);
    assert_eq!(body_down["state"], "unreachable");
    assert_eq!(body_down["op_files_count"], 1);
}

#[tokio::test]
async fn design_live_http_discovery_inspect_apply_screenshot_evidence_and_export() {
    let mock_addr = spawn_mock_openpencil_server().await.expect("mock server");
    let tmp = tempdir().expect("tempdir");
    let packs_root = tmp.path().join("packs");

    let port_file = tmp.path().join(".op-mcp-port");
    std::fs::write(
        &port_file,
        json!({
            "port": mock_addr.port(),
            "token": MOCK_TOKEN,
            "pid": 4242,
            "timestamp": 1_700_000_000_000_u64
        })
        .to_string(),
    )
    .expect("port file");

    let design_yaml = format!(
        "version: 1\nenabled: true\nprovider: openpencil\nworkspace_roots:\n  - design\nmcp_url: auto\nport_file: \"{}\"\nread_only: false\ntimeout_ms: 5000\n",
        port_file.display().to_string().replace('\\', "/")
    );
    let pack_dir = write_pack(&packs_root, "live_proj", Some(&design_yaml)).expect("live pack");

    let state = build_app_state(
        &packs_root,
        &tmp.path().join("trimtab.db"),
        &tmp.path().join("work"),
    )
    .expect("state");
    let actor = ActorContext::agent("test-agent", "sess-live");
    let task = state
        .engine
        .create_task(
            &actor,
            CreateTaskCmd {
                project_id: "live_proj".to_string(),
                title: "Maquette écran accueil".to_string(),
                description: "Valider le rendu OpenPencil".to_string(),
                profile: RigourProfile::Standard,
                domains: vec!["ui".to_string()],
                parent_task_id: None,
                git_branch: None,
                base_commit: None,
                next_action: None,
            },
        )
        .expect("task");

    let app = router(state.clone());

    // 1. Status (auto-découverte .op-mcp-port + ping + initialize)
    let (st, status_body) = send_json(
        &app,
        Method::GET,
        "/v1/projects/live_proj/design/status",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status_body["state"], "live");
    assert_eq!(status_body["transport"], "live_http");
    assert_eq!(status_body["version"], "0.9.1");
    assert_eq!(status_body["op_files_count"], 1);

    // 2. List files
    let (st, files_body) = send_json(
        &app,
        Method::GET,
        "/v1/projects/live_proj/design/files?include_fig=true",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let files = files_body["files"].as_array().expect("files array");
    assert_eq!(files.len(), 2);

    // 3. Inspect
    let (st, insp_body) = send_json(
        &app,
        Method::POST,
        "/v1/projects/live_proj/design/inspect",
        Some(json!({ "file_path": "ui/home.op", "include_variables": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(insp_body["transport"], "live_http");
    assert_eq!(insp_body["data"]["tool"], "read_nodes");

    // 4. Apply (batch_design + finalize_design + record_evidence)
    let (st, apply_body) = send_json(
        &app,
        Method::POST,
        "/v1/projects/live_proj/design/apply",
        Some(json!({
            "file_path": "ui/home.op",
            "operations": "card=I(document, {\"type\":\"frame\",\"name\":\"Card\"})",
            "finalize": true,
            "task_id": task.id
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(apply_body["result"]["batch"]["wrote"], true);
    assert_eq!(apply_body["result"]["finalize"]["complete"], true);
    assert_eq!(apply_body["evidence"]["kind"], "diff");

    // 5. Screenshot + écriture PNG confinée + record_evidence SQLite
    let (st, shot_body) = send_json(
        &app,
        Method::POST,
        "/v1/projects/live_proj/design/screenshot",
        Some(json!({
            "file_path": "ui/home.op",
            "node_id": "root",
            "output_path": "exports/home.png",
            "task_id": task.id,
            "gate_id": "revue_visuelle"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(shot_body["mime_type"], "image/png");
    assert_eq!(shot_body["size_bytes"], MINIMAL_PNG_BYTES.len());
    assert!(pack_dir.join("design/exports/home.png").is_file());
    assert_eq!(shot_body["evidence"]["gate_id"], "revue_visuelle");
    assert_eq!(shot_body["evidence"]["kind"], "probe");

    // Vérifie dans le journal d'audit SQLite que les preuves ont bien été enregistrées via ProtocolEngine
    let audit = state
        .engine
        .list_audit_events("live_proj", Some(&task.id), 30)
        .expect("audit events");
    assert!(audit
        .iter()
        .any(|e| e.entity_id == task.id && e.action == "evidence_recorded"));

    // 6. Lint + Export code avec écriture disque confinée
    let (st, lint_body) = send_json(
        &app,
        Method::POST,
        "/v1/projects/live_proj/design/lint",
        Some(json!({ "file_path": "ui/home.op" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(lint_body["result"]["score"], 100);

    let (st, exp_body) = send_json(
        &app,
        Method::POST,
        "/v1/projects/live_proj/design/export-code",
        Some(json!({
            "file_path": "ui/home.op",
            "framework": "react-tailwind",
            "output_dir": "generated/card",
            "task_id": task.id
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(pack_dir.join("design/generated/card/Card.tsx").is_file());
    assert!(pack_dir
        .join("design/generated/card/styles/globals.css")
        .is_file());
    assert_eq!(exp_body["written_files"].as_array().map(Vec::len), Some(2));
}

#[tokio::test]
async fn design_headless_fallback_and_figma_import_work_with_portable_stubs() {
    std::env::set_var("TRIMTAB_ALLOW_CUSTOM_DESIGN_BINARY", "1");
    let tmp = tempdir().expect("tempdir");
    let packs_root = tmp.path().join("packs");
    let desktop_stub = create_portable_headless_stub(tmp.path()).expect("headless stub");
    let cli_stub = create_portable_cli_stub(tmp.path()).expect("cli stub");

    let design_yaml = format!(
        "version: 1\nenabled: true\nprovider: openpencil\nworkspace_roots:\n  - design\nmcp_url: \"http://127.0.0.1:1/mcp\"\ndesktop_binary: \"{}\"\ncli_binary: \"{}\"\nread_only: false\ntimeout_ms: 5000\n",
        desktop_stub.display().to_string().replace('\\', "/"),
        cli_stub.display().to_string().replace('\\', "/")
    );
    let pack_dir = write_pack(&packs_root, "headless_proj", Some(&design_yaml)).expect("pack");

    let state = build_app_state(
        &packs_root,
        &tmp.path().join("trimtab.db"),
        &tmp.path().join("work"),
    )
    .expect("state");
    let app = router(state);

    let (st, status_body) = send_json(
        &app,
        Method::GET,
        "/v1/projects/headless_proj/design/status",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status_body["state"], "headless");
    assert_eq!(status_body["transport"], "headless_stdio");

    let (st, insp_body) = send_json(
        &app,
        Method::POST,
        "/v1/projects/headless_proj/design/inspect",
        Some(json!({ "file_path": "ui/home.op" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(insp_body["transport"], "headless_stdio");
    assert_eq!(insp_body["data"]["headless"], true);

    let (st, fig_body) = send_json(
        &app,
        Method::POST,
        "/v1/projects/headless_proj/design/import-figma",
        Some(json!({
            "fig_path": "mockup.fig",
            "output_path": "imported/mockup.op"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(fig_body["transport"], "cli");
    assert_eq!(fig_body["result"]["ok"], true);
    assert!(pack_dir.join("design/imported/mockup.op").is_file());
}

#[tokio::test]
async fn design_security_enforces_read_only_path_traversal_policy_auth_and_timeout() {
    let mock_addr = spawn_mock_openpencil_server().await.expect("mock server");
    let tmp = tempdir().expect("tempdir");
    let packs_root = tmp.path().join("packs");

    let port_file = tmp.path().join(".op-mcp-port");
    std::fs::write(
        &port_file,
        json!({ "port": mock_addr.port(), "token": MOCK_TOKEN }).to_string(),
    )
    .expect("port file");

    // 1. Projet read_only: true (défaut sécurisé) + timeout court (300 ms)
    let ro_yaml = format!(
        "version: 1\nenabled: true\nprovider: openpencil\nworkspace_roots:\n  - design\nmcp_url: \"http://127.0.0.1:{}/mcp\"\nport_file: \"{}\"\nread_only: true\ntimeout_ms: 300\n",
        mock_addr.port(),
        port_file.display().to_string().replace('\\', "/")
    );
    let _ro_dir = write_pack(&packs_root, "sec_ro", Some(&ro_yaml)).expect("ro pack");

    // 2. Projet sans jeton valide -> doit retourner 502 design_auth_failed sur tools/call
    let bad_auth_yaml = format!(
        "version: 1\nenabled: true\nprovider: openpencil\nworkspace_roots:\n  - design\nmcp_url: \"http://127.0.0.1:{}/mcp\"\nread_only: true\ntimeout_ms: 2000\n",
        mock_addr.port()
    );
    write_pack(&packs_root, "bad_auth", Some(&bad_auth_yaml)).expect("bad auth pack");

    let state = build_app_state(
        &packs_root,
        &tmp.path().join("trimtab.db"),
        &tmp.path().join("work"),
    )
    .expect("state");
    let app = router(state);

    // Blocage read_only sur apply, import-figma, screenshot avec output_path, export avec output_dir, raw mutatif
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/projects/sec_ro/design/apply",
        Some(json!({ "operations": "I(document, {})" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/projects/sec_ro/design/import-figma",
        Some(json!({ "fig_path": "mockup.fig" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/projects/sec_ro/design/screenshot",
        Some(json!({ "node_id": "root", "output_path": "exports/blocked.png" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/projects/sec_ro/design/raw",
        Some(json!({ "tool": "insert_node", "arguments": {} })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Denylist toujours bloquée (openpencil/shutdown, debug_*)
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/projects/sec_ro/design/raw",
        Some(json!({ "tool": "openpencil/shutdown", "arguments": {} })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Lecture autorisée en mode read_only
    let (st, raw_ok) = send_json(
        &app,
        Method::POST,
        "/v1/projects/sec_ro/design/raw",
        Some(json!({ "tool": "get_guidelines", "arguments": { "category": "guide" } })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(raw_ok["result"]["topic"], "dashboard");

    // Path traversal bloqué (../)
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/projects/sec_ro/design/inspect",
        Some(json!({ "file_path": "../pack.yaml" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Timeout strict respecté (300 ms vs 1200 ms)
    let (st, timeout_body) = send_json(
        &app,
        Method::POST,
        "/v1/projects/sec_ro/design/raw",
        Some(json!({ "tool": "get_slow_probe", "arguments": {} })),
    )
    .await;
    assert_eq!(st, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(timeout_body["error"], "design_timeout");

    // Authentification X-OpenPencil-Token manquante -> 502 design_auth_failed
    let (st, auth_body) = send_json(
        &app,
        Method::POST,
        "/v1/projects/bad_auth/design/inspect",
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);
    assert_eq!(auth_body["error"], "design_auth_failed");
}

#[tokio::test]
async fn design_mcp_http_facade_exposes_9_curated_tools_openapi_and_ui_block() {
    let mock_addr = spawn_mock_openpencil_server().await.expect("mock server");
    let tmp = tempdir().expect("tempdir");
    let packs_root = tmp.path().join("packs");
    let port_file = tmp.path().join(".op-mcp-port");
    std::fs::write(
        &port_file,
        json!({ "port": mock_addr.port(), "token": MOCK_TOKEN }).to_string(),
    )
    .expect("port file");

    let yaml = format!(
        "version: 1\nenabled: true\nprovider: openpencil\nworkspace_roots:\n  - design\nmcp_url: auto\nport_file: \"{}\"\nread_only: true\n",
        port_file.display().to_string().replace('\\', "/")
    );
    write_pack(&packs_root, "mcp_proj", Some(&yaml)).expect("pack");

    let state = build_app_state(
        &packs_root,
        &tmp.path().join("trimtab.db"),
        &tmp.path().join("work"),
    )
    .expect("state");
    let actor = ActorContext::agent("mcp-agent", "sess-mcp");
    let task = state
        .engine
        .create_task(
            &actor,
            CreateTaskCmd {
                project_id: "mcp_proj".to_string(),
                title: "Revue visuelle MCP".to_string(),
                description: String::new(),
                profile: RigourProfile::Leger,
                domains: vec!["ui".to_string()],
                parent_task_id: None,
                git_branch: None,
                base_commit: None,
                next_action: None,
            },
        )
        .expect("task");

    let app = router(state.clone());

    // 1. MCP tools/list contient exactement la façade curatée de 9 outils design_*
    let (st, list_resp) = send_json(
        &app,
        Method::POST,
        "/mcp",
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tools = list_resp["result"]["tools"].as_array().expect("tools");
    let design_tools: Vec<&str> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .filter(|n| n.starts_with("design_"))
        .collect();
    assert_eq!(
        design_tools,
        vec![
            "design_status",
            "design_list_files",
            "design_inspect",
            "design_screenshot",
            "design_apply",
            "design_lint",
            "design_export_code",
            "design_import_figma",
            "design_call_raw"
        ]
    );

    // 2. MCP tools/call sur design_screenshot avec task_id -> preuve auto
    let (st, call_resp) = send_json(
        &app,
        Method::POST,
        "/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "design_screenshot",
                "arguments": {
                    "project_id": "mcp_proj",
                    "file_path": "ui/home.op",
                    "node_id": "root",
                    "task_id": task.id,
                    "session_id": "sess-mcp"
                }
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(call_resp["result"]["isError"], false);
    let payload_text = call_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    let payload: Value = serde_json::from_str(payload_text).expect("json");
    assert_eq!(payload["evidence"]["status"], "passed");
    assert_eq!(payload["evidence"]["kind"], "probe");
    assert!(payload["evidence"]["gate_id"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));

    // 3. MCP tools/call sur design_apply en read_only -> isError: true
    let (st, ro_resp) = send_json(
        &app,
        Method::POST,
        "/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "design_apply",
                "arguments": {
                    "project_id": "mcp_proj",
                    "operations": "I(document, {})"
                }
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ro_resp["result"]["isError"], true);

    // 4. OpenAPI & Micro-UI légère
    let (st, oa) = send_json(&app, Method::GET, "/openapi.json", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(oa["paths"]
        .get("/v1/projects/{project_id}/design/status")
        .is_some());
    assert!(oa["paths"]
        .get("/v1/projects/{project_id}/design/screenshot")
        .is_some());

    let ui_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("ui");
    assert_eq!(ui_resp.status(), StatusCode::OK);
    let html = String::from_utf8(
        ui_resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    assert!(html.contains("dashDesignPanel"));
}

#[tokio::test]
async fn design_screenshot_without_node_id_resolves_first_top_level_node_and_rejects_empty_op() {
    let mock_addr = spawn_mock_openpencil_server().await.expect("mock server");
    let tmp = tempdir().expect("tempdir");
    let packs_root = tmp.path().join("packs");

    let port_file = tmp.path().join(".op-mcp-port");
    std::fs::write(
        &port_file,
        json!({
            "port": mock_addr.port(),
            "token": MOCK_TOKEN,
            "pid": 4243,
            "timestamp": 1_700_000_000_000_u64
        })
        .to_string(),
    )
    .expect("port file");

    let design_yaml = format!(
        "version: 1\nenabled: true\nprovider: openpencil\nworkspace_roots:\n  - design\nmcp_url: auto\nport_file: \"{}\"\nread_only: true\ntimeout_ms: 5000\n",
        port_file.display().to_string().replace('\\', "/")
    );
    let pack_dir = write_pack(&packs_root, "shot_auto", Some(&design_yaml)).expect("pack");
    let design_root = pack_dir.join("design");
    std::fs::create_dir_all(design_root.join("ui")).expect("mkdir ui");

    // Fichier .op dont le nœud de premier niveau ne s'appelle PAS "root" mais "card" (trimtab-I-0006)
    std::fs::write(
        design_root.join("ui/card.op"),
        r#"{
          "version": "1.0.0",
          "children": [
            { "id": "card", "type": "frame", "name": "Carte", "children": [] },
            { "id": "footer", "type": "frame", "name": "Pied", "children": [] }
          ]
        }"#,
    )
    .expect("write card.op");

    // Fichier .op sans aucun nœud de premier niveau
    std::fs::write(
        design_root.join("ui/empty.op"),
        r#"{ "version": "1.0.0", "children": [] }"#,
    )
    .expect("write empty.op");

    let state = build_app_state(
        &packs_root,
        &tmp.path().join("trimtab.db"),
        &tmp.path().join("work"),
    )
    .expect("state");
    let app = router(state);

    // 1. API HTTP sans node_id -> vise automatiquement "card"
    let (st, shot_body) = send_json(
        &app,
        Method::POST,
        "/v1/projects/shot_auto/design/screenshot",
        Some(json!({ "file_path": "ui/card.op" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "body={shot_body}");
    assert_eq!(shot_body["node_id"], "card");
    assert!(shot_body["size_bytes"].as_u64().unwrap_or(0) > 0);

    // 2. MCP tools/call sans node_id -> vise aussi "card"
    let (st, mcp_resp) = send_json(
        &app,
        Method::POST,
        "/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "design_screenshot",
                "arguments": {
                    "project_id": "shot_auto",
                    "file_path": "ui/card.op"
                }
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mcp_resp["result"]["isError"], false, "mcp={mcp_resp}");
    let payload: Value = serde_json::from_str(
        mcp_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(payload["node_id"], "card");

    // 3. Fichier .op vide sans node_id -> erreur 400 claire (pas d'erreur base64 obscure)
    let (st, err_body) = send_json(
        &app,
        Method::POST,
        "/v1/projects/shot_auto/design/screenshot",
        Some(json!({ "file_path": "ui/empty.op" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "err={err_body}");
    let msg = err_body["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("premier niveau") && msg.contains("node_id"),
        "message inattendu : {msg}"
    );
}
