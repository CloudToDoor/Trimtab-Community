//! Lot 16 (v1.8.0) : OpenPencil headless embarqué dans l'image.
//!
//! - Bascule `mcp_url: auto` -> headless quand le fichier de découverte est absent (cas conteneur),
//!   visible dans `design_status` et `/healthz` avec la version détectée.
//! - Essai réel avec le binaire `openpencil-desktop` (sauté proprement s'il est absent du PATH,
//!   exécuté dans l'image Docker et par `TRIMTAB_TEST_OPENPENCIL=1`).
//! - Erreur `porte inconnue` listant les portes valides du protocole.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::tempdir;
use tower::ServiceExt;

use trimtab::api::{router, AppState};
use trimtab::config::AppConfig;
use trimtab::domain::{
    ActorContext, CreateTaskCmd, EvidenceKind, EvidenceSource, EvidenceStatus, ProtocolEngine,
    RecordEvidenceCmd, RigourProfile,
};
use trimtab::pack::PackRegistry;
use trimtab::security::OidcConfig;
use trimtab::storage::Database;

/// Document `.op` d'essai minimal (une carte, un titre, une barre).
const SAMPLE_OP: &str = r##"{
  "version": "1.0.0",
  "children": [
    {
      "type": "frame",
      "id": "card",
      "name": "Carte d'essai",
      "width": 320,
      "height": 120,
      "layout": "vertical",
      "gap": 8,
      "padding": [16, 16, 16, 16],
      "fill": [{ "type": "solid", "color": "#FFFFFF" }],
      "children": [
        { "type": "text", "id": "title", "content": "Trimtab", "fontSize": 20, "fill": [{ "type": "solid", "color": "#111827" }] },
        { "type": "rectangle", "id": "bar", "width": 288, "height": 8, "cornerRadius": 4, "fill": [{ "type": "solid", "color": "#2563EB" }] }
      ]
    }
  ]
}"##;

fn write_pack(
    packs_root: &Path,
    project_id: &str,
    design_yaml: &str,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = packs_root.join(project_id);
    std::fs::create_dir_all(dir.join("design/ui"))?;
    std::fs::write(dir.join("design/ui/carte.op"), SAMPLE_OP)?;
    std::fs::write(
        dir.join("pack.yaml"),
        format!(
            "version: 1\nid: {project_id}-v1\nproject_id: {project_id}\nname: \"Projet {project_id}\"\nfiles:\n  protocols: protocols.yaml\n  rules: rules.yaml\n  design: design.yaml\n"
        ),
    )?;
    std::fs::write(
        dir.join("protocols.yaml"),
        include_str!("../packs/default/protocols.yaml"),
    )?;
    std::fs::write(
        dir.join("rules.yaml"),
        include_str!("../packs/default/rules.yaml"),
    )?;
    std::fs::write(dir.join("design.yaml"), design_yaml)?;
    Ok(dir)
}

fn build_app_state(root: &Path) -> Result<(AppState, ProtocolEngine), Box<dyn std::error::Error>> {
    let packs_root = root.join("packs");
    let db_path = root.join("trimtab.db");
    let packs = Arc::new(PackRegistry::load_from_path(&packs_root)?);
    let db = Database::open(&db_path)?;
    db.sync_projects(&packs)?;
    let cfg = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path,
        packs_dir: packs_root,
        work_dir: root.join("work"),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let state = AppState::new(cfg, db, packs)?;
    let protocol = state.engine.clone();
    Ok((state, protocol))
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let builder = Request::builder().method(method).uri(uri);
    let req = match body {
        Some(v) => builder
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))
            .expect("req"),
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
    let parsed = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).to_string() }));
    (status, parsed)
}

#[cfg(unix)]
fn create_headless_stub(dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("stub-openpencil-desktop.sh");
    let script = r#"#!/bin/sh
[ "$1" = "--mcp" ] && [ -n "$2" ] || exit 2
while IFS= read -r line; do
  case "$line" in
    *'"id":1'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"openpencil-mcp","version":"0.9.1-stub"}}}\n'
      ;;
    *'"id":2'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"{\"count\":0,\"issues\":[]}"}]}}\n'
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
fn create_headless_stub(dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let path = dir.join("stub-openpencil-desktop.cmd");
    let script = "@echo off\r\n\
echo {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2024-11-05\",\"serverInfo\":{\"name\":\"openpencil-mcp\",\"version\":\"0.9.1-stub\"}}}\r\n\
echo {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"{\\\"count\\\":0,\\\"issues\\\":[]}\"}]}}\r\n";
    std::fs::write(&path, script)?;
    Ok(path)
}

/// Bascule `auto` -> headless sans fichier de découverte : `design_status`, `/healthz` et `design_lint`.
#[tokio::test]
async fn auto_mode_without_port_file_runs_headless_with_clear_status_and_version() {
    std::env::set_var("TRIMTAB_ALLOW_CUSTOM_DESIGN_BINARY", "1");
    let tmp = tempdir().expect("tempdir");
    let stub = create_headless_stub(tmp.path()).expect("stub");
    let missing_port_file = tmp.path().join("pas-de-gui").join(".op-mcp-port");
    let design_yaml = format!(
        "version: 1\nenabled: true\nprovider: openpencil\nworkspace_roots:\n  - design\nmcp_url: auto\nport_file: \"{}\"\ndesktop_binary: \"{}\"\nread_only: true\ntimeout_ms: 5000\n",
        missing_port_file.display().to_string().replace('\\', "/"),
        stub.display().to_string().replace('\\', "/"),
    );
    write_pack(&tmp.path().join("packs"), "conteneur", &design_yaml).expect("pack");
    let (state, _) = build_app_state(tmp.path()).expect("state");
    let app = router(state);

    let (st, status) = send_json(
        &app,
        Method::GET,
        "/v1/projects/conteneur/design/status",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{status}");
    assert_eq!(status["state"], "headless");
    assert_eq!(status["transport"], "headless_stdio");
    assert_eq!(status["version"], "0.9.1-stub");
    assert!(status.get("endpoint").is_none(), "aucun point Live attendu");
    let detail = status["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("fichier de découverte"), "{detail}");
    assert!(detail.contains("headless"), "{detail}");

    // `/healthz` : mode réel et version lue depuis le cache (sans lancer de processus).
    let (st, hz) = send_json(&app, Method::GET, "/healthz", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hz["design"]["enabled_projects"], 1);
    let project = hz["design"]["projects"]
        .as_array()
        .and_then(|p| p.iter().find(|x| x["project_id"] == "conteneur"))
        .cloned()
        .expect("projet dans healthz");
    assert_eq!(project["state"], "headless");
    assert_eq!(project["version"], "0.9.1-stub");

    // Appel d'outil : aucune tentative Live, repli headless direct et sans erreur.
    let (st, lint) = send_json(
        &app,
        Method::POST,
        "/v1/projects/conteneur/design/lint",
        Some(json!({ "file_path": "ui/carte.op" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{lint}");
    assert_eq!(lint["transport"], "headless_stdio");
    assert_eq!(lint["result"]["count"], 0);
}

/// Essai réel : `openpencil-desktop --mcp <fichier.op>` (image Docker ou poste équipé).
#[tokio::test]
async fn real_openpencil_headless_lists_inspects_and_lints_sample_file() {
    let forced = std::env::var("TRIMTAB_TEST_OPENPENCIL").is_ok_and(|v| v == "1");
    let available = std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|d| d.join("openpencil-desktop").is_file())
    });
    if !available {
        assert!(
            !forced,
            "TRIMTAB_TEST_OPENPENCIL=1 mais openpencil-desktop absent du PATH"
        );
        eprintln!("saut : openpencil-desktop absent du PATH");
        return;
    }

    let tmp = tempdir().expect("tempdir");
    let design_yaml = format!(
        "version: 1\nenabled: true\nprovider: openpencil\nworkspace_roots:\n  - design\nmcp_url: auto\nport_file: \"{}\"\nread_only: true\ntimeout_ms: 30000\n",
        tmp.path()
            .join("absent/.op-mcp-port")
            .display()
            .to_string()
            .replace('\\', "/"),
    );
    write_pack(&tmp.path().join("packs"), "reel", &design_yaml).expect("pack");
    let (state, _) = build_app_state(tmp.path()).expect("state");
    let app = router(state);

    let (st, status) = send_json(&app, Method::GET, "/v1/projects/reel/design/status", None).await;
    assert_eq!(st, StatusCode::OK, "{status}");
    assert_eq!(status["state"], "headless");
    assert!(
        status["version"].as_str().is_some_and(|v| !v.is_empty()),
        "version OpenPencil détectée : {status}"
    );

    let (st, files) = send_json(&app, Method::GET, "/v1/projects/reel/design/files", None).await;
    assert_eq!(st, StatusCode::OK, "{files}");
    let listed = files["files"].as_array().cloned().unwrap_or_default();
    assert!(
        listed
            .iter()
            .any(|f| f["relative_path"].as_str() == Some("ui/carte.op")),
        "{files}"
    );

    let (st, inspect) = send_json(
        &app,
        Method::POST,
        "/v1/projects/reel/design/inspect",
        Some(json!({ "file_path": "ui/carte.op" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{inspect}");
    assert_eq!(inspect["transport"], "headless_stdio");
    assert!(inspect.to_string().contains("card"), "{inspect}");

    let (st, nodes) = send_json(
        &app,
        Method::POST,
        "/v1/projects/reel/design/inspect",
        Some(json!({ "file_path": "ui/carte.op", "node_ids": ["card"] })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{nodes}");
    assert!(nodes.to_string().contains("Carte d'essai"), "{nodes}");

    let (st, lint) = send_json(
        &app,
        Method::POST,
        "/v1/projects/reel/design/lint",
        Some(json!({ "file_path": "ui/carte.op" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{lint}");
    assert_eq!(lint["transport"], "headless_stdio");
    assert!(lint["result"]["count"].is_number(), "{lint}");

    // Rendu GL logiciel (Mesa llvmpipe) : exigé seulement quand l'essai est forcé (image Docker).
    if forced {
        let (st, shot) = send_json(
            &app,
            Method::POST,
            "/v1/projects/reel/design/screenshot",
            Some(json!({ "file_path": "ui/carte.op", "node_id": "card" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{shot}");
        assert_eq!(shot["mime_type"], "image/png");
        assert!(
            shot["size_bytes"].as_u64().is_some_and(|n| n > 100),
            "{shot}"
        );
    }
}

/// `record_evidence` sur une porte inconnue : l'erreur liste les portes valides du protocole.
#[test]
fn unknown_gate_error_lists_valid_gates() {
    let tmp = tempdir().expect("tempdir");
    write_pack(
        &tmp.path().join("packs"),
        "portes",
        "version: 1\nenabled: false\n",
    )
    .expect("pack");
    let (_, protocol) = build_app_state(tmp.path()).expect("state");
    let actor = ActorContext::agent("agent-test", "session-test");
    let task = protocol
        .create_task(
            &actor,
            CreateTaskCmd {
                project_id: "portes".to_string(),
                title: "Essai porte inconnue".to_string(),
                description: String::new(),
                profile: RigourProfile::Standard,
                domains: Vec::new(),
                parent_task_id: None,
                git_branch: None,
                base_commit: None,
                next_action: None,
            },
        )
        .expect("tâche");
    let err = protocol
        .record_evidence(
            &actor,
            RecordEvidenceCmd {
                project_id: "portes".to_string(),
                task_id: task.id,
                gate_id: "releve_direct".to_string(),
                kind: EvidenceKind::Probe,
                status: EvidenceStatus::Passed,
                summary: "essai".to_string(),
                payload_json: "{}".to_string(),
                source: EvidenceSource::Api,
            },
        )
        .expect_err("porte inconnue");
    let msg = err.to_string();
    assert!(msg.contains("'releve_direct'"), "{msg}");
    assert!(msg.contains("portes valides : "), "{msg}");
    assert!(msg.contains("tests_unitaires"), "{msg}");
}
