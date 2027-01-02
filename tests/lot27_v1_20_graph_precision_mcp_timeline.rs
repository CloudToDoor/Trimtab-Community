//! Tests d'intégration Lot 3 D029 (`v1.20.0`) :
//! - Résolution AST à 5 paliers de confiance (`exact`, `same_file`, `imported`, `unique_name`, `ambiguous`)
//!   avec zéro faux appelants sur les noms génériques ambigus (`new`) ;
//! - Persistance des ponts inter-dépôts (`code_cross_edges`) et traversée dans `graph_impact` / `graph_blast_radius` ;
//! - 4 nouveaux outils MCP lecture seule (`graph_blast_radius`, `graph_semantic_drift`, `graph_bridges`,
//!   `knowledge_timeline` → 52 outils MCP) compatibles OIDC `viewer` ;
//! - Routes HTTP `/graph/bridges`, `/knowledge/timeline`, `/tasks/{id}/symbol-links` (refusé `403` pour `viewer`)
//!   et frise chronologique `KnowledgeTimeline` avec `bundle_sha256` déterministe.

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
use trimtab::domain::ActorContext;
use trimtab::pack::PackRegistry;
use trimtab::security::OidcConfig;
use trimtab::storage::Database;

fn write_demo_pack(packs_dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = packs_dir.join("demo");
    let vault_dir = dir.join("vault");
    std::fs::create_dir_all(&vault_dir)?;
    let default_proto = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs/default/protocols.yaml");
    let default_rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs/default/rules.yaml");
    std::fs::copy(default_proto, dir.join("protocols.yaml"))?;
    std::fs::copy(default_rules, dir.join("rules.yaml"))?;
    std::fs::write(
        dir.join("pack.yaml"),
        "version: 1\nid: demo-lot3\nproject_id: demo\nname: Demo Lot 3\nvaults:\n  - id: principal\n    name: Vault Principal\n    path: \"vault\"\n    role: decisions\nfiles:\n  protocols: protocols.yaml\n  rules: rules.yaml\n  inference: inference.yaml\n",
    )?;
    std::fs::write(
        dir.join("inference.yaml"),
        "version: 1\ninference:\n  code_embeddings:\n    preset: off\n    protocol: off\n  docs_embeddings:\n    preset: off\n    protocol: off\n",
    )?;
    Ok(vault_dir)
}

fn build_app(
    db_path: &Path,
    packs_dir: &Path,
    work_dir: &Path,
) -> Result<(AppState, Router), Box<dyn std::error::Error>> {
    let db = Database::open(db_path)?;
    let packs = Arc::new(PackRegistry::load_from_path(packs_dir)?);
    db.sync_projects(&packs)?;
    let cfg = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path: db_path.to_path_buf(),
        packs_dir: packs_dir.to_path_buf(),
        work_dir: work_dir.to_path_buf(),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let state = AppState::new(cfg, db, packs)?;
    let app = router(state.clone());
    Ok((state, app))
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    role: &str,
    body: Option<Value>,
) -> Result<(StatusCode, Value), Box<dyn std::error::Error>> {
    let req_builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-trimtab-role", role)
        .header("x-trimtab-actor", format!("{role}-test"))
        .header("x-trimtab-session", "sess-lot3")
        .header("content-type", "application/json");
    let req = match body {
        Some(v) => req_builder.body(Body::from(v.to_string()))?,
        None => req_builder.body(Body::empty())?,
    };
    let resp = app.clone().oneshot(req).await?;
    let status = resp.status();
    let bytes = resp.into_body().collect().await?.to_bytes();
    let val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    Ok((status, val))
}

async fn mcp_call(
    app: &Router,
    role: &str,
    method: &str,
    params: Value,
) -> Result<Value, Box<dyn std::error::Error>> {
    let (status, val) = send_json(
        app,
        Method::POST,
        "/mcp",
        role,
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params
        })),
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "MCP HTTP status={status}, body={val}"
    );
    Ok(val)
}

#[tokio::test]
async fn ast_edge_confidence_5_tiers_and_ambiguous_zero_false_callers(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let packs_dir = tmp.path().join("packs");
    let db_path = tmp.path().join("trimtab.db");
    let work_dir = tmp.path().join("work");
    let repo_dir = tmp.path().join("repo-precision");
    std::fs::create_dir_all(repo_dir.join("src"))?;
    let _vault_dir = write_demo_pack(&packs_dir)?;

    std::fs::write(
        repo_dir.join("src/alpha.rs"),
        r#"pub struct Alpha;
impl Alpha {
    pub fn new() -> Self {
        Self
    }
}
pub fn unique_billing_calc(x: u32) -> u32 {
    x + 1
}
pub fn imported_helper(x: u32) -> u32 {
    x * 2
}
"#,
    )?;
    std::fs::write(
        repo_dir.join("src/beta.rs"),
        r#"pub struct Beta;
impl Beta {
    pub fn new() -> Self {
        Self
    }
}
"#,
    )?;
    std::fs::write(
        repo_dir.join("src/gamma.rs"),
        r#"pub struct Gamma;
impl Gamma {
    pub fn new() -> Self {
        Self
    }
}
"#,
    )?;
    std::fs::write(
        repo_dir.join("src/caller.rs"),
        r#"use crate::alpha::imported_helper;

fn local_same_file_step() -> u32 {
    10
}

pub fn orchestrate_invoice() -> u32 {
    let a = local_same_file_step();
    let b = imported_helper(a);
    let c = unique_billing_calc(b);
    let _ambiguous = new();
    a + b + c
}
"#,
    )?;

    let (state, _app) = build_app(&db_path, &packs_dir, &work_dir)?;
    let actor = ActorContext::agent("test-agent", "sess-ast");
    let report = state.codegraph.reindex_directory(
        &actor,
        "demo",
        "repo-precision",
        &repo_dir,
        Some("HEAD".to_string()),
    )?;
    assert!(report.symbols_indexed >= 8);

    // Inspecte directement les niveaux de confiance en base SQLite.
    let conn = rusqlite::Connection::open(&db_path)?;
    let mut stmt = conn.prepare(
        "SELECT dst_target, dst_symbol_id, confidence
         FROM code_edges
         WHERE project_id = 'demo' AND repo_id = 'repo-precision'
           AND dst_target IN ('local_same_file_step', 'imported_helper', 'unique_billing_calc', 'new')",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<i64>>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    let mut edges = Vec::new();
    for row in rows {
        edges.push(row?);
    }

    let conf_of = |name: &str| -> Option<(Option<i64>, String)> {
        edges
            .iter()
            .find(|(dst, _, _)| dst == name)
            .map(|(_, id, c)| (*id, c.clone()))
    };

    let (local_id, local_conf) =
        conf_of("local_same_file_step").ok_or("arête local_same_file_step attendue")?;
    assert!(local_id.is_some());
    assert_eq!(local_conf, "same_file");

    let (imp_id, imp_conf) = conf_of("imported_helper").ok_or("arête imported_helper attendue")?;
    assert!(imp_id.is_some());
    assert_eq!(imp_conf, "imported");

    let (uniq_id, uniq_conf) =
        conf_of("unique_billing_calc").ok_or("arête unique_billing_calc attendue")?;
    assert!(uniq_id.is_some());
    assert_eq!(uniq_conf, "unique_name");

    let (new_id, new_conf) = conf_of("new").ok_or("arête new attendue")?;
    assert!(
        new_id.is_none(),
        "une cible générique multi-définitions `new()` ne doit pas être liée aveuglément"
    );
    assert_eq!(new_conf, "ambiguous");

    // `callers` ne doit remonter AUCUN faux appelant depuis l'arête `ambiguous` de `new()`.
    let new_callers = state.codegraph.callers("demo", "new", 20)?;
    assert!(
        new_callers.iter().all(|r| r
            .symbol
            .as_ref()
            .is_none_or(|s| s.name != "orchestrate_invoice")),
        "faux appelant remonté malgré confidence=ambiguous : {new_callers:?}"
    );

    // En revanche `local_same_file_step` et `imported_helper` remontent `orchestrate_invoice` avec leur confiance.
    let local_callers = state
        .codegraph
        .callers("demo", "local_same_file_step", 20)?;
    assert!(
        local_callers.iter().any(|r| {
            r.symbol
                .as_ref()
                .is_some_and(|s| s.name == "orchestrate_invoice")
                && r.confidence.as_deref() == Some("same_file")
        }),
        "appelant same_file attendu : {local_callers:?}"
    );

    let imp_callers = state.codegraph.callers("demo", "imported_helper", 20)?;
    assert!(
        imp_callers.iter().any(|r| {
            r.symbol
                .as_ref()
                .is_some_and(|s| s.name == "orchestrate_invoice")
                && r.confidence.as_deref() == Some("imported")
        }),
        "appelant imported attendu : {imp_callers:?}"
    );

    Ok(())
}

#[tokio::test]
async fn cross_repo_bridges_persisted_and_traversed_by_impact_and_blast_radius(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let packs_dir = tmp.path().join("packs");
    let db_path = tmp.path().join("trimtab.db");
    let work_dir = tmp.path().join("work");
    let repo_core = tmp.path().join("repo-core");
    let repo_api = tmp.path().join("repo-api");
    std::fs::create_dir_all(repo_core.join("src"))?;
    std::fs::create_dir_all(repo_api.join("src"))?;
    let _vault_dir = write_demo_pack(&packs_dir)?;

    std::fs::write(
        repo_core.join("Cargo.toml"),
        "[package]\nname = \"core-ledger\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    std::fs::write(
        repo_core.join("src/lib.rs"),
        r#"pub fn compute_ledger_digest(seed: u64) -> u64 {
    seed ^ 0xA5A5_5A5A
}
"#,
    )?;

    std::fs::write(
        repo_api.join("Cargo.toml"),
        "[package]\nname = \"api-gateway\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore-ledger = { path = \"../repo-core\" }\n",
    )?;
    std::fs::write(
        repo_api.join("src/main.rs"),
        r#"use core_ledger::compute_ledger_digest;

pub fn handle_audit_endpoint() -> u64 {
    compute_ledger_digest(42)
}
"#,
    )?;

    let (state, app) = build_app(&db_path, &packs_dir, &work_dir)?;
    let actor = ActorContext::agent("test-agent", "sess-bridges");
    state.codegraph.reindex_directory(
        &actor,
        "demo",
        "core-ledger",
        &repo_core,
        Some("HEAD".to_string()),
    )?;
    state.codegraph.reindex_directory(
        &actor,
        "demo",
        "api-gateway",
        &repo_api,
        Some("HEAD".to_string()),
    )?;

    // Vérifie la persistance dans `code_cross_edges`.
    let conn = rusqlite::Connection::open(&db_path)?;
    let persisted_count: i64 = conn.query_row(
        "SELECT COUNT(1) FROM code_cross_edges WHERE project_id = 'demo'",
        [],
        |r| r.get(0),
    )?;
    assert!(
        persisted_count >= 1,
        "code_cross_edges doit persister au moins un pont inter-dépôts"
    );

    // Endpoint HTTP `/graph/bridges` accessible en lecture par `viewer`.
    let (st_http, bridges_http) = send_json(
        &app,
        Method::GET,
        "/v1/projects/demo/graph/bridges?limit=50",
        "viewer",
        None,
    )
    .await?;
    assert_eq!(st_http, StatusCode::OK, "{bridges_http}");
    assert!(
        bridges_http["total_cross_edges"].as_u64().unwrap_or(0) >= 1,
        "bridges_http={bridges_http}"
    );

    // `graph_blast_radius` traverse les ponts persistés depuis `core-ledger` vers `api-gateway`.
    let (st_br, blast) = send_json(
        &app,
        Method::GET,
        "/v1/projects/demo/graph/blast-radius?target=compute_ledger_digest&depth=2&limit=50",
        "viewer",
        None,
    )
    .await?;
    assert_eq!(st_br, StatusCode::OK, "{blast}");
    let upstream = blast["upstream"].as_array().ok_or("upstream array")?;
    assert!(
        upstream.iter().any(|n| {
            n["symbol"]["repo_id"] == "api-gateway"
                && n["symbol"]["name"] == "handle_audit_endpoint"
        }),
        "blast_radius doit traverser le pont inter-dépôts vers api-gateway : {blast}"
    );

    // `graph_impact` traverse aussi le pont inter-dépôts via `callers`.
    let impact = state
        .codegraph
        .impact("demo", "compute_ledger_digest", 2, 50)?;
    assert!(
        impact
            .impacted_symbols
            .iter()
            .any(|n| n.repo_id == "api-gateway" && n.name == "handle_audit_endpoint"),
        "graph_impact doit traverser le pont inter-dépôts : {impact:?}"
    );

    Ok(())
}

#[tokio::test]
async fn four_new_mcp_tools_readonly_viewer_and_knowledge_timeline(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let packs_dir = tmp.path().join("packs");
    let db_path = tmp.path().join("trimtab.db");
    let work_dir = tmp.path().join("work");
    let repo_dir = tmp.path().join("repo-main");
    std::fs::create_dir_all(repo_dir.join("src"))?;
    let vault_dir = write_demo_pack(&packs_dir)?;

    std::fs::create_dir_all(vault_dir.join("04-Decisions"))?;
    std::fs::write(
        vault_dir.join("04-Decisions/D029-v1-ancien.md"),
        r#"---
type: decision
status: superseded
updated: 2026-11-10
superseded_by: D029
---
# D029 — Ancienne stratégie retrieval uniquement vectorielle

Cette approche a été remplacée par la fusion hybride FTS5 + RRF.
"#,
    )?;
    std::fs::write(
        vault_dir.join("04-Decisions/D029-v2-actuel.md"),
        r#"---
type: decision
status: active
updated: 2027-01-02
---
# D029 — Stratégie Hybrid Search FTS5 + RRF et Trimtab-Library

Décision active : partager `trimtab-retrieval` entre Trimtab-Community et Trimtab-Enterprise.
"#,
    )?;

    std::fs::write(
        repo_dir.join("src/retrieval.rs"),
        r#"/// Point d'entrée D029 pour la fusion hybride.
pub fn run_d029_hybrid_search() -> usize {
    52
}
"#,
    )?;

    let (state, app) = build_app(&db_path, &packs_dir, &work_dir)?;
    let actor = ActorContext::agent("agent-lot3", "sess-lot3");
    state.codegraph.reindex_directory(
        &actor,
        "demo",
        "repo-main",
        &repo_dir,
        Some("HEAD".to_string()),
    )?;

    // Crée une tâche, la revendique, enregistre une preuve, et crée un lien tâche <-> symbole.
    let (st_t, created) = send_json(
        &app,
        Method::POST,
        "/v1/projects/demo/tasks",
        "agent",
        Some(json!({
            "title": "Implémenter D029 hybrid search et timeline",
            "profile": "leger"
        })),
    )
    .await?;
    assert_eq!(st_t, StatusCode::CREATED, "{created}");
    let task_id = created["id"].as_str().ok_or("task_id")?.to_string();

    let (st_claim, claim_body) = send_json(
        &app,
        Method::POST,
        &format!("/v1/projects/demo/tasks/{task_id}/claim"),
        "agent",
        Some(json!({ "expected_version": 1, "session_id": "sess-lot3" })),
    )
    .await?;
    assert_eq!(st_claim, StatusCode::OK, "{claim_body}");

    let (st_ev, ev_body) = send_json(
        &app,
        Method::POST,
        &format!("/v1/projects/demo/tasks/{task_id}/evidences"),
        "agent",
        Some(json!({
            "gate_id": "tests_unitaires",
            "kind": "test",
            "status": "passed",
            "summary": "Tests D029 verts"
        })),
    )
    .await?;
    assert_eq!(st_ev, StatusCode::CREATED, "{ev_body}");

    // `viewer` doit être refusé en 403 sur POST /tasks/{id}/symbol-links.
    let (st_viewer_link, _) = send_json(
        &app,
        Method::POST,
        &format!("/v1/projects/demo/tasks/{task_id}/symbol-links"),
        "viewer",
        Some(json!({
            "symbol_qname": "src/retrieval.rs::run_d029_hybrid_search",
            "repo_id": "repo-main",
            "link_kind": "implements"
        })),
    )
    .await?;
    assert_eq!(st_viewer_link, StatusCode::FORBIDDEN);

    // `agent` peut lier le symbole à la tâche.
    let (st_link, linked) = send_json(
        &app,
        Method::POST,
        &format!("/v1/projects/demo/tasks/{task_id}/symbol-links"),
        "agent",
        Some(json!({
            "symbol_qname": "src/retrieval.rs::run_d029_hybrid_search",
            "repo_id": "repo-main",
            "commit_sha": "abc1234",
            "link_kind": "implements"
        })),
    )
    .await?;
    assert_eq!(st_link, StatusCode::OK, "{linked}");
    assert_eq!(linked["task_id"], task_id);

    // Catalogue MCP : 53 outils pour `agent`, dont les 4 nouveaux outils annotés `readOnlyHint: true`.
    let agent_list = mcp_call(&app, "agent", "tools/list", json!({})).await?;
    let agent_tools = agent_list["result"]["tools"]
        .as_array()
        .ok_or("agent tools array")?;
    assert_eq!(agent_tools.len(), 53);

    let new_tools = [
        "graph_blast_radius",
        "graph_semantic_drift",
        "graph_bridges",
        "knowledge_timeline",
    ];
    for name in new_tools {
        let entry = agent_tools
            .iter()
            .find(|t| t["name"] == name)
            .ok_or_else(|| format!("outil MCP manquant : {name}"))?;
        assert_eq!(
            entry["annotations"]["readOnlyHint"],
            Value::Bool(true),
            "{name} doit être readOnlyHint=true"
        );
    }

    // `viewer` voit et peut exécuter les 4 nouveaux outils MCP.
    let viewer_list = mcp_call(&app, "viewer", "tools/list", json!({})).await?;
    let viewer_names: Vec<&str> = viewer_list["result"]["tools"]
        .as_array()
        .ok_or("viewer tools array")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for name in new_tools {
        assert!(viewer_names.contains(&name), "viewer doit accéder à {name}");
    }

    for (tool_name, args) in [
        (
            "graph_blast_radius",
            json!({ "project_id": "demo", "target": "run_d029_hybrid_search", "depth": 2 }),
        ),
        ("graph_semantic_drift", json!({ "project_id": "demo" })),
        (
            "graph_bridges",
            json!({ "project_id": "demo", "limit": 20 }),
        ),
        (
            "knowledge_timeline",
            json!({ "project_id": "demo", "query": "D029", "limit": 20 }),
        ),
    ] {
        let res = mcp_call(
            &app,
            "viewer",
            "tools/call",
            json!({ "name": tool_name, "arguments": args }),
        )
        .await?;
        assert!(
            res.get("error").is_none(),
            "erreur MCP viewer sur {tool_name} : {res}"
        );
        assert_ne!(
            res["result"]["isError"],
            Value::Bool(true),
            "isError=true pour viewer sur {tool_name} : {res}"
        );
    }

    // Vérification approfondie de `knowledge_timeline` via HTTP (et déterminisme du `bundle_sha256`).
    let (st_tl1, tl1) = send_json(
        &app,
        Method::GET,
        "/v1/projects/demo/knowledge/timeline?q=D029&limit=20",
        "viewer",
        None,
    )
    .await?;
    assert_eq!(st_tl1, StatusCode::OK, "{tl1}");
    let (st_tl2, tl2) = send_json(
        &app,
        Method::GET,
        "/v1/projects/demo/knowledge/timeline?q=D029&limit=20",
        "viewer",
        None,
    )
    .await?;
    assert_eq!(st_tl2, StatusCode::OK);

    let hash1 = tl1["bundle_sha256"].as_str().ok_or("bundle_sha256")?;
    let hash2 = tl2["bundle_sha256"].as_str().ok_or("bundle_sha256 2")?;
    assert_eq!(hash1.len(), 64);
    assert!(hash1.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(hash1, hash2, "bundle_sha256 doit être déterministe");

    let summary = tl1["current_authority_summary"]
        .as_str()
        .ok_or("current_authority_summary")?;
    assert!(
        summary.contains("D029-v2-actuel.md"),
        "l'autorité courante doit pointer la décision active : {summary}"
    );

    let steps = tl1["steps"].as_array().ok_or("steps")?;
    let categories: Vec<&str> = steps
        .iter()
        .filter_map(|e| e["category"].as_str())
        .collect();
    assert!(
        categories.contains(&"decision") || categories.contains(&"vault"),
        "étape Vault/decision absente : {categories:?}"
    );
    assert!(
        categories.contains(&"task"),
        "étape task absente : {categories:?}"
    );
    assert!(
        steps.iter().any(|s| {
            s["citations"]
                .as_array()
                .is_some_and(|cits| cits.iter().any(|c| c["source_kind"] == "task_evidence"))
        }),
        "citation task_evidence absente : {steps:?}"
    );
    assert!(
        categories.contains(&"code_symbol")
            || steps.iter().any(|s| {
                s["citations"]
                    .as_array()
                    .is_some_and(|cits| cits.iter().any(|c| c["source_kind"] == "code_symbol"))
            }),
        "citation code_symbol absente : {steps:?}"
    );
    assert!(
        steps
            .iter()
            .any(|s| s["superseded_by"].as_str().is_some()
                || s["authoritative"] == Value::Bool(false)),
        "l'historique doit conserver l'étape superseded pour tracer l'évolution : {steps:?}"
    );

    // Vérifie qu'OpenAPI 3.1 déclare les 3 nouvelles routes.
    let (st_oa, oa) = send_json(&app, Method::GET, "/openapi.json", "viewer", None).await?;
    assert_eq!(st_oa, StatusCode::OK);
    let paths = oa["paths"].as_object().ok_or("openapi paths")?;
    for expected_path in [
        "/v1/projects/{project_id}/graph/bridges",
        "/v1/projects/{project_id}/knowledge/timeline",
        "/v1/projects/{project_id}/tasks/{task_id}/symbol-links",
    ] {
        assert!(
            paths.contains_key(expected_path),
            "route absente d'OpenAPI : {expected_path}"
        );
    }

    Ok(())
}

/// Régression R-0006 (issue #30) : indexation complète d'un dépôt Rust de 150 fichiers /
/// ~750+ symboles avec imports croisés et homonymes (`new`, `run`) — la résolution d'arêtes
/// 5 paliers en mémoire hors verrou SQLite doit rester largement sous 15 s (au lieu de 25+ min
/// avec la sous-requête corrélée SQLite) tout en laissant `health_check()` instantané.
#[tokio::test]
async fn edge_resolution_scales_linearly_on_150_rust_files_regression_r0006(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let packs_dir = tmp.path().join("packs");
    let db_path = tmp.path().join("trimtab.db");
    let work_dir = tmp.path().join("work");
    let repo_dir = tmp.path().join("big_rust_repo");
    std::fs::create_dir_all(repo_dir.join("src"))?;
    let _vault_dir = write_demo_pack(&packs_dir)?;

    for idx in 0..150_usize {
        let prev = if idx == 0 { 149 } else { idx - 1 };
        let src = format!(
            "use crate::mod_{prev}::helper_{prev};\n\
             use crate::mod_{prev}::Service_{prev};\n\
             pub struct Service_{idx};\n\
             impl Service_{idx} {{\n\
                 pub fn new() -> Self {{ Self }}\n\
                 pub fn run(&self) {{ helper_{prev}(); local_step_{idx}(); }}\n\
             }}\n\
             pub fn helper_{idx}() {{ local_step_{idx}(); }}\n\
             fn local_step_{idx}() {{ let _ = new(); }}\n\
             pub fn unique_entry_{idx}() {{ helper_{idx}(); helper_{prev}(); }}\n"
        );
        std::fs::write(repo_dir.join(format!("src/mod_{idx}.rs")), src)?;
    }
    // Fichier appelant sans `new()` ni `run()` locaux : doit marquer ces appels `ambiguous`.
    std::fs::write(
        repo_dir.join("src/caller_multi.rs"),
        "pub fn dispatch_all() { let _ = new(); run(); }\n",
    )?;

    let (state, _app) = build_app(&db_path, &packs_dir, &work_dir)?;
    let actor = ActorContext::agent("bench-r0006", "sess-r0006");

    let started = std::time::Instant::now();
    let report = state.codegraph.reindex_directory(
        &actor,
        "demo",
        "big-rust",
        &repo_dir,
        Some("r0006-sha".to_string()),
    )?;
    let elapsed = started.elapsed();

    assert_eq!(report.files_indexed, 151);
    assert!(
        report.symbols_indexed >= 700,
        "symboles attendus >= 700, obtenu {}",
        report.symbols_indexed
    );
    assert!(
        elapsed < std::time::Duration::from_secs(15),
        "régression perf R-0006 : résolution 150 fichiers trop lente ({elapsed:?})"
    );
    state.db.health_check()?;

    let conn = rusqlite::Connection::open(&db_path)?;
    let mut stmt = conn.prepare(
        "SELECT confidence, COUNT(1)
         FROM code_edges
         WHERE project_id = 'demo' AND repo_id = 'big-rust'
         GROUP BY confidence",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    let mut by_conf = std::collections::BTreeMap::new();
    for row in rows {
        let (conf, count) = row?;
        by_conf.insert(conf, count);
    }
    assert!(
        by_conf.get("same_file").copied().unwrap_or(0) > 0,
        "arêtes same_file attendues : {by_conf:?}"
    );
    assert!(
        by_conf.get("imported").copied().unwrap_or(0)
            + by_conf.get("unique_name").copied().unwrap_or(0)
            > 0,
        "arêtes imported/unique_name attendues : {by_conf:?}"
    );
    assert!(
        by_conf.get("ambiguous").copied().unwrap_or(0) > 0,
        "arêtes ambiguous (new/run) attendues : {by_conf:?}"
    );

    Ok(())
}
