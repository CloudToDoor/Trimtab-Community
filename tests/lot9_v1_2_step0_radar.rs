//! Tests d'intégration V1.2 — « Step 0 Néophyte, Pont Obsidian & Veille Technologique »
//! Couvre les 5 lots :
//! 1. Multi-vaults Obsidian (`vaults:` + rétrocompatibilité `vault_dir:`), `memory/index-vault`, API & MCP `vault_list` / `vault_read` + anti-traversal.
//! 2. Template open-source `templates/project-vault/` & `trimtab init --vault <dir>`.
//! 3. Gestion de projets UI (`/data/packs` fusionné sans écrasement silencieux avec `/config/packs:ro`, validation live, création/édition protégées `human`, bootstrap 1 clic).
//! 4. Catalogue de Ressources (`resources.yaml`) & Agent Tech Radar (`advisory_only: true`, scan GitHub/GitLab mocké, anti-doublon, synthèse structurée, tri humain + export MD).
//! 5. Parité Graphe de code (auto-sync Qdrant sur `graph/reindex`, filtres `repo_id`/`language`/`path_prefix`, `graph_semantic_search` API & MCP).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{Method, Request, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tower::ServiceExt;

use trimtab::api::{router, AppState};
use trimtab::cli::init::{run_init, InitArgs};
use trimtab::config::AppConfig;
use trimtab::domain::ActorContext;
use trimtab::pack::{LoadedPack, PackRegistry, PackSource};
use trimtab::radar::{RadarEngine, RadarFindingStatus, RadarScanOptions};
use trimtab::security::OidcConfig;
use trimtab::storage::Database;

async fn json_body(resp: axum::response::Response) -> Value {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("parse json")
}

async fn call_mcp(app: &Router, role: &str, tool: &str, args: Value) -> Value {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("content-type", "application/json")
        .header("x-trimtab-actor", "tester")
        .header("x-trimtab-role", role)
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": tool,
                    "arguments": args
                }
            })
            .to_string(),
        ))
        .expect("mcp req");
    let resp = app.clone().oneshot(req).await.expect("mcp resp");
    assert_eq!(resp.status(), StatusCode::OK);
    json_body(resp).await
}

// ============================================================================
// LOT 1 : Multi-vaults Obsidian + vault_list / vault_read (API & MCP) + sécurité
// ============================================================================

#[tokio::test]
async fn lot1_multi_vaults_list_read_and_anti_traversal() {
    let tmp = tempdir().expect("tempdir");
    let packs_dir = tmp.path().join("config-packs");
    let proj_dir = packs_dir.join("multi");
    std::fs::create_dir_all(proj_dir.join("v-docs/01-Guide")).expect("mkdir v1");
    std::fs::create_dir_all(proj_dir.join("v-docs/90-Archives")).expect("mkdir arch");
    std::fs::create_dir_all(proj_dir.join("v-adr/decisions")).expect("mkdir v2");

    std::fs::write(
        proj_dir.join("v-docs/01-Guide/Intro.md"),
        "# Introduction Trimtab\nContenu public du vault docs.\n",
    )
    .expect("w1");
    std::fs::write(
        proj_dir.join("v-docs/90-Archives/old.md"),
        "# Obsolète\nNe doit jamais apparaître dans vault_list.\n",
    )
    .expect("w arch");
    std::fs::write(
        proj_dir.join("v-adr/decisions/ADR-001.md"),
        "# ADR-001 Architecture\nChoix validé.\n",
    )
    .expect("w2");
    std::fs::write(tmp.path().join("secret.md"), "# Secret hors vault\n").expect("w secret");

    std::fs::write(
        proj_dir.join("pack.yaml"),
        r#"version: 1
id: multi-v1
project_id: multi
name: "Projet Multi-Vaults"
vaults:
  - id: docs
    name: "Documentation"
    path: "v-docs"
    role: docs
  - id: adr
    name: "Décisions ADR"
    path: "v-adr"
    role: adr
"#,
    )
    .expect("write pack");

    let db = Database::open(&tmp.path().join("data/trimtab.db")).expect("db");
    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir).expect("load"));
    db.sync_projects(&packs).expect("sync");

    let pack = packs.get("multi").expect("multi pack");
    assert_eq!(pack.vaults.len(), 2);
    assert!(pack.vault_dir.is_some()); // rétrocompatibilité assurée

    let config = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path: tmp.path().join("data/trimtab.db"),
        packs_dir,
        work_dir: tmp.path().join("work"),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let app = router(AppState::new(config, db, packs).expect("state"));

    // 1. API vault/list sans filtre -> 2 notes (archives exclues)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/projects/multi/vault/list")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    assert_eq!(body["vaults"].as_array().map(Vec::len), Some(2));
    assert_eq!(body["total_notes"], 2);

    // 2. Filtre MCP vault_list par vault_id et prefix
    let mcp_list = call_mcp(
        &app,
        "agent",
        "vault_list",
        json!({ "project_id": "multi", "vault_id": "adr", "prefix": "decisions" }),
    )
    .await;
    assert_eq!(mcp_list["result"]["isError"], false);
    let list_payload: Value = serde_json::from_str(
        mcp_list["result"]["content"][0]["text"]
            .as_str()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(list_payload["notes"].as_array().map(Vec::len), Some(1));
    assert_eq!(list_payload["notes"][0]["path"], "decisions/ADR-001.md");

    // 3. MCP vault_read nominal
    let mcp_read = call_mcp(
        &app,
        "agent",
        "vault_read",
        json!({ "project_id": "multi", "vault_id": "docs", "path": "01-Guide/Intro.md" }),
    )
    .await;
    assert_eq!(mcp_read["result"]["isError"], false);
    let read_payload: Value = serde_json::from_str(
        mcp_read["result"]["content"][0]["text"]
            .as_str()
            .expect("txt"),
    )
    .expect("json");
    assert!(read_payload["content"]
        .as_str()
        .expect("content")
        .contains("Introduction Trimtab"));

    // 4. Anti-path-traversal strict (API -> 400, MCP -> isError: true)
    let trav_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/projects/multi/vault/read?vault_id=docs&path=../../secret.md")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(trav_resp.status(), StatusCode::BAD_REQUEST);

    let mcp_trav = call_mcp(
        &app,
        "agent",
        "vault_read",
        json!({ "project_id": "multi", "vault_id": "docs", "path": "../pack.yaml" }),
    )
    .await;
    assert_eq!(mcp_trav["result"]["isError"], true);
}

// ============================================================================
// LOT 2 : Template open-source Vault Projet + `trimtab init --vault <dir>`
// ============================================================================

#[test]
fn lot2_init_with_vault_instantiates_complete_obsidian_vault_and_valid_pack() {
    let tmp = tempdir().expect("tempdir");
    let vault_dir = tmp.path().join("mon-vault-obsidian");

    let report = run_init(&InitArgs {
        project: "neophyte-app".to_string(),
        name: Some("Application Néophyte".to_string()),
        dir: tmp.path().to_path_buf(),
        vault: Some(vault_dir.clone()),
        with_oidc: false,
        with_openbao: false,
        force: false,
        json: false,
        ..InitArgs::default()
    })
    .expect("run_init --vault");

    assert_eq!(report.project_id, "neophyte-app");
    assert!(report.vault_dir.is_some());

    // Vérifie toute l'arborescence Obsidian attendue
    for rel in [
        "00-Accueil.md",
        "01-Plan-et-Securite/00-Gouvernance-et-Regles.md",
        "02-Depots/00-Depots.md",
        "03-Vaults/00-Vaults.md",
        "04-Ressources/00-Catalogue.md",
        "05-Radar-Veille/00-Veille-Tech.md",
        "pack/pack.yaml",
        "pack/protocols.yaml",
        "pack/rules.yaml",
        "pack/repos.yaml",
        "pack/resources.yaml",
        "pack/inference.yaml",
    ] {
        assert!(
            vault_dir.join(rel).is_file(),
            "fichier template manquant : {rel}"
        );
    }

    let accueil = std::fs::read_to_string(vault_dir.join("00-Accueil.md")).expect("read accueil");
    assert!(accueil.contains("Application Néophyte"));
    assert!(accueil.contains("neophyte-app"));
    assert!(!accueil.contains("{{PROJECT_"));

    // Le pack instancié dans le vault doit charger et valider intégralement sans erreur
    let loaded = LoadedPack::load_from_dir(&vault_dir.join("pack")).expect("load vault pack");
    assert_eq!(loaded.project_id, "neophyte-app");
    assert_eq!(loaded.vaults.len(), 1);
    assert!(loaded.protocol.is_some());
    assert!(loaded.rules.is_some());
    assert!(!loaded.resources.resources.is_empty());
}

// ============================================================================
// LOT 3 : Gestion de projets UI (`/data/packs` + fusion sans écrasement silencieux)
// ============================================================================

#[tokio::test]
async fn lot3_ui_projects_data_packs_merge_validation_and_human_only_guard() {
    let tmp = tempdir().expect("tempdir");
    let config_packs = tmp.path().join("config-packs");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(config_packs.join("readonly-proj")).expect("mkdir ro");
    std::fs::write(
        config_packs.join("readonly-proj/pack.yaml"),
        "version: 1\nid: ro-v1\nproject_id: readonly-proj\nname: \"Pack Lecture Seule\"\n",
    )
    .expect("write ro");

    // Simule un conflit préexistant sur disque dans /data/packs pour tester le non-écrasement silencieux
    let data_packs = data_dir.join("packs");
    std::fs::create_dir_all(data_packs.join("readonly-proj")).expect("mkdir conflict");
    std::fs::write(
        data_packs.join("readonly-proj/pack.yaml"),
        "version: 1\nid: hijacked\nproject_id: readonly-proj\nname: \"Tentative Écrasement\"\n",
    )
    .expect("write conflict");

    let merged = PackRegistry::load_merged(&config_packs, Some(&data_packs)).expect("load_merged");
    assert_eq!(merged.merge_conflicts.len(), 1);
    let ro = merged.get("readonly-proj").expect("ro exists");
    assert_eq!(ro.source, PackSource::ConfigRo);
    assert_eq!(ro.manifest.name, "Pack Lecture Seule");

    let db = Database::open(&data_dir.join("trimtab.db")).expect("db");
    let packs_arc = Arc::new(merged);
    db.sync_projects(&packs_arc).expect("sync");

    let config = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path: data_dir.join("trimtab.db"),
        packs_dir: config_packs,
        work_dir: tmp.path().join("work"),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let app = router(AppState::new(config, db, packs_arc).expect("state"));

    let draft_payload = json!({
        "project_id": "ui-neophyte",
        "name": "Projet Créé en UI",
        "description": "Gouvernance guidée sans YAML manuel",
        "protocol_preset": "strict",
        "vaults": [{ "id": "principal", "name": "Vault", "path": "/vault", "role": "docs" }],
        "repos": [],
        "resources": [{
            "id": "qdrant",
            "name": "Qdrant",
            "url": "https://github.com/qdrant/qdrant",
            "provider": "github",
            "category": "vector",
            "tags": ["rust"],
            "status": "adopte",
            "why": "Vector DB légère"
        }],
        "inference": {
            "code_embeddings": { "preset": "off" },
            "docs_embeddings_inherit": true,
            "advisor": { "preset": "off" }
        }
    });

    // 1. Un rôle `agent` est refusé (403 Forbidden, D010)
    let forbidden = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/admin/projects")
                .header("content-type", "application/json")
                .header("x-trimtab-role", "agent")
                .body(Body::from(draft_payload.to_string()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // 2. Validation live (human)
    let val_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/admin/projects/validate")
                .header("content-type", "application/json")
                .header("x-trimtab-role", "human")
                .body(Body::from(draft_payload.to_string()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(val_resp.status(), StatusCode::OK);
    let val_json = json_body(val_resp).await;
    assert_eq!(val_json["valid"], true);

    // 3. Création dans /data/packs + rechargement à chaud (human)
    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/admin/projects")
                .header("content-type", "application/json")
                .header("x-trimtab-role", "human")
                .body(Body::from(draft_payload.to_string()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    assert!(data_packs.join("ui-neophyte/pack.yaml").is_file());
    assert!(data_packs.join("ui-neophyte/resources.yaml").is_file());

    // 4. Tentative de PUT sur le pack /config/packs:ro -> 409 Conflict (aucun écrasement silencieux)
    let put_ro = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/v1/admin/projects/readonly-proj")
                .header("content-type", "application/json")
                .header("x-trimtab-role", "human")
                .body(Body::from(draft_payload.to_string()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(put_ro.status(), StatusCode::CONFLICT);

    // 5. PUT sur le pack `data_rw` -> 200 OK
    let mut updated = draft_payload.clone();
    updated["name"] = json!("Projet Édité en UI");
    let put_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/v1/admin/projects/ui-neophyte")
                .header("content-type", "application/json")
                .header("x-trimtab-role", "human")
                .body(Body::from(updated.to_string()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(put_ok.status(), StatusCode::OK);

    // 6. Kit bootstrap 1 clic expose AGENTS.md, CLAUDE.md et snippet MCP
    let boot_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/admin/bootstrap?project_id=ui-neophyte&api_url=http://127.0.0.1:7420")
                .header("x-trimtab-role", "human")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(boot_resp.status(), StatusCode::OK);
    let boot = json_body(boot_resp).await;
    assert!(boot["agents_md"]
        .as_str()
        .expect("a")
        .contains("ui-neophyte"));
    assert!(boot["claude_md"]
        .as_str()
        .expect("c")
        .contains("vault_read"));
    assert!(boot["mcp_config_json"]
        .as_str()
        .expect("m")
        .contains("http://127.0.0.1:7420/mcp"));
}

// ============================================================================
// LOT 4 : Catalogue Ressources & Agent de Veille Technologique (Tech Radar)
// ============================================================================

async fn spawn_mock_radar_apis() -> SocketAddr {
    let app = Router::new()
        .route(
            "/github/repos/{owner}/{repo}/releases/latest",
            get(|AxumPath((owner, repo)): AxumPath<(String, String)>| async move {
                Json(json!({
                    "tag_name": "v2.4.0",
                    "html_url": format!("https://github.com/{owner}/{repo}/releases/tag/v2.4.0"),
                    "published_at": "2026-12-01T10:00:00Z",
                    "body": "<!-- gabarit -->\n### Nouveautés\n\n- **Optimisation** mémoire ([#12](https://example.org/pull/12))\n- support `hybride`."
                }))
            }),
        )
        .route(
            "/github/search/repositories",
            get(|| async {
                Json(json!({
                    "items": [
                        {
                            "full_name": "indie-org/tiny-vector-rs",
                            "html_url": "https://github.com/indie-org/tiny-vector-rs",
                            "description": "Index vectoriel Rust ultra-léger pour matériel contraint",
                            "stargazers_count": 320,
                            "archived": false,
                            "fork": false,
                            "language": "Rust",
                            "topics": ["rust", "vector"],
                            "pushed_at": "2026-12-05T12:00:00Z"
                        },
                        {
                            "full_name": "qdrant/qdrant",
                            "html_url": "https://github.com/qdrant/qdrant",
                            "description": "Déjà présent dans resources.yaml -> doit être filtré anti-doublon",
                            "stargazers_count": 400,
                            "archived": false,
                            "fork": false
                        },
                        {
                            "full_name": "mega-corp/giant-project",
                            "html_url": "https://github.com/mega-corp/giant-project",
                            "description": "Trop connu (> max_stars) -> doit être filtré",
                            "stargazers_count": 95000,
                            "archived": false,
                            "fork": false
                        }
                    ]
                }))
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

#[tokio::test]
async fn lot4_resources_catalog_and_radar_scan_triage_and_markdown_export() {
    let mock_addr = spawn_mock_radar_apis().await;
    let tmp = tempdir().expect("tempdir");
    let data_dir = tmp.path().join("data");
    let data_packs = data_dir.join("packs");
    let proj_dir = data_packs.join("radar-demo");
    std::fs::create_dir_all(proj_dir.join("vault")).expect("mkdir");
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("packs/default/protocols.yaml"),
        proj_dir.join("protocols.yaml"),
    )
    .expect("copy proto");
    std::fs::write(
        proj_dir.join("pack.yaml"),
        r#"version: 1
id: radar-demo-v1
project_id: radar-demo
name: "Démo Radar"
vaults:
  - id: principal
    name: "Vault Démo"
    path: "vault"
    role: docs
files:
  protocols: protocols.yaml
  resources: resources.yaml
"#,
    )
    .expect("pack");
    std::fs::write(
        proj_dir.join("resources.yaml"),
        r#"version: 1
categories:
  - id: vector-db
    name: "Bases vectorielles"
    watch_queries: ["vector rust lightweight"]
resources:
  - id: qdrant
    name: "Qdrant"
    url: "https://github.com/qdrant/qdrant"
    provider: github
    category: vector-db
    tags: [rust, embeddings]
    status: adopte
    why: "Base vectorielle socle."
"#,
    )
    .expect("resources");

    let empty_cfg = tmp.path().join("empty-cfg");
    std::fs::create_dir_all(&empty_cfg).expect("mkdir");
    let packs =
        Arc::new(PackRegistry::load_merged(&empty_cfg, Some(&data_packs)).expect("load_merged"));
    let db = Database::open(&data_dir.join("trimtab.db")).expect("db");
    db.sync_projects(&packs).expect("sync");

    let config = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path: data_dir.join("trimtab.db"),
        packs_dir: empty_cfg,
        work_dir: tmp.path().join("work"),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let mut state = AppState::new(config, db.clone(), packs).expect("state");
    // Injecte les URLs mockées locales sur le moteur Radar
    state.radar = RadarEngine::with_api_bases(
        db,
        state.packs.clone(),
        state.engine.clone(),
        format!("http://{mock_addr}/github"),
        format!("http://{mock_addr}/gitlab"),
    )
    .expect("radar mock");
    let app = router(state);

    // 1. Consultation MCP resources_list & resources_search par un agent
    let res_search = call_mcp(
        &app,
        "agent",
        "resources_search",
        json!({ "project_id": "radar-demo", "query": "embeddings" }),
    )
    .await;
    assert_eq!(res_search["result"]["isError"], false);
    let parsed_res: Value = serde_json::from_str(
        res_search["result"]["content"][0]["text"]
            .as_str()
            .expect("t"),
    )
    .expect("json");
    assert_eq!(parsed_res["resources"][0]["id"], "qdrant");

    // 2. Scan Tech Radar refusé à un agent (D010)
    let agent_scan = call_mcp(
        &app,
        "agent",
        "radar_scan",
        json!({ "project_id": "radar-demo" }),
    )
    .await;
    assert_eq!(agent_scan["result"]["isError"], true);

    // 3. Scan Tech Radar par un humain -> détecte la release v2.4.0 de Qdrant + tiny-vector-rs,
    //    et filtre le doublon qdrant + le mégaprojet 95k étoiles !
    let scan_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/projects/radar-demo/radar/scan")
                .header("content-type", "application/json")
                .header("x-trimtab-role", "human")
                .body(Body::from(
                    serde_json::to_string(&RadarScanOptions::default()).expect("ser"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(scan_resp.status(), StatusCode::OK);
    let scan = json_body(scan_resp).await;
    assert_eq!(scan["advisory_only"], true);
    assert_eq!(scan["resources_checked"], 1);
    assert_eq!(scan["findings_created"], 2);
    let findings = scan["findings"].as_array().expect("findings");
    let emerging = findings
        .iter()
        .find(|f| f["kind"] == "emerging_repo")
        .expect("emerging finding");
    assert_eq!(emerging["title"], "indie-org/tiny-vector-rs");
    let emerging_id = emerging["id"].as_str().expect("id").to_string();

    // Sans modèle, résumé et synthèse restent du texte courant : ni balisage Markdown des
    // notes de version, ni champs bruts.
    let release = findings
        .iter()
        .find(|f| f["kind"] == "release_update")
        .expect("release finding");
    assert_eq!(
        release["summary"],
        "Version v2.4.0 : Nouveautés : Optimisation mémoire (#12) · support hybride."
    );
    let synthesis = release["advisor_synthesis"].as_str().expect("synthesis");
    assert!(synthesis.starts_with("Nouvelle version v2.4.0 d'une brique du catalogue"));
    assert!(!synthesis.contains('|') && !synthesis.contains("n/a"));
    assert!(emerging["summary"]
        .as_str()
        .expect("summary")
        .starts_with("Dépôt émergent (320 étoiles, requête « "));

    // 4. Second scan identique -> 0 création, 2 doublons ignorés
    let scan2_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/projects/radar-demo/radar/scan")
                .header("content-type", "application/json")
                .header("x-trimtab-role", "human")
                .body(Body::from("{}"))
                .expect("req"),
        )
        .await
        .expect("resp");
    let scan2 = json_body(scan2_resp).await;
    assert_eq!(scan2["findings_created"], 0);
    assert_eq!(scan2["findings_skipped_duplicate"], 2);

    // 5. Export Markdown vers `05-Radar-Veille/`
    let exp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/v1/projects/radar-demo/radar/findings/{emerging_id}/export-markdown"
                ))
                .header("content-type", "application/json")
                .header("x-trimtab-role", "human")
                .body(Body::from("{}"))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(exp_resp.status(), StatusCode::OK);
    let exp = json_body(exp_resp).await;
    assert_eq!(exp["written_to_vault"], true);
    assert!(proj_dir
        .join("vault")
        .join(exp["relative_path"].as_str().expect("rel"))
        .is_file());

    // 6. Promotion en ressource (persiste dans /data/packs/.../resources.yaml + recharge à chaud)
    let prom_res_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/v1/projects/radar-demo/radar/findings/{emerging_id}/promote-resource"
                ))
                .header("content-type", "application/json")
                .header("x-trimtab-role", "human")
                .body(Body::from("{}"))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(prom_res_resp.status(), StatusCode::OK);
    let prom_res = json_body(prom_res_resp).await;
    assert_eq!(prom_res["persisted_to_pack"], true);
    assert_eq!(
        prom_res["finding"]["status"],
        RadarFindingStatus::PromotedResource.as_str()
    );

    // Vérifie que `resources_list` reflète immédiatement la ressource promue
    let res_after = call_mcp(
        &app,
        "agent",
        "resources_list",
        json!({ "project_id": "radar-demo" }),
    )
    .await;
    let res_after_val: Value = serde_json::from_str(
        res_after["result"]["content"][0]["text"]
            .as_str()
            .expect("t"),
    )
    .expect("json");
    assert_eq!(res_after_val["resources"].as_array().map(Vec::len), Some(2));

    // 7. Promotion de l'autre fiche en tâche triage
    let release_id = findings
        .iter()
        .find(|f| f["kind"] == "release_update")
        .and_then(|f| f["id"].as_str())
        .expect("rel id");
    let prom_task_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/v1/projects/radar-demo/radar/findings/{release_id}/promote-task"
                ))
                .header("content-type", "application/json")
                .header("x-trimtab-role", "human")
                .body(Body::from(json!({ "profile": "leger" }).to_string()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(prom_task_resp.status(), StatusCode::OK);
    let prom_task = json_body(prom_task_resp).await;
    assert_eq!(prom_task["task"]["state"], "triage");
    assert_eq!(prom_task["finding"]["status"], "promoted_task");
}

// ============================================================================
// LOT 5 : Parité Graphe de code (auto-sync Qdrant sur reindex + filtres + semantic-search)
// ============================================================================

#[derive(Default)]
struct MockVectorDb {
    points: BTreeMap<String, Vec<Value>>,
    aliases: BTreeMap<String, String>,
    last_filter: Option<Value>,
}

async fn spawn_mock_embed_and_qdrant() -> (SocketAddr, SocketAddr, Arc<Mutex<MockVectorDb>>) {
    let emb_app = Router::new().route(
        "/v1/embeddings",
        post(|Json(body): Json<Value>| async move {
            let inputs = body
                .get("input")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let data: Vec<Value> = inputs
                .iter()
                .enumerate()
                .map(|(i, _)| json!({ "index": i, "embedding": [0.4f32, 0.3, 0.2, 0.1] }))
                .collect();
            Json(json!({ "data": data }))
        }),
    );
    let emb_listener = TcpListener::bind("127.0.0.1:0").await.expect("emb");
    let emb_addr = emb_listener.local_addr().expect("emb addr");
    tokio::spawn(async move {
        let _ = axum::serve(emb_listener, emb_app).await;
    });

    let store = Arc::new(Mutex::new(MockVectorDb::default()));
    let q_app = Router::new()
        .route("/collections/{name}", put(|| async { StatusCode::OK }))
        .route(
            "/collections/{name}/points",
            put(
                |State(st): State<Arc<Mutex<MockVectorDb>>>,
                 AxumPath(name): AxumPath<String>,
                 Json(body): Json<Value>| async move {
                    if let Ok(mut g) = st.lock() {
                        let e = g.points.entry(name).or_default();
                        if let Some(pts) = body.get("points").and_then(Value::as_array) {
                            e.extend(pts.iter().cloned());
                        }
                    }
                    StatusCode::OK
                },
            ),
        )
        .route(
            "/collections/aliases",
            post(
                |State(st): State<Arc<Mutex<MockVectorDb>>>, Json(body): Json<Value>| async move {
                    if let Ok(mut g) = st.lock() {
                        if let Some(acts) = body.get("actions").and_then(Value::as_array) {
                            for a in acts {
                                if let Some(c) = a.get("create_alias") {
                                    if let (Some(al), Some(col)) = (
                                        c.get("alias_name").and_then(Value::as_str),
                                        c.get("collection_name").and_then(Value::as_str),
                                    ) {
                                        g.aliases.insert(al.to_string(), col.to_string());
                                    }
                                }
                            }
                        }
                    }
                    StatusCode::OK
                },
            ),
        )
        .route(
            "/collections/{name}/points/search",
            post(
                |State(st): State<Arc<Mutex<MockVectorDb>>>,
                 AxumPath(name): AxumPath<String>,
                 Json(body): Json<Value>| async move {
                    let mut out = Vec::new();
                    if let Ok(mut g) = st.lock() {
                        g.last_filter = body.get("filter").cloned();
                        let target = g.aliases.get(&name).cloned().unwrap_or(name);
                        if let Some(pts) = g.points.get(&target) {
                            for p in pts {
                                out.push(json!({
                                    "id": p.get("id").cloned().unwrap_or(Value::Null),
                                    "score": 0.91,
                                    "payload": p.get("payload").cloned().unwrap_or(Value::Null)
                                }));
                            }
                        }
                    }
                    Json(json!({ "result": out }))
                },
            ),
        )
        .with_state(Arc::clone(&store));

    let q_listener = TcpListener::bind("127.0.0.1:0").await.expect("q");
    let q_addr = q_listener.local_addr().expect("q addr");
    tokio::spawn(async move {
        let _ = axum::serve(q_listener, q_app).await;
    });
    (emb_addr, q_addr, store)
}

fn init_local_git_repo(dir: &Path) {
    std::fs::create_dir_all(dir.join("src/auth")).expect("mkdir auth");
    std::fs::create_dir_all(dir.join("web/ui")).expect("mkdir web");
    std::fs::write(
        dir.join("src/auth/token.rs"),
        "/// Vérifie un jeton OIDC.\npub fn verify_oidc_token(tok: &str) -> bool { !tok.is_empty() }\n",
    )
    .expect("w rs");
    std::fs::write(
        dir.join("web/ui/login.ts"),
        "export function renderLoginButton(label: string): string { return label; }\n",
    )
    .expect("w ts");

    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "ci@example.org"][..],
        &["config", "user.name", "CI"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        let st = Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} a échoué");
    }
}

#[tokio::test]
async fn lot5_graph_reindex_auto_syncs_qdrant_and_supports_semantic_search_filters() {
    let (emb_addr, q_addr, q_store) = spawn_mock_embed_and_qdrant().await;
    let tmp = tempdir().expect("tempdir");
    let repo_dir = tmp.path().join("sample-repo");
    init_local_git_repo(&repo_dir);

    let packs_dir = tmp.path().join("packs");
    let proj_dir = packs_dir.join("cg-demo");
    std::fs::create_dir_all(&proj_dir).expect("mkdir");
    std::fs::write(
        proj_dir.join("pack.yaml"),
        "version: 1\nid: cg-v1\nproject_id: cg-demo\nname: CG\nfiles:\n  inference: inference.yaml\n",
    )
    .expect("pack");
    std::fs::write(
        proj_dir.join("inference.yaml"),
        format!(
            "version: 1\ninference:\n  code_embeddings:\n    preset: lmstudio\n    protocol: openai_compat\n    base_url: \"http://{emb_addr}/v1\"\n    model: \"embed-code\"\n    dimensions: 4\n"
        ),
    )
    .expect("inf");

    let db = Database::open(&tmp.path().join("data/trimtab.db")).expect("db");
    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir).expect("load"));
    db.sync_projects(&packs).expect("sync");

    let config = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path: tmp.path().join("data/trimtab.db"),
        packs_dir,
        work_dir: tmp.path().join("work"),
        qdrant_url: format!("http://{q_addr}"),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let app = router(AppState::new(config, db, packs).expect("state"));

    // 1. POST /graph/reindex indexe l'AST SQLite ET déclenche automatiquement la sync vectorielle Qdrant
    std::env::set_var("TRIMTAB_ALLOW_FILE_GIT_URL", "1");
    let clone_url = format!(
        "file:///{}",
        repo_dir
            .display()
            .to_string()
            .replace('\\', "/")
            .trim_start_matches('/')
    );
    let reindex_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/projects/cg-demo/graph/reindex")
                .header("content-type", "application/json")
                .header("x-trimtab-role", "human")
                .body(Body::from(
                    json!({ "repo_id": "core", "clone_url": clone_url, "wait": true }).to_string(),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(reindex_resp.status(), StatusCode::OK);
    let job = json_body(reindex_resp).await;
    let rep = &job["result"]["reports"][0];
    assert_eq!(rep["files_indexed"], 2, "{job}");
    assert!(
        rep["vector_sync"]["symbols_synced"].as_u64().unwrap_or(0) >= 2,
        "graph/reindex doit synchroniser les vecteurs Qdrant automatiquement : {rep}"
    );

    // 2. Filtre AST SQLite `language=rust&path_prefix=src/auth/`
    let ast_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/projects/cg-demo/graph/search?q=&repo_id=core&language=rust&path_prefix=src/auth/")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(ast_resp.status(), StatusCode::OK);
    let ast_json = json_body(ast_resp).await;
    let syms = ast_json["symbols"].as_array().expect("syms");
    assert!(!syms.is_empty());
    assert!(syms.iter().all(|s| s["language"] == "rust"
        && s["file_path"]
            .as_str()
            .unwrap_or("")
            .starts_with("src/auth/")));

    // 3. Recherche sémantique via API + MCP avec filtres `repo_id`, `language`, `path_prefix`
    let sem_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/projects/cg-demo/graph/semantic-search?q=authentification%20token&repo_id=core&language=rust&path_prefix=src/auth/")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(sem_resp.status(), StatusCode::OK);
    let sem = json_body(sem_resp).await;
    assert_eq!(sem["source"], "qdrant_semantic");
    let hits = sem["hits"].as_array().expect("hits");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["symbol"]["name"], "verify_oidc_token");

    // Vérifie que le filtre Qdrant transmis contenait bien `repo_id` et `language`
    let last_filter = q_store.lock().expect("lock").last_filter.clone();
    assert!(
        last_filter
            .as_ref()
            .and_then(|f| f.get("must"))
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.len() >= 3),
        "filtre Qdrant must attendu : {last_filter:?}"
    );

    // 4. Outil MCP `graph_semantic_search` sur le fichier TypeScript uniquement
    let mcp_sem = call_mcp(
        &app,
        "agent",
        "graph_semantic_search",
        json!({
            "project_id": "cg-demo",
            "query": "bouton connexion",
            "language": "typescript",
            "path_prefix": "web/ui/"
        }),
    )
    .await;
    assert_eq!(mcp_sem["result"]["isError"], false);
    let mcp_sem_val: Value =
        serde_json::from_str(mcp_sem["result"]["content"][0]["text"].as_str().expect("t"))
            .expect("json");
    assert_eq!(
        mcp_sem_val["hits"][0]["symbol"]["name"],
        "renderLoginButton"
    );

    // Vérification de la non-fuite de `ActorContext` (juste pour s'assurer de la compilation propre)
    let _ = ActorContext::human("check");
}
