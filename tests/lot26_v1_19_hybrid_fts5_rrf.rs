//! Tests d'intégration Lot 2 D029 (`v1.19.0`) :
//! - Chunker Markdown glissant sans perte sur longues sections (> 4 500 chars) avec citations `start_line..=end_line` ;
//! - Vrai Hybrid Search FTS5/BM25 + Qdrant → RRF (scénario exact `P-017` vs `P-071`) ;
//! - Pondération d'autorité documentaire (`04-Decisions/` > `07-Sujets/`) & filtrage `superseded_by` ;
//! - Recherche Vault FTS5 fonctionnelle même avec `docs_embeddings: off` ;
//! - Filtres structurés Niveau 6 sur `memory_search` (HTTP et MCP).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{Method, Request, StatusCode};
use axum::routing::{post, put};
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tower::ServiceExt;

use trimtab::api::{router, AppState};
use trimtab::codegraph::MemorySearchFilter;
use trimtab::config::AppConfig;
use trimtab::domain::ActorContext;
use trimtab::pack::PackRegistry;
use trimtab::security::OidcConfig;
use trimtab::storage::Database;

#[derive(Default)]
struct BiasedQdrantStore {
    collections: BTreeMap<String, usize>,
    points: BTreeMap<String, Vec<Value>>,
    aliases: BTreeMap<String, String>,
}

async fn spawn_mock_embedder() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let app = Router::new().route("/v1/embeddings", post(mock_embed));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(addr)
}

async fn mock_embed(Json(body): Json<Value>) -> Json<Value> {
    let inputs = body
        .get("input")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let data: Vec<Value> = inputs
        .iter()
        .enumerate()
        .map(|(i, _)| json!({ "index": i, "embedding": [0.25_f32, 0.25, 0.25, 0.25] }))
        .collect();
    Json(json!({ "data": data }))
}

/// Mock Qdrant qui simule volontairement la confusion sémantique « P-071 avant P-017 » :
/// le vecteur place `P-071` en #1 (0.95) et `P-017` en #2 (0.86) pour prouver que la fusion
/// RRF (FTS5 BM25 + Qdrant) remet `P-017` en première position.
async fn spawn_biased_qdrant(
) -> Result<(SocketAddr, Arc<Mutex<BiasedQdrantStore>>), Box<dyn std::error::Error>> {
    let store = Arc::new(Mutex::new(BiasedQdrantStore::default()));
    let app = Router::new()
        .route("/collections/{name}", put(qdrant_create))
        .route("/collections/{name}/points", put(qdrant_upsert))
        .route("/collections/aliases", post(qdrant_alias))
        .route("/collections/{name}/points/search", post(qdrant_search))
        .with_state(Arc::clone(&store));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((addr, store))
}

async fn qdrant_create(
    State(store): State<Arc<Mutex<BiasedQdrantStore>>>,
    AxumPath(name): AxumPath<String>,
    Json(body): Json<Value>,
) -> StatusCode {
    let size = body["vectors"]["size"].as_u64().unwrap_or(0) as usize;
    if let Ok(mut g) = store.lock() {
        g.collections.insert(name, size);
    }
    StatusCode::OK
}

async fn qdrant_upsert(
    State(store): State<Arc<Mutex<BiasedQdrantStore>>>,
    AxumPath(name): AxumPath<String>,
    Json(body): Json<Value>,
) -> StatusCode {
    if let Ok(mut g) = store.lock() {
        let entry = g.points.entry(name).or_default();
        if let Some(pts) = body.get("points").and_then(Value::as_array) {
            entry.extend(pts.iter().cloned());
        }
    }
    StatusCode::OK
}

async fn qdrant_alias(
    State(store): State<Arc<Mutex<BiasedQdrantStore>>>,
    Json(body): Json<Value>,
) -> StatusCode {
    if let Ok(mut g) = store.lock() {
        if let Some(actions) = body.get("actions").and_then(Value::as_array) {
            for act in actions {
                if let Some(c) = act.get("create_alias") {
                    if let (Some(a), Some(col)) = (
                        c.get("alias_name").and_then(Value::as_str),
                        c.get("collection_name").and_then(Value::as_str),
                    ) {
                        g.aliases.insert(a.to_string(), col.to_string());
                    }
                }
            }
        }
    }
    StatusCode::OK
}

async fn qdrant_search(
    State(store): State<Arc<Mutex<BiasedQdrantStore>>>,
    AxumPath(name_or_alias): AxumPath<String>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let limit = body["limit"].as_u64().unwrap_or(10) as usize;
    let mut scored: Vec<(f32, Value)> = Vec::new();
    if let Ok(g) = store.lock() {
        let target = g
            .aliases
            .get(&name_or_alias)
            .cloned()
            .unwrap_or(name_or_alias);
        if let Some(pts) = g.points.get(&target) {
            for p in pts {
                let payload_str = p["payload"].to_string();
                let score = if payload_str.contains("P-071") || payload_str.contains("part_p_071") {
                    0.95_f32
                } else if payload_str.contains("P-017") || payload_str.contains("part_p_017") {
                    0.86_f32
                } else {
                    0.65_f32
                };
                scored.push((
                    score,
                    json!({
                        "id": p.get("id").cloned().unwrap_or(Value::Null),
                        "score": score,
                        "payload": p.get("payload").cloned().unwrap_or(Value::Null)
                    }),
                ));
            }
        }
    }
    scored.sort_by(|a, b| b.0.total_cmp(&a.0));
    let results: Vec<Value> = scored.into_iter().take(limit).map(|(_, v)| v).collect();
    Json(json!({ "result": results }))
}

fn write_pack_with_vault(
    packs_root: &Path,
    inference_yaml: &str,
) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let dir = packs_root.join("demo");
    let vault_dir = dir.join("vault");
    std::fs::create_dir_all(&vault_dir)?;
    let default_proto = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs/default/protocols.yaml");
    let default_rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs/default/rules.yaml");
    std::fs::copy(default_proto, dir.join("protocols.yaml"))?;
    std::fs::copy(default_rules, dir.join("rules.yaml"))?;
    std::fs::write(
        dir.join("pack.yaml"),
        "version: 1\nid: demo-v1\nproject_id: demo\nname: Demo\nvaults:\n  - id: principal\n    name: Vault Principal\n    path: \"vault\"\n    role: decisions\nfiles:\n  protocols: protocols.yaml\n  rules: rules.yaml\n  inference: inference.yaml\n",
    )?;
    std::fs::write(dir.join("inference.yaml"), inference_yaml)?;
    Ok(vault_dir)
}

#[tokio::test]
async fn long_markdown_section_not_truncated_and_fts5_works_without_embeddings() {
    let tmp = tempdir().expect("tempdir");
    let db_path = tmp.path().join("trimtab.db");
    let packs_dir = tmp.path().join("packs");

    // Embeddings désactivés (`off`) : le canal FTS5 doit fonctionner de manière autonome !
    let inf_off = "version: 1\ninference:\n  code_embeddings:\n    preset: off\n    protocol: off\n  docs_embeddings:\n    preset: off\n    protocol: off\n";
    let vault_dir = write_pack_with_vault(&packs_dir, inf_off).expect("pack");

    std::fs::create_dir_all(vault_dir.join("04-Decisions")).expect("mkdir");
    std::fs::create_dir_all(vault_dir.join("07-Sujets")).expect("mkdir");

    // Section volontairement > 4 500 caractères : l'ancien split_markdown_sections perdait tout après 1 200 chars.
    let mut long_adr = String::from(
        "---\ntype: decisions\nstatus: active\nupdated: \"2027-01-02\"\n---\n# Registre\n## D029\n",
    );
    for i in 0..75 {
        long_adr.push_str(&format!(
            "Clause {i:02} : exigence détaillée d'architecture retrieval hybride FTS5 et RRF.\n"
        ));
    }
    long_adr.push_str("Marqueur de fin de section : SENTINEL_TAIL_4500_OK.\n");
    std::fs::write(vault_dir.join("04-Decisions/Registre.md"), &long_adr).expect("write long");

    // Note supplantée + note d'étude pour tester autorité et `include_superseded`.
    std::fs::write(
        vault_dir.join("04-Decisions/Ancienne-Procedure.md"),
        "---\ntype: decisions\nstatus: superseded\nsuperseded_by: D029\n---\n# Procédure Moteur\nRemplacer joint P-017 selon ancienne règle atelier.\n",
    )
    .expect("write superseded");
    std::fs::write(
        vault_dir.join("04-Decisions/Nouvelle-Procedure.md"),
        "---\ntype: decisions\nstatus: active\nupdated: \"2027-01-02\"\n---\n# Procédure Moteur\nAppliquer la nouvelle règle atelier sur joint P-017 validée.\n",
    )
    .expect("write active");
    std::fs::write(
        vault_dir.join("07-Sujets/Etude-Moteur.md"),
        "---\ntype: etude\nstatus: active\n---\n# Étude Moteur\nDiscussion exploratoire sur joint P-017 et soupape P-071.\n",
    )
    .expect("write study");

    let db = Database::open(&db_path).expect("db");
    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir).expect("packs"));
    db.sync_projects(&packs).expect("sync");
    let cfg = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7420),
        db_path,
        packs_dir,
        work_dir: tmp.path().join("work"),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let state = AppState::new(cfg, db, packs).expect("state");

    // 1. La fin de la section > 4 500 caractères est bien retrouvée avec ses lignes exactes !
    let tail_res = state
        .memory
        .hybrid_search("demo", "SENTINEL_TAIL_4500_OK", 5)
        .await
        .expect("tail search");
    assert!(
        !tail_res.vault_hits.is_empty(),
        "la fin d'une longue section Markdown ne doit plus être tronquée silencieusement"
    );
    let top_tail = &tail_res.vault_hits[0];
    assert_eq!(top_tail.path, "04-Decisions/Registre.md");
    assert_eq!(top_tail.section_path.as_deref(), Some("Registre > D029"));
    assert!(top_tail.start_line.unwrap_or(0) > 40);
    assert!(top_tail.end_line.unwrap_or(0) >= top_tail.start_line.unwrap_or(0));

    // 2. Autorité & exclusion par défaut des documents `superseded`
    let p017_default = state
        .memory
        .hybrid_search("demo", "P-017", 5)
        .await
        .expect("p017");
    assert!(
        !p017_default
            .vault_hits
            .iter()
            .any(|h| h.path.contains("Ancienne-Procedure.md")),
        "une note superseded ne doit pas remonter par défaut"
    );
    assert_eq!(
        p017_default.vault_hits[0].path, "04-Decisions/Nouvelle-Procedure.md",
        "la décision active doit passer devant l'étude 07-Sujets/"
    );

    // 3. `include_superseded: true` permet d'auditer l'historique complet
    let p017_all = state
        .memory
        .hybrid_search_filtered(
            "demo",
            "P-017",
            &MemorySearchFilter {
                include_superseded: true,
                ..MemorySearchFilter::default()
            },
            10,
        )
        .await
        .expect("p017 all");
    assert!(p017_all
        .vault_hits
        .iter()
        .any(|h| h.path.contains("Ancienne-Procedure.md")));

    // 4. Filtre structuré Niveau 6 `doc_type: "etude"`
    let only_studies = state
        .memory
        .hybrid_search_filtered(
            "demo",
            "P-017",
            &MemorySearchFilter {
                doc_type: Some("etude"),
                ..MemorySearchFilter::default()
            },
            5,
        )
        .await
        .expect("studies");
    assert_eq!(only_studies.vault_hits.len(), 1);
    assert_eq!(only_studies.vault_hits[0].path, "07-Sujets/Etude-Moteur.md");
}

#[tokio::test]
async fn rrf_fusion_beats_vector_confusion_on_p017_vs_p071_and_exposes_mcp_http_filters() {
    let embed_addr = spawn_mock_embedder().await.expect("embedder");
    let (qdrant_addr, _store) = spawn_biased_qdrant().await.expect("qdrant");

    let tmp = tempdir().expect("tempdir");
    let db_path = tmp.path().join("trimtab.db");
    let packs_dir = tmp.path().join("packs");
    let repo_dir = tmp.path().join("repo");

    let inf = format!(
        "version: 1\ninference:\n  code_embeddings:\n    preset: lmstudio\n    protocol: openai_compat\n    base_url: \"http://{embed_addr}/v1\"\n    model: \"embed-v1\"\n    dimensions: 4\n  docs_embeddings:\n    inherit: code_embeddings\n"
    );
    let vault_dir = write_pack_with_vault(&packs_dir, &inf).expect("pack");

    std::fs::create_dir_all(vault_dir.join("04-Decisions")).expect("mkdir");
    std::fs::write(
        vault_dir.join("04-Decisions/Piece-P071.md"),
        "---\ntype: decisions\nstatus: active\n---\n# Pièce P-071\nSoupape P-071 du circuit refroidissement.\n",
    )
    .expect("write p071");
    std::fs::write(
        vault_dir.join("04-Decisions/Piece-P017.md"),
        "---\ntype: decisions\nstatus: active\n---\n# Pièce P-017\nJoint critique P-017 du bloc propulsion.\n",
    )
    .expect("write p017");

    std::fs::create_dir_all(repo_dir.join("src")).expect("mkdir src");
    std::fs::write(
        repo_dir.join("src/parts.rs"),
        "/// Vérifie stock pièce P-071\npub fn check_part_p_071() -> bool { true }\n\n/// Vérifie stock pièce P-017\npub fn check_part_p_017() -> bool { true }\n",
    )
    .expect("write rs");

    let db = Database::open(&db_path).expect("db");
    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir).expect("packs"));
    db.sync_projects(&packs).expect("sync");
    let cfg = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7420),
        db_path,
        packs_dir,
        work_dir: tmp.path().join("work"),
        qdrant_url: format!("http://{qdrant_addr}"),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let state = AppState::new(cfg, db, packs).expect("state");
    let actor = ActorContext::human("thibaut");

    state
        .codegraph
        .reindex_directory(&actor, "demo", "propulsion", &repo_dir, None)
        .expect("reindex");
    state
        .memory
        .sync_code_vectors(&actor, "demo", "propulsion")
        .await
        .expect("sync vec");
    state
        .memory
        .index_vault_target(&actor, "demo", Some("principal"), None, false)
        .await
        .expect("index vault");

    // Malgré Qdrant biaisé (P-071 = 0.95 > P-017 = 0.86), la fusion RRF (FTS5 + Qdrant)
    // doit classer P-017 en #1 sur le vault ET sur le code !
    let res = state
        .memory
        .hybrid_search("demo", "P-017", 5)
        .await
        .expect("hybrid");
    assert_eq!(res.source, "hybrid_qdrant_sqlite");
    assert_eq!(res.vault_hits[0].path, "04-Decisions/Piece-P017.md");
    assert!(res.vault_hits[0].score_breakdown.is_some());
    assert_eq!(res.symbols[0].name, "check_part_p_017");

    // Vérification via MCP `memory_search` avec filtres Niveau 6 (`repo_id`, `doc_type`, `path_prefix`)
    let app = router(state);
    let mcp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 99,
                        "method": "tools/call",
                        "params": {
                            "name": "memory_search",
                            "arguments": {
                                "project_id": "demo",
                                "query": "P-017",
                                "repo_id": "propulsion",
                                "language": "rust",
                                "vault_id": "principal",
                                "doc_type": "decisions",
                                "include_superseded": false,
                                "limit": 5
                            }
                        }
                    })
                    .to_string(),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(mcp_resp.status(), StatusCode::OK);
    let mbytes = mcp_resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let mjson: Value = serde_json::from_slice(&mbytes).expect("json");
    assert_eq!(mjson["result"]["isError"], false);
    let payload: Value = serde_json::from_str(
        mjson["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("payload");
    assert_eq!(
        payload["vault_hits"][0]["path"],
        "04-Decisions/Piece-P017.md"
    );
    assert_eq!(payload["symbols"][0]["name"], "check_part_p_017");

    // Vérification HTTP `/v1/projects/demo/memory/search` avec query params Niveau 6
    let http_resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/projects/demo/memory/search?q=P-017&repo_id=propulsion&doc_type=decisions&vault_id=principal")
                .body(Body::empty())
                .expect("http req"),
        )
        .await
        .expect("http resp");
    assert_eq!(http_resp.status(), StatusCode::OK);
}
