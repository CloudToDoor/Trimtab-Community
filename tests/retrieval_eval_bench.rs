//! Banc d'évaluation retrieval D029 (`v1.20.0`) :
//! - `eval_bench_ci_fts5_deterministic` : s'exécute systématiquement en CI (0 réseau, 100 % déterministe)
//!   sur 20 requêtes représentatives (codes exacts `P-017`/`D027`/`TRIMTAB_*`, fin de longs documents > 4 500 chars,
//!   autorité active vs `superseded`, symboles AST Rust) et exige `Recall@5 >= 0.90`, `MRR >= 0.85`,
//!   `forbidden_hit_rate == 0.0` ;
//! - `eval_bench_live_lmstudio_hybrid` (`#[ignore]`) : rejoue le même corpus en vraie fusion hybride
//!   FTS5/BM25 + embeddings réels LM Studio (`http://127.0.0.1:1234/v1`) + cosinus Qdrant in-memory.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{post, put};
use axum::{Json, Router};
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::net::TcpListener;

use trimtab::api::AppState;
use trimtab::codegraph::MemorySearchFilter;
use trimtab::config::AppConfig;
use trimtab::domain::ActorContext;
use trimtab::pack::PackRegistry;
use trimtab::security::OidcConfig;
use trimtab::storage::Database;
use trimtab_retrieval::{aggregate_eval_metrics, evaluate_ranking, EvalCase};

#[derive(Clone, Copy)]
enum EvalChannel {
    Vault,
    Code,
}

fn write_eval_corpus(
    packs_dir: &Path,
    repo_dir: &Path,
    inference_yaml: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let pack_dir = packs_dir.join("evalproj");
    let vault_dir = pack_dir.join("vault");
    std::fs::create_dir_all(vault_dir.join("04-Decisions"))?;
    std::fs::create_dir_all(vault_dir.join("03-Architecture"))?;
    std::fs::create_dir_all(vault_dir.join("05-Operations"))?;
    std::fs::create_dir_all(vault_dir.join("07-Sujets"))?;
    std::fs::create_dir_all(repo_dir.join("src"))?;

    let default_proto = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs/default/protocols.yaml");
    let default_rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs/default/rules.yaml");
    std::fs::copy(default_proto, pack_dir.join("protocols.yaml"))?;
    std::fs::copy(default_rules, pack_dir.join("rules.yaml"))?;
    std::fs::write(
        pack_dir.join("pack.yaml"),
        "version: 1\nid: evalproj-v1\nproject_id: evalproj\nname: Banc Eval Retrieval\nvaults:\n  - id: vault-eval\n    name: Vault Eval\n    path: \"vault\"\n    role: decisions\nfiles:\n  protocols: protocols.yaml\n  rules: rules.yaml\n  inference: inference.yaml\n",
    )?;
    std::fs::write(pack_dir.join("inference.yaml"), inference_yaml)?;

    // 1. Codes exacts P-017 vs P-071
    std::fs::write(
        vault_dir.join("05-Operations/Catalogue-Pieces.md"),
        r#"---
type: operations
status: active
updated: 2027-01-01
---
# Catalogue pièces critiques

## Pièce P-017 — Joint torique haute pression
La pièce **P-017** assure l'étanchéité de la vanne primaire sous 120 bars. Couple de serrage nominal : 18 Nm.

## Pièce P-071 — Capteur thermique secondaire
La pièce **P-071** mesure la dérive thermique en sortie d'échangeur.
"#,
    )?;

    // 2. Décision active D027 vs décision obsolète D027-legacy
    std::fs::write(
        vault_dir.join("04-Decisions/D027-OIDC-Viewer.md"),
        r#"---
type: decision
status: active
updated: 2026-12-21
---
# D027 — Rôle OIDC viewer strict lecture seule

Le rôle `viewer` est configuré via `TRIMTAB_OIDC_VIEWER_ROLE`. Il impose `HTTP 403` sur toute mutation et ne rend visibles en MCP que les outils `readOnlyHint: true`.
"#,
    )?;
    std::fs::write(
        vault_dir.join("04-Decisions/D027-Legacy-Readonly.md"),
        r#"---
type: decision
status: superseded
updated: 2026-06-01
superseded_by: D027
---
# D027 Legacy — Ancien rôle readonly

Ancienne proposition utilisant `TRIMTAB_OIDC_VIEWER_ROLE` sans filtrage MCP strict. Obsolète et remplacée par D027.
"#,
    )?;

    // 3. Décision D010 secrets *_FILE vs étude exploratoire
    std::fs::write(
        vault_dir.join("04-Decisions/D010-Secrets-File.md"),
        r#"---
type: decision
status: active
updated: 2026-10-15
---
# D010 — Zéro secret en clair et convention *_FILE

Tous les jetons sensibles (`TRIMTAB_GITHUB_TOKEN_FILE`, clés SSH, profils Zitadel) sont lus exclusivement depuis `/run/secrets:ro` via la convention `*_FILE`.
"#,
    )?;
    std::fs::write(
        vault_dir.join("07-Sujets/Etude-Rotation-Secrets.md"),
        r#"---
type: study
status: draft
updated: 2026-09-01
---
# Étude exploratoire — Rotation des secrets

Pistes de réflexion sur la rotation automatique des fichiers `/run/secrets` avec OpenBao.
"#,
    )?;

    // 4. Décision D029 active vs superseded
    std::fs::write(
        vault_dir.join("04-Decisions/D029-Context-Engineering.md"),
        r#"---
type: decision
status: active
updated: 2027-01-02
---
# D029 — Context Engineering, FTS5 + RRF et Trimtab-Library

Le crate partagé `trimtab-retrieval` implémente le chunking Markdown glissant sans perte, la fusion Reciprocal Rank Fusion (`RRF`), la résolution AST 5 paliers et les ponts persistés `code_cross_edges`.
"#,
    )?;
    std::fs::write(
        vault_dir.join("04-Decisions/D029-Old-Vector-Only.md"),
        r#"---
type: decision
status: superseded
updated: 2026-05-12
superseded_by: D029
---
# Ancien plan D029 — Vectoriel pur sans BM25

Ancien plan sans FTS5 ni `trimtab-retrieval`. Remplacé par D029.
"#,
    )?;

    // 5. Long document d'architecture > 5 000 chars avec marqueur précis en fin de section
    let mut long_doc = String::from(
        "---\ntype: architecture\nstatus: active\nupdated: 2027-01-02\n---\n# Architecture Moteur et Cache\n\n## Politique de cache multi-niveaux\n\n",
    );
    for idx in 0..45 {
        long_doc.push_str(&format!(
            "Paragraphe {idx:02} : le moteur Trimtab maintient une base SQLite en mode WAL avec verrous courts et projections UMAP/PCA déterministes.\n"
        ));
    }
    long_doc.push_str(
        "\nJeton de vérification en queue de section : l'en-tête `X-TRIMTAB-CACHE-991` signale un hit déterministe du cache analytique après 4500 caractères sans aucune troncature silencieuse.\n",
    );
    std::fs::write(
        vault_dir.join("03-Architecture/Cache-Analytique.md"),
        long_doc,
    )?;

    // 6. Notes supplémentaires d'exploitation
    std::fs::write(
        vault_dir.join("05-Operations/Backup-Restauration.md"),
        r#"---
type: operations
status: active
updated: 2026-12-10
---
# Sauvegarde à chaud et restauration

La commande `trimtab backup` crée un snapshot SQLite cohérent avec empreinte SHA-256 et horodatage quotidien via minuteur systemd `trimtab-backup.timer`.
"#,
    )?;
    std::fs::write(
        vault_dir.join("03-Architecture/Blast-Radius-Ponts.md"),
        r#"---
type: architecture
status: active
updated: 2027-01-02
---
# Onde d'impact et ponts inter-dépôts

L'outil `graph_blast_radius` combine les arêtes AST intra-dépôt et la table `code_cross_edges` pour calculer l'onde d'impact amont et aval multi-dépôts.
"#,
    )?;

    // 7. Corpus code Rust réaliste
    std::fs::write(
        repo_dir.join("src/oidc.rs"),
        r#"/// Vérifie les jetons OIDC JWKS et applique la précédence fail-closed.
pub fn verify_oidc_viewer_claims(role_claim: &str) -> bool {
    role_claim == "viewer"
}

/// Middleware HTTP bloquant en 403 toute mutation pour le rôle viewer.
pub fn viewer_read_only_middleware(method: &str, is_viewer: bool) -> u16 {
    if is_viewer && method != "GET" { 403 } else { 200 }
}
"#,
    )?;
    std::fs::write(
        repo_dir.join("src/rrf.rs"),
        r#"/// Fusionne les classements FTS5 BM25 et Qdrant cosinus via Reciprocal Rank Fusion.
pub fn fuse_reciprocal_rank(fts_rank: usize, vec_rank: usize) -> f32 {
    1.0 / (60.0 + fts_rank as f32) + 1.0 / (60.0 + vec_rank as f32)
}
"#,
    )?;
    std::fs::write(
        repo_dir.join("src/secrets.rs"),
        r#"/// Résout un secret en priorité via la variable `<VAR>_FILE` (D010).
pub fn resolve_secret_from_file_env(var_name: &str) -> Option<String> {
    if var_name.ends_with("_FILE") { Some(var_name.to_string()) } else { None }
}
"#,
    )?;
    std::fs::write(
        repo_dir.join("src/timeline.rs"),
        r#"/// Reconstruit la frise chronologique KnowledgeTimeline et calcule son empreinte SHA-256.
pub fn build_knowledge_timeline_bundle(topic: &str) -> String {
    format!("timeline:{topic}")
}
"#,
    )?;
    std::fs::write(
        repo_dir.join("src/bridges.rs"),
        r#"/// Recalcule et persiste les ponts inter-dépôts dans `code_cross_edges`.
pub fn refresh_persisted_cross_repo_edges(project_id: &str) -> usize {
    project_id.len()
}
"#,
    )?;
    std::fs::write(
        repo_dir.join("src/pqc.rs"),
        r#"/// Scelle un lot de preuves avec signature hybride Ed25519 + ML-DSA-65 + SHA-512.
pub fn seal_hybrid_pqc_evidence_bundle(bundle_sha256: &str) -> String {
    format!("pqc-hybrid:{bundle_sha256}")
}
"#,
    )?;

    Ok(())
}

fn build_eval_cases() -> Vec<(EvalChannel, EvalCase)> {
    vec![
        (
            EvalChannel::Vault,
            EvalCase {
                query: "P-017".into(),
                expected_ids: vec!["05-Operations/Catalogue-Pieces.md".into()],
                forbidden_ids: vec!["04-Decisions/D027-Legacy-Readonly.md".into()],
            },
        ),
        (
            EvalChannel::Vault,
            EvalCase {
                query: "P-071 capteur thermique".into(),
                expected_ids: vec!["05-Operations/Catalogue-Pieces.md".into()],
                forbidden_ids: vec![],
            },
        ),
        (
            EvalChannel::Vault,
            EvalCase {
                query: "TRIMTAB_OIDC_VIEWER_ROLE".into(),
                expected_ids: vec!["04-Decisions/D027-OIDC-Viewer.md".into()],
                forbidden_ids: vec!["04-Decisions/D027-Legacy-Readonly.md".into()],
            },
        ),
        (
            EvalChannel::Vault,
            EvalCase {
                query: "D027 rôle viewer lecture seule".into(),
                expected_ids: vec!["04-Decisions/D027-OIDC-Viewer.md".into()],
                forbidden_ids: vec!["04-Decisions/D027-Legacy-Readonly.md".into()],
            },
        ),
        (
            EvalChannel::Vault,
            EvalCase {
                query: "TRIMTAB_GITHUB_TOKEN_FILE".into(),
                expected_ids: vec!["04-Decisions/D010-Secrets-File.md".into()],
                forbidden_ids: vec![],
            },
        ),
        (
            EvalChannel::Vault,
            EvalCase {
                query: "D010 secrets run secrets FILE".into(),
                expected_ids: vec!["04-Decisions/D010-Secrets-File.md".into()],
                forbidden_ids: vec![],
            },
        ),
        (
            EvalChannel::Vault,
            EvalCase {
                query: "D029 trimtab-retrieval RRF".into(),
                expected_ids: vec!["04-Decisions/D029-Context-Engineering.md".into()],
                forbidden_ids: vec!["04-Decisions/D029-Old-Vector-Only.md".into()],
            },
        ),
        (
            EvalChannel::Vault,
            EvalCase {
                query: "X-TRIMTAB-CACHE-991".into(),
                expected_ids: vec!["03-Architecture/Cache-Analytique.md".into()],
                forbidden_ids: vec![],
            },
        ),
        (
            EvalChannel::Vault,
            EvalCase {
                query: "cache analytique troncature 4500".into(),
                expected_ids: vec!["03-Architecture/Cache-Analytique.md".into()],
                forbidden_ids: vec![],
            },
        ),
        (
            EvalChannel::Vault,
            EvalCase {
                query: "trimtab-backup.timer snapshot SQLite".into(),
                expected_ids: vec!["05-Operations/Backup-Restauration.md".into()],
                forbidden_ids: vec![],
            },
        ),
        (
            EvalChannel::Vault,
            EvalCase {
                query: "graph_blast_radius code_cross_edges".into(),
                expected_ids: vec!["03-Architecture/Blast-Radius-Ponts.md".into()],
                forbidden_ids: vec![],
            },
        ),
        (
            EvalChannel::Vault,
            EvalCase {
                query: "rotation automatique OpenBao".into(),
                expected_ids: vec!["07-Sujets/Etude-Rotation-Secrets.md".into()],
                forbidden_ids: vec![],
            },
        ),
        (
            EvalChannel::Code,
            EvalCase {
                query: "verify_oidc_viewer_claims".into(),
                expected_ids: vec!["verify_oidc_viewer_claims".into()],
                forbidden_ids: vec![],
            },
        ),
        (
            EvalChannel::Code,
            EvalCase {
                query: "viewer_read_only_middleware".into(),
                expected_ids: vec!["viewer_read_only_middleware".into()],
                forbidden_ids: vec![],
            },
        ),
        (
            EvalChannel::Code,
            EvalCase {
                query: "fuse_reciprocal_rank".into(),
                expected_ids: vec!["fuse_reciprocal_rank".into()],
                forbidden_ids: vec![],
            },
        ),
        (
            EvalChannel::Code,
            EvalCase {
                query: "resolve_secret_from_file_env".into(),
                expected_ids: vec!["resolve_secret_from_file_env".into()],
                forbidden_ids: vec![],
            },
        ),
        (
            EvalChannel::Code,
            EvalCase {
                query: "build_knowledge_timeline_bundle".into(),
                expected_ids: vec!["build_knowledge_timeline_bundle".into()],
                forbidden_ids: vec![],
            },
        ),
        (
            EvalChannel::Code,
            EvalCase {
                query: "refresh_persisted_cross_repo_edges".into(),
                expected_ids: vec!["refresh_persisted_cross_repo_edges".into()],
                forbidden_ids: vec![],
            },
        ),
        (
            EvalChannel::Code,
            EvalCase {
                query: "seal_hybrid_pqc_evidence_bundle".into(),
                expected_ids: vec!["seal_hybrid_pqc_evidence_bundle".into()],
                forbidden_ids: vec![],
            },
        ),
        (
            EvalChannel::Code,
            EvalCase {
                query: "ML-DSA-65 Ed25519 SHA-512".into(),
                expected_ids: vec!["seal_hybrid_pqc_evidence_bundle".into()],
                forbidden_ids: vec![],
            },
        ),
    ]
}

async fn run_eval_suite(
    state: &AppState,
) -> Result<trimtab_retrieval::EvalMetrics, Box<dyn std::error::Error>> {
    let cases = build_eval_cases();
    let filter = MemorySearchFilter::default();
    let mut results = Vec::with_capacity(cases.len());

    for (channel, case) in &cases {
        let hit = state
            .memory
            .hybrid_search_filtered("evalproj", &case.query, &filter, 5)
            .await?;

        let mut predicted: Vec<String> = Vec::new();
        match channel {
            EvalChannel::Vault => {
                for v in &hit.vault_hits {
                    if !predicted.contains(&v.path) {
                        predicted.push(v.path.clone());
                    }
                }
            }
            EvalChannel::Code => {
                for c in &hit.symbols {
                    if !predicted.contains(&c.name) {
                        predicted.push(c.name.clone());
                    }
                }
            }
        }
        results.push(evaluate_ranking(
            &case.query,
            &predicted,
            &case.expected_ids,
            &case.forbidden_ids,
            5,
        ));
    }

    Ok(aggregate_eval_metrics(&results))
}

#[tokio::test]
async fn eval_bench_ci_fts5_deterministic() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let packs_dir = tmp.path().join("packs");
    let db_path = tmp.path().join("trimtab.db");
    let repo_dir = tmp.path().join("repo");
    let inf_off = "version: 1\ninference:\n  code_embeddings:\n    preset: off\n    protocol: off\n  docs_embeddings:\n    preset: off\n    protocol: off\n";
    write_eval_corpus(&packs_dir, &repo_dir, inf_off)?;

    let db = Database::open(&db_path)?;
    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir)?);
    db.sync_projects(&packs)?;
    let cfg = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path,
        packs_dir,
        work_dir: tmp.path().join("work"),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let state = AppState::new(cfg, db, packs)?;
    let actor = ActorContext::agent("eval-ci", "sess-eval-ci");

    state.codegraph.reindex_directory(
        &actor,
        "evalproj",
        "repo-eval",
        &repo_dir,
        Some("HEAD".to_string()),
    )?;

    let metrics = run_eval_suite(&state).await?;
    println!(
        "[CI FTS5 Eval] cases={} Recall@5={:.3} MRR={:.3} NDCG@5={:.3} forbidden_rate={:.3}",
        metrics.cases_evaluated,
        metrics.recall_at_k,
        metrics.mrr,
        metrics.ndcg_at_k,
        metrics.forbidden_hit_rate
    );
    assert_eq!(metrics.cases_evaluated, 20);
    assert!(
        metrics.recall_at_k >= 0.90,
        "Recall@5 insuffisant : {metrics:?}"
    );
    assert!(metrics.mrr >= 0.85, "MRR insuffisant : {metrics:?}");
    assert!(
        metrics.forbidden_hit_rate <= 1e-6,
        "fuite d'identifiants interdits/superseded : {metrics:?}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Banc optionnel terrain contre LM Studio local + Qdrant cosinus in-memory
// Exécution : cargo test --test retrieval_eval_bench -- --ignored --nocapture
// ---------------------------------------------------------------------------

#[derive(Default)]
struct InMemoryQdrant {
    points: BTreeMap<String, Vec<(Vec<f32>, Value)>>,
    aliases: BTreeMap<String, String>,
}

fn cosine_sim(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0_f64;
    let mut na = 0.0_f64;
    let mut nb = 0.0_f64;
    for (x, y) in a.iter().zip(b.iter()) {
        let xf = f64::from(*x);
        let yf = f64::from(*y);
        dot += xf * yf;
        na += xf * xf;
        nb += yf * yf;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom > 0.0 {
        (dot / denom) as f32
    } else {
        0.0
    }
}

async fn spawn_in_memory_qdrant() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let store = Arc::new(Mutex::new(InMemoryQdrant::default()));
    let app = Router::new()
        .route("/collections/{name}", put(mem_qdrant_create))
        .route("/collections/{name}/points", put(mem_qdrant_upsert))
        .route("/collections/aliases", post(mem_qdrant_alias))
        .route("/collections/{name}/points/search", post(mem_qdrant_search))
        .with_state(store);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(addr)
}

async fn mem_qdrant_create() -> StatusCode {
    StatusCode::OK
}

async fn mem_qdrant_upsert(
    State(store): State<Arc<Mutex<InMemoryQdrant>>>,
    AxumPath(name): AxumPath<String>,
    Json(body): Json<Value>,
) -> StatusCode {
    if let Ok(mut g) = store.lock() {
        let entry = g.points.entry(name).or_default();
        if let Some(pts) = body.get("points").and_then(Value::as_array) {
            for pt in pts {
                let vec: Vec<f32> = pt["vector"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_f64().map(|f| f as f32))
                            .collect()
                    })
                    .unwrap_or_default();
                let payload = pt["payload"].clone();
                entry.push((vec, payload));
            }
        }
    }
    StatusCode::OK
}

async fn mem_qdrant_alias(
    State(store): State<Arc<Mutex<InMemoryQdrant>>>,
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

async fn mem_qdrant_search(
    State(store): State<Arc<Mutex<InMemoryQdrant>>>,
    AxumPath(name): AxumPath<String>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let query_vec: Vec<f32> = body["vector"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_f64().map(|f| f as f32))
                .collect()
        })
        .unwrap_or_default();
    let limit = body["limit"].as_u64().unwrap_or(10) as usize;
    let mut scored: Vec<(f32, Value)> = Vec::new();
    if let Ok(g) = store.lock() {
        let target = g.aliases.get(&name).cloned().unwrap_or(name);
        if let Some(pts) = g.points.get(&target) {
            for (vec, payload) in pts {
                let s = cosine_sim(&query_vec, vec);
                scored.push((s, payload.clone()));
            }
        }
    }
    scored.sort_by(|a, b| b.0.total_cmp(&a.0));
    let results: Vec<Value> = scored
        .into_iter()
        .take(limit)
        .enumerate()
        .map(|(i, (s, p))| json!({ "id": i + 1, "score": s, "payload": p }))
        .collect();
    Json(json!({ "result": results }))
}

#[tokio::test]
#[ignore = "requiert LM Studio actif sur http://127.0.0.1:1234/v1 avec un modèle d'embedding"]
async fn eval_bench_live_lmstudio_hybrid() -> Result<(), Box<dyn std::error::Error>> {
    let base_url = std::env::var("TRIMTAB_EVAL_LLM_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:1234/v1".to_string());
    let model = std::env::var("TRIMTAB_EVAL_EMBED_MODEL")
        .unwrap_or_else(|_| "text-embedding-bge-m3".to_string());

    let qdrant_addr = spawn_in_memory_qdrant().await?;
    let tmp = tempdir()?;
    let packs_dir = tmp.path().join("packs");
    let db_path = tmp.path().join("trimtab.db");
    let repo_dir = tmp.path().join("repo");
    let inf_lm = format!(
        "version: 1\ninference:\n  code_embeddings:\n    preset: lmstudio\n    protocol: openai_compat\n    base_url: \"{base_url}\"\n    model: \"{model}\"\n    timeout_secs: 60\n  docs_embeddings:\n    preset: lmstudio\n    protocol: openai_compat\n    base_url: \"{base_url}\"\n    model: \"{model}\"\n    timeout_secs: 60\n"
    );
    write_eval_corpus(&packs_dir, &repo_dir, &inf_lm)?;

    let db = Database::open(&db_path)?;
    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir)?);
    db.sync_projects(&packs)?;
    let cfg = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path,
        packs_dir,
        work_dir: tmp.path().join("work"),
        qdrant_url: format!("http://{qdrant_addr}"),
        llm_mode: "lmstudio".to_string(),
        oidc: OidcConfig::default(),
    });
    let state = AppState::new(cfg, db, packs)?;
    let actor = ActorContext::agent("eval-lmstudio", "sess-eval-lm");

    state.codegraph.reindex_directory(
        &actor,
        "evalproj",
        "repo-eval",
        &repo_dir,
        Some("HEAD".to_string()),
    )?;
    state
        .memory
        .sync_code_vectors(&actor, "evalproj", "repo-eval")
        .await?;
    state
        .memory
        .index_vault_target(&actor, "evalproj", None, None, true)
        .await?;

    let metrics = run_eval_suite(&state).await?;
    println!(
        "[LM Studio Hybrid Eval — {model}] cases={} Recall@5={:.3} MRR={:.3} NDCG@5={:.3} forbidden_rate={:.3}",
        metrics.cases_evaluated,
        metrics.recall_at_k,
        metrics.mrr,
        metrics.ndcg_at_k,
        metrics.forbidden_hit_rate
    );
    assert_eq!(metrics.cases_evaluated, 20);
    assert!(metrics.recall_at_k >= 0.90, "Recall@5 : {metrics:?}");
    assert!(metrics.mrr >= 0.85, "MRR : {metrics:?}");
    assert!(
        metrics.forbidden_hit_rate <= 1e-6,
        "forbidden : {metrics:?}"
    );
    Ok(())
}
