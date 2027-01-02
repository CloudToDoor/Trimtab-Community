//! Indexation vectorielle Qdrant (vault Obsidian hors archives + symboles code)
//! et recherche hybride Qdrant + graphe SQLite (D003, D004, D006, D011).

use std::collections::{BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use thiserror::Error;
use trimtab_retrieval::{
    build_fts5_match_query, chunk_markdown, excerpt_whole_words, reciprocal_rank_fusion,
    tokenize_identifiers, ChunkConfig, CitationSourceKind, EvidenceCitation, KnowledgeTimeline,
    MarkdownChunk, RankedItem, RrfConfig, ScoreBreakdown, TimelineStep,
};

use crate::codegraph::qdrant::{deterministic_point_uuid, QdrantClient, QdrantError, QdrantPoint};
use crate::codegraph::reindex_jobs::{ReindexPhase, RepoTracker};
use crate::codegraph::store::{domain_code_filters, is_non_code_domain, is_non_code_task};
use crate::codegraph::vector_v14::{VectorMapQuery, VectorMapResponse};
use crate::codegraph::viz_cache::VizMemoryCache;
use crate::codegraph::{CodeGraphEngine, CodeGraphError, CodeSymbol, EdgeKind, SymbolSearchFilter};
use crate::domain::{ActorContext, TaskContextPacket};
use crate::inference::{EmbeddingClient, EmbeddingProvider, InferenceError};
use crate::pack::{qdrant_collection_alias, LoadedPack, PackStore, ResolvedVault};
use crate::storage::protocol::{insert_audit, AuditEntry};
use crate::storage::{Database, StorageError};

const MAX_VAULT_FILE_BYTES: u64 = 256 * 1024;
const MAX_GIT_VAULT_NOTES: usize = 2_000;
const MAX_GIT_VAULT_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
const GIT_VAULT_LS_REMOTE_TIMEOUT_SECS: u64 = 30;
const GIT_VAULT_CLONE_TIMEOUT_SECS: u64 = 90;
const EMBED_BATCH_SIZE: usize = 16;
/// Seuil minimal de similarité cosinus pour injecter un résultat vectoriel dans `get_task_context` (D021).
const MIN_CONTEXT_VECTOR_SCORE: f32 = 0.25;

/// Filtres structurés Niveau 6 (Composite Retrieval, D029) pour `memory_search` MCP et HTTP.
#[derive(Debug, Clone, Default)]
pub struct MemorySearchFilter<'a> {
    pub repo_id: Option<&'a str>,
    pub vault_id: Option<&'a str>,
    pub vault_role: Option<&'a str>,
    pub language: Option<&'a str>,
    pub path_prefix: Option<&'a str>,
    pub doc_type: Option<&'a str>,
    /// Par défaut `false` : exclut les notes marquées `superseded` / `archived` (autorité Niveau 7).
    pub include_superseded: bool,
}

/// Options explicites d'enrichissement contextuel de `get_task_context` (D021, A2=a).
#[derive(Debug, Clone, Copy, Default)]
pub struct ContextEnrichOptions {
    /// `None` = automatique (selon profil/domaines) ; `Some(false)` coupe les symboles code.
    pub include_code: Option<bool>,
    /// `None` = automatique (`true`) ; `Some(false)` coupe les extraits vault.
    pub include_vault: Option<bool>,
}

/// Filtre vectoriel interne pour la recherche de symboles code dans Qdrant (D021).
#[derive(Debug, Clone, Copy, Default)]
struct CodeVectorFilter<'a> {
    repo_ids: &'a [String],
    languages: &'a [&'a str],
    min_score: f32,
}

/// Dossiers strictement exclus de l'indexation du vault Obsidian (D004).
const EXCLUDED_VAULT_DIRS: &[&str] = &[
    "90-Archives",
    "99-Pieces-jointes",
    ".obsidian",
    ".trash",
    ".git",
];

#[derive(Debug, Error)]
pub enum MemoryError {
    #[error("projet introuvable : '{0}'")]
    ProjectNotFound(String),
    #[error("répertoire vault introuvable : {0}")]
    MissingVaultDir(PathBuf),
    #[error("aucun vault configuré pour le projet '{0}' (renseignez vaults ou vault_dir dans pack.yaml)")]
    VaultDirNotConfigured(String),
    #[error("vault '{vault_id}' introuvable dans le projet '{project_id}'")]
    VaultNotFound {
        project_id: String,
        vault_id: String,
    },
    #[error("note Markdown introuvable : '{0}'")]
    NoteNotFound(String),
    #[error("chemin vault invalide ou interdit (anti-path-traversal) : {0}")]
    InvalidVaultPath(String),
    #[error("paramètre invalide : {0}")]
    InvalidInput(String),
    #[error("erreur d'inférence embeddings : {0}")]
    Inference(#[from] InferenceError),
    #[error("erreur Qdrant : {0}")]
    Qdrant(#[from] QdrantError),
    #[error("erreur SQLite : {0}")]
    Storage(#[from] StorageError),
    #[error("erreur d'entrée/sortie : {0}")]
    Io(#[from] std::io::Error),
    #[error("synchronisation interrompue : {0}")]
    Interrupted(String),
    #[error("erreur synchronisation vault Git : {0}")]
    GitVault(String),
}

/// Plafonds de la synchronisation des vecteurs code (V1.9.0).
#[derive(Debug, Clone)]
pub struct EmbedOptions {
    /// Symboles par appel au moteur d'embeddings.
    pub batch_size: usize,
    /// Appels par minute au moteur d'embeddings (0 = sans limite).
    pub rate_per_minute: u32,
    /// Pages de 500 symboles au plus par passage.
    pub max_pages: usize,
}

impl Default for EmbedOptions {
    fn default() -> Self {
        Self {
            batch_size: EMBED_BATCH_SIZE,
            rate_per_minute: 0,
            max_pages: 40,
        }
    }
}

/// Espace les appels pour respecter `rate_per_minute` (attente asynchrone, aucun fil bloqué).
struct RateLimiter {
    interval: Option<std::time::Duration>,
    next_slot: Option<tokio::time::Instant>,
}

impl RateLimiter {
    fn new(rate_per_minute: u32) -> Self {
        let interval = (rate_per_minute > 0)
            .then(|| std::time::Duration::from_millis(60_000 / u64::from(rate_per_minute)));
        Self {
            interval,
            next_slot: None,
        }
    }

    async fn wait(&mut self) {
        let Some(interval) = self.interval else {
            return;
        };
        let now = tokio::time::Instant::now();
        if let Some(slot) = self.next_slot {
            if slot > now {
                tokio::time::sleep_until(slot).await;
            }
        }
        self.next_slot = Some(tokio::time::Instant::now() + interval);
    }
}

fn interrupted(err: CodeGraphError) -> MemoryError {
    match err {
        CodeGraphError::Interrupted(reason) => MemoryError::Interrupted(reason),
        other => MemoryError::Interrupted(other.to_string()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultSingleIndexSummary {
    pub vault_id: String,
    pub vault_name: String,
    pub role: String,
    pub files_indexed: usize,
    pub chunks_upserted: usize,
    pub skipped_unchanged: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultIndexReport {
    pub project_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    pub collection_alias: String,
    pub active_collection: String,
    pub model_fingerprint: String,
    pub model_switched: bool,
    pub files_indexed: usize,
    pub chunks_upserted: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vaults: Vec<VaultSingleIndexSummary>,
}

/// Descripteur d'un vault exposé par `vault_list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultSummary {
    pub id: String,
    pub name: String,
    pub role: String,
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Résultat d'une synchronisation éphémère (D012) d'un vault Git natif vers le cache SQLite WAL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitVaultSyncReport {
    pub project_id: String,
    pub vault_id: String,
    pub commit_sha: String,
    pub notes_cached: usize,
    pub skipped_unchanged: bool,
}

/// Entrée de note Markdown retournée par `vault_list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultNoteEntry {
    pub vault_id: String,
    pub vault_name: String,
    pub role: String,
    pub path: String,
    pub title: String,
    pub size_bytes: u64,
}

/// Résultat structuré de `vault_list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultListResult {
    pub project_id: String,
    pub vaults: Vec<VaultSummary>,
    pub notes: Vec<VaultNoteEntry>,
    pub total_notes: usize,
    pub truncated: bool,
}

/// Contenu sécurisé d'une note retourné par `vault_read`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultNoteContent {
    pub project_id: String,
    pub vault_id: String,
    pub vault_name: String,
    pub role: String,
    pub path: String,
    pub size_bytes: u64,
    pub truncated: bool,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CodeSyncReport {
    pub project_id: String,
    pub repo_id: String,
    pub collection_alias: String,
    pub active_collection: String,
    pub model_fingerprint: String,
    pub model_switched: bool,
    pub symbols_synced: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VaultHit {
    #[serde(default)]
    pub vault_id: String,
    pub path: String,
    pub heading: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_weight: Option<f32>,
    pub excerpt: String,
    pub score: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score_breakdown: Option<ScoreBreakdown>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HybridSearchResult {
    pub source: &'static str,
    pub vault_hits: Vec<VaultHit>,
    pub symbols: Vec<CodeSymbol>,
    pub related_tests: Vec<CodeSymbol>,
}

/// Résultat individuel d'une recherche sémantique sur le graphe de code.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SemanticCodeHit {
    pub symbol: CodeSymbol,
    pub score: f32,
}

/// Résultat agrégé de `graph_semantic_search` (Qdrant + filtres `repo_id`/`language`/`path_prefix`, avec repli SQLite).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SemanticCodeSearchResult {
    pub source: &'static str,
    pub project_id: String,
    pub query: String,
    pub hits: Vec<SemanticCodeHit>,
}

type GitVaultLock = Arc<tokio::sync::Mutex<()>>;
type GitVaultLockMap = Arc<Mutex<HashMap<(String, String), GitVaultLock>>>;
type CachedGitNoteRow = (String, String, u64);
type CachedGitNotesPage = (usize, Vec<CachedGitNoteRow>);

/// Orchestrateur de la mémoire vectorielle Qdrant + graphe SQLite.
#[derive(Clone)]
pub struct MemoryEngine {
    pub(crate) db: Database,
    pub(crate) packs: PackStore,
    pub(crate) codegraph: CodeGraphEngine,
    pub(crate) qdrant: QdrantClient,
    pub(crate) viz_cache: VizMemoryCache,
    git_vault_locks: GitVaultLockMap,
}

impl MemoryEngine {
    pub fn new(
        db: Database,
        packs: impl Into<PackStore>,
        codegraph: CodeGraphEngine,
        qdrant_url: &str,
    ) -> Result<Self, MemoryError> {
        let qdrant = QdrantClient::new(qdrant_url)?;
        Ok(Self {
            db,
            packs: packs.into(),
            codegraph,
            qdrant,
            viz_cache: VizMemoryCache::default(),
            git_vault_locks: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    fn git_vault_lock(&self, project_id: &str, vault_id: &str) -> GitVaultLock {
        let key = (project_id.to_string(), vault_id.to_string());
        match self.git_vault_locks.lock() {
            Ok(mut guard) => {
                let entry = guard
                    .entry(key)
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())));
                Arc::clone(entry)
            }
            Err(_) => Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Résout le répertoire vault à indexer : utilise `requested` si fourni, sinon `pack.vault_dir`.
    /// Rejette tout composant `..` (anti-path-traversal).
    pub fn resolve_vault_dir(
        &self,
        project_id: &str,
        requested: Option<&Path>,
    ) -> Result<PathBuf, MemoryError> {
        let pack = self.require_pack(project_id)?;
        let candidate = match requested {
            Some(path) if !path.as_os_str().is_empty() => {
                for comp in path.components() {
                    if matches!(comp, Component::ParentDir) {
                        return Err(MemoryError::InvalidVaultPath(path.display().to_string()));
                    }
                }
                path.to_path_buf()
            }
            _ => pack
                .vault_dir
                .clone()
                .ok_or_else(|| MemoryError::VaultDirNotConfigured(project_id.to_string()))?,
        };
        Ok(candidate)
    }

    /// Indexe un vault ciblé (`vault_id` ou `vault_dir`), ou tous les vaults déclarés du projet (`all` ou multi-vaults).
    pub async fn index_vault_target(
        &self,
        actor: &ActorContext,
        project_id: &str,
        vault_id: Option<&str>,
        requested_dir: Option<&Path>,
        all: bool,
    ) -> Result<VaultIndexReport, MemoryError> {
        let pack = self.require_pack(project_id)?;

        // 1. Chemin explicite fourni (rétrocompatibilité tests & CLI `--vault-dir`)
        if let Some(path) = requested_dir.filter(|p| !p.as_os_str().is_empty()) {
            for comp in path.components() {
                if matches!(comp, Component::ParentDir) {
                    return Err(MemoryError::InvalidVaultPath(path.display().to_string()));
                }
            }
            let target = ResolvedVault::local(
                vault_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("default"),
                "Vault explicite",
                path.to_path_buf(),
                "docs",
            );
            return self.index_vault_list(actor, &pack, &[target], false).await;
        }

        // 2. Vault nommé spécifique
        if let Some(vid) = vault_id.map(str::trim).filter(|s| !s.is_empty()) {
            let target =
                pack.find_vault(vid)
                    .cloned()
                    .ok_or_else(|| MemoryError::VaultNotFound {
                        project_id: project_id.to_string(),
                        vault_id: vid.to_string(),
                    })?;
            return self.index_vault_list(actor, &pack, &[target], false).await;
        }

        // 3. Tous les vaults déclarés du projet (ou unique vault par défaut)
        if pack.vaults.is_empty() {
            return Err(MemoryError::VaultDirNotConfigured(project_id.to_string()));
        }
        let multi = all || pack.vaults.len() > 1;
        self.index_vault_list(actor, &pack, &pack.vaults, multi)
            .await
    }

    /// Variante ergonomique utilisant `pack.yaml` (`vaults:` ou `vault_dir:`) lorsque `requested` est `None`.
    pub async fn index_vault_resolved(
        &self,
        actor: &ActorContext,
        project_id: &str,
        requested: Option<&Path>,
    ) -> Result<VaultIndexReport, MemoryError> {
        self.index_vault_target(actor, project_id, None, requested, false)
            .await
    }

    /// Indexe un vault Obsidian dans Qdrant (hors `90-Archives/` et `99-Pieces-jointes/`, D004)
    /// avec versionnement par empreinte modèle et bascule atomique d'alias (D006).
    pub async fn index_vault(
        &self,
        actor: &ActorContext,
        project_id: &str,
        vault_dir: &Path,
    ) -> Result<VaultIndexReport, MemoryError> {
        let pack = self.require_pack(project_id)?;
        let target = ResolvedVault::local(
            "default",
            "Vault principal",
            vault_dir.to_path_buf(),
            "docs",
        );
        self.index_vault_list(actor, &pack, &[target], false).await
    }

    /// Synchronise un vault Git natif (D012 : `git ls-remote` puis clone superficiel borné dans un
    /// `EphemeralWorkspace` détruit au `Drop`, jeton résolu via `<token_env>_FILE` en priorité D010)
    /// vers le cache SQLite WAL `vault_notes_cache` (lecture `< 1 ms` pour `vault_list`/`vault_read`).
    pub async fn sync_git_vault(
        &self,
        project_id: &str,
        vault: &ResolvedVault,
        force: bool,
    ) -> Result<GitVaultSyncReport, MemoryError> {
        let Some(git_url) = vault.git_url.as_deref() else {
            return Err(MemoryError::InvalidInput(format!(
                "le vault '{}' n'est pas un vault Git natif",
                vault.id
            )));
        };

        // Déduplication par (project_id, vault_id) : évite les clones parallèles redondants (H4).
        let vault_mutex = self.git_vault_lock(project_id, &vault.id);
        let _sync_guard = vault_mutex.lock().await;

        let res = self
            .sync_git_vault_locked(project_id, vault, git_url, force)
            .await;
        if let Err(ref err) = res {
            let _ = self.record_git_vault_error(project_id, vault, git_url, &err.to_string());
        }
        res
    }

    async fn sync_git_vault_locked(
        &self,
        project_id: &str,
        vault: &ResolvedVault,
        git_url: &str,
        force: bool,
    ) -> Result<GitVaultSyncReport, MemoryError> {
        let token = match vault.token_env.as_deref() {
            Some(env_name) => crate::security::resolve_secret(env_name).map_err(|err| {
                tracing::warn!(
                    project_id,
                    vault_id = %vault.id,
                    token_env = %env_name,
                    error = %err,
                    "échec résolution secret vault Git (D010)"
                );
                MemoryError::GitVault(format!(
                    "secret '{env_name}' indisponible ou illisible (vérifiez {env_name}_FILE / {env_name}, D010)"
                ))
            })?,
            None => None,
        };

        let prev_state = self.read_git_vault_sync_state(project_id, &vault.id)?;
        let prev_sha = prev_state
            .as_ref()
            .map(|(sha, _, _)| sha.clone())
            .unwrap_or_default();
        let prev_notes_count = prev_state.as_ref().map_or(0usize, |(_, cnt, _)| *cnt);

        let remote_sha = crate::forge::git_ls_remote_head_async(
            git_url,
            None,
            vault.branch.as_deref(),
            token.as_deref(),
            GIT_VAULT_LS_REMOTE_TIMEOUT_SECS,
        )
        .await
        .map_err(MemoryError::GitVault)?;

        if !force
            && prev_notes_count > 0
            && !prev_sha.is_empty()
            && remote_sha.as_deref() == Some(prev_sha.as_str())
        {
            return Ok(GitVaultSyncReport {
                project_id: project_id.to_string(),
                vault_id: vault.id.clone(),
                commit_sha: prev_sha,
                notes_cached: prev_notes_count,
                skipped_unchanged: true,
            });
        }

        let ws = crate::forge::EphemeralWorkspace::create(
            self.codegraph.work_dir(),
            project_id,
            &format!("vault-{}", vault.id),
        )
        .map_err(|e| MemoryError::GitVault(e.to_string()))?;

        crate::forge::git_shallow_clone_into_async(
            git_url,
            None,
            vault.branch.as_deref(),
            token.as_deref(),
            ws.path(),
            GIT_VAULT_CLONE_TIMEOUT_SECS,
        )
        .await
        .map_err(MemoryError::GitVault)?;

        let ws_path = ws.path().to_path_buf();
        let subdir_owned = vault.subdir.clone();
        let vid_owned = vault.id.clone();

        let (resolved_sha, notes) = tokio::task::spawn_blocking(
            move || -> Result<(String, Vec<CachedVaultNoteRow>), MemoryError> {
                let sha = remote_sha.unwrap_or_else(|| read_local_git_head(&ws_path));
                let scan_root = match subdir_owned.as_deref() {
                    Some(sub) => {
                        let joined = ws_path.join(sub);
                        let canon_ws = std::fs::canonicalize(&ws_path)?;
                        if !joined.is_dir() {
                            return Err(MemoryError::GitVault(format!(
                                "sous-répertoire '{sub}' introuvable dans le dépôt vault '{vid_owned}'"
                            )));
                        }
                        let canon_sub = std::fs::canonicalize(&joined)?;
                        if !canon_sub.starts_with(&canon_ws) {
                            return Err(MemoryError::InvalidVaultPath(sub.to_string()));
                        }
                        canon_sub
                    }
                    None => ws_path.clone(),
                };

                let files = discover_vault_markdown_files(&scan_root)?;
                let mut rows = Vec::with_capacity(files.len().min(MAX_GIT_VAULT_NOTES));
                let mut total_bytes: u64 = 0;
                for (rel, abs, size_bytes) in files {
                    if rows.len() >= MAX_GIT_VAULT_NOTES {
                        break;
                    }
                    if total_bytes.saturating_add(size_bytes) > MAX_GIT_VAULT_TOTAL_BYTES {
                        break;
                    }
                    let Ok(content) = std::fs::read_to_string(&abs) else {
                        continue;
                    };
                    total_bytes = total_bytes.saturating_add(size_bytes);
                    let title = extract_markdown_title_from_str(&content, &rel);
                    let mut hasher = Sha256::new();
                    hasher.update(content.as_bytes());
                    let sha_hex = hex::encode(hasher.finalize());
                    rows.push(CachedVaultNoteRow {
                        rel_path: rel,
                        title,
                        content,
                        size_bytes,
                        content_sha256: sha_hex,
                    });
                }
                Ok((sha, rows))
            },
        )
        .await
        .map_err(|e| MemoryError::GitVault(format!("lecture vault Git échouée : {e}")))??;

        // `ws` est détruit immédiatement ici (D012), avant l'écriture SQLite.
        drop(ws);

        let notes_cached = notes.len();
        self.replace_git_vault_cache(project_id, vault, git_url, &resolved_sha, &notes)?;
        Ok(GitVaultSyncReport {
            project_id: project_id.to_string(),
            vault_id: vault.id.clone(),
            commit_sha: resolved_sha,
            notes_cached,
            skipped_unchanged: false,
        })
    }

    fn record_git_vault_error(
        &self,
        project_id: &str,
        vault: &ResolvedVault,
        git_url: &str,
        err_msg: &str,
    ) -> Result<(), MemoryError> {
        let branch = vault.branch.as_deref().unwrap_or("");
        let short_err = truncate_chars(err_msg, 300);
        self.db.with_conn(|conn| -> Result<(), MemoryError> {
            conn.execute(
                "INSERT INTO vault_sync_state (project_id, vault_id, git_url, branch, commit_sha, notes_count, last_error, synced_at)
                 VALUES (?1, ?2, ?3, ?4, '', 0, ?5, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
                 ON CONFLICT(project_id, vault_id) DO UPDATE SET
                    last_error = excluded.last_error,
                    synced_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
                params![project_id, vault.id, git_url, branch, short_err],
            )
            .map_err(StorageError::from)?;
            Ok(())
        })
    }

    fn read_git_vault_sync_state(
        &self,
        project_id: &str,
        vault_id: &str,
    ) -> Result<Option<(String, usize, Option<String>)>, MemoryError> {
        self.db.with_conn(|conn| {
            let row: Option<(String, i64, Option<String>)> = conn
                .query_row(
                    "SELECT commit_sha, notes_count, last_error FROM vault_sync_state WHERE project_id = ?1 AND vault_id = ?2",
                    params![project_id, vault_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(StorageError::from)?;
            Ok(row.map(|(sha, cnt, err)| {
                (sha, usize::try_from(cnt.max(0)).unwrap_or(0), err)
            }))
        })
    }

    fn replace_git_vault_cache(
        &self,
        project_id: &str,
        vault: &ResolvedVault,
        git_url: &str,
        commit_sha: &str,
        notes: &[CachedVaultNoteRow],
    ) -> Result<(), MemoryError> {
        let branch = vault.branch.as_deref().unwrap_or("");
        let notes_count = i64::try_from(notes.len()).unwrap_or(i64::MAX);
        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            tx.execute(
                "DELETE FROM vault_notes_cache WHERE project_id = ?1 AND vault_id = ?2",
                params![project_id, vault.id],
            )
            .map_err(StorageError::from)?;
            {
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT INTO vault_notes_cache
                         (project_id, vault_id, rel_path, title, content, size_bytes, content_sha256, commit_sha)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    )
                    .map_err(StorageError::from)?;
                for n in notes {
                    let size_i64 = i64::try_from(n.size_bytes).unwrap_or(i64::MAX);
                    stmt.execute(params![
                        project_id,
                        vault.id,
                        n.rel_path,
                        n.title,
                        n.content,
                        size_i64,
                        n.content_sha256,
                        commit_sha,
                    ])
                    .map_err(StorageError::from)?;
                }
            }
            tx.execute(
                "INSERT INTO vault_sync_state (project_id, vault_id, git_url, branch, commit_sha, notes_count, last_error, synced_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
                 ON CONFLICT(project_id, vault_id) DO UPDATE SET
                    git_url = excluded.git_url,
                    branch = excluded.branch,
                    commit_sha = excluded.commit_sha,
                    notes_count = excluded.notes_count,
                    last_error = NULL,
                    synced_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
                params![project_id, vault.id, git_url, branch, commit_sha, notes_count],
            )
            .map_err(StorageError::from)?;
            let mut all_chunks = Vec::new();
            let cfg = ChunkConfig::default();
            for n in notes {
                all_chunks.extend(chunk_markdown(&n.rel_path, &n.content, &cfg));
            }
            replace_vault_chunks_tx(&tx, project_id, &vault.id, &vault.role, commit_sha, &all_chunks)?;
            tx.commit().map_err(StorageError::from)?;
            Ok(())
        })
    }

    fn collect_cached_git_vault_chunks(
        &self,
        project_id: &str,
        vault_id: &str,
    ) -> Result<Vec<MarkdownChunk>, MemoryError> {
        let rows: Vec<(String, String)> =
            self.db
                .with_conn(|conn| -> Result<Vec<(String, String)>, MemoryError> {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT rel_path, content FROM vault_notes_cache
                             WHERE project_id = ?1 AND vault_id = ?2
                             ORDER BY rel_path ASC
                             LIMIT ?3",
                        )
                        .map_err(StorageError::from)?;
                    let limit_i64 = i64::try_from(MAX_GIT_VAULT_NOTES).unwrap_or(2_000);
                    let mapped = stmt
                        .query_map(params![project_id, vault_id, limit_i64], |r| {
                            Ok((r.get(0)?, r.get(1)?))
                        })
                        .map_err(StorageError::from)?;
                    let mut out = Vec::new();
                    for item in mapped {
                        out.push(item.map_err(StorageError::from)?);
                    }
                    Ok(out)
                })?;
        let mut chunks = Vec::new();
        let cfg = ChunkConfig::default();
        for (rel_path, content) in rows {
            chunks.extend(chunk_markdown(&rel_path, &content, &cfg));
        }
        Ok(chunks)
    }

    /// Synchronise l'index SQLite FTS5 (`vault_chunks` + `vault_chunks_fts`) d'un vault
    /// (fonctionne même lorsque `docs_embeddings` est `off`, D029).
    pub fn sync_vault_fts_chunks(
        &self,
        project_id: &str,
        vault: &ResolvedVault,
        commit_sha: &str,
        chunks: &[MarkdownChunk],
    ) -> Result<(), MemoryError> {
        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            replace_vault_chunks_tx(&tx, project_id, &vault.id, &vault.role, commit_sha, chunks)?;
            tx.commit().map_err(StorageError::from)?;
            Ok(())
        })
    }

    async fn index_vault_list(
        &self,
        actor: &ActorContext,
        pack: &LoadedPack,
        targets: &[ResolvedVault],
        is_multi: bool,
    ) -> Result<VaultIndexReport, MemoryError> {
        let project_id = pack.project_id.as_str();
        for v in targets {
            if !v.is_git() && !v.path.is_dir() {
                return Err(MemoryError::MissingVaultDir(v.path.clone()));
            }
        }
        // Synchroniser d'abord tout vault Git natif dans le cache SQLite WAL (D012)
        // et indexer les chunks FTS5 des vaults locaux afin que `memory_search` dispose
        // immédiatement du canal lexical BM25 même si `docs_embeddings` vaut `off` (D029).
        for v in targets {
            if v.is_git() {
                self.sync_git_vault(project_id, v, false).await?;
            } else {
                let local_chunks = collect_vault_chunks(&v.path)?;
                self.sync_vault_fts_chunks(project_id, v, "", &local_chunks)?;
            }
        }

        let embedder = EmbeddingClient::from_profile(pack.inference.docs_embeddings.clone())?;
        if !embedder.is_enabled() {
            return Err(MemoryError::Inference(InferenceError::Disabled));
        }

        let alias = qdrant_collection_alias(project_id, "docs");
        let model_fp = embedder.model_fingerprint().to_string();
        let active_collection = format!("{alias}__{model_fp}");

        let mut total_files = 0usize;
        let mut total_chunks = 0usize;
        let mut any_model_switched = false;
        let mut summaries = Vec::with_capacity(targets.len());

        for vault in targets {
            let cursor_id = if vault.id == "default" {
                "vault".to_string()
            } else {
                format!("vault:{}", vault.id)
            };
            let prev_cursor = self.read_cursor(project_id, &cursor_id)?;
            let model_switched = prev_cursor
                .as_ref()
                .is_some_and(|c| c.model_fingerprint != model_fp);
            any_model_switched |= model_switched;

            let commit_sha = if vault.is_git() {
                self.read_git_vault_sync_state(project_id, &vault.id)?
                    .map(|(sha, _, _)| sha)
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let chunks = if vault.is_git() {
                self.collect_cached_git_vault_chunks(project_id, &vault.id)?
            } else {
                collect_vault_chunks(&vault.path)?
            };
            let vault_hash = hash_vault_chunks(&chunks);

            if !model_switched
                && prev_cursor
                    .as_ref()
                    .is_some_and(|c| c.last_fingerprint == vault_hash)
            {
                summaries.push(VaultSingleIndexSummary {
                    vault_id: vault.id.clone(),
                    vault_name: vault.name.clone(),
                    role: vault.role.clone(),
                    files_indexed: 0,
                    chunks_upserted: 0,
                    skipped_unchanged: true,
                });
                continue;
            }

            let mut points = Vec::with_capacity(chunks.len());
            let mut vector_size = pack.inference.docs_embeddings.dimensions.unwrap_or(0);

            for batch in chunks.chunks(EMBED_BATCH_SIZE) {
                let texts: Vec<String> = batch
                    .iter()
                    .map(|c| format!("{} — {}\n{}", c.rel_path, c.section_path, c.body))
                    .collect();
                let vectors = embedder.embed_batch(&texts).await?;
                for (chunk, vec) in batch.iter().zip(vectors) {
                    if vector_size == 0 {
                        vector_size = vec.len();
                    }
                    let key = if vault.id == "default" {
                        format!("{}#{}#{}", chunk.rel_path, chunk.heading, chunk.chunk_idx)
                    } else {
                        format!(
                            "{}:{}#{}#{}",
                            vault.id, chunk.rel_path, chunk.heading, chunk.chunk_idx
                        )
                    };
                    let id = deterministic_point_uuid(&alias, &key);
                    let doc_type = chunk.meta.doc_type.as_deref().unwrap_or("");
                    let updated_at = chunk.meta.effective_updated().unwrap_or("");
                    points.push(QdrantPoint {
                        id,
                        vector: vec,
                        payload: json!({
                            "project_id": project_id,
                            "source_kind": "vault",
                            "vault_id": vault.id,
                            "vault_role": vault.role,
                            "path": chunk.rel_path,
                            "heading": chunk.heading,
                            "section_path": chunk.section_path,
                            "chunk_idx": chunk.chunk_idx,
                            "start_line": chunk.start_line,
                            "end_line": chunk.end_line,
                            "commit_sha": commit_sha,
                            "doc_type": doc_type,
                            "doc_status": chunk.meta.status.as_str(),
                            "updated_at": updated_at,
                            "superseded_by": chunk.meta.superseded_by,
                            "authority_weight": chunk.authority_weight,
                            "excerpt": excerpt_whole_words(&chunk.body, 360),
                        }),
                    });
                }
            }

            if vector_size > 0 {
                self.qdrant
                    .ensure_collection(&active_collection, vector_size)
                    .await?;
                self.qdrant
                    .upsert_points(&active_collection, &points)
                    .await?;
                self.qdrant
                    .switch_alias_atomic(&alias, &active_collection)
                    .await?;
            }

            let files_count = chunks
                .iter()
                .map(|c| c.rel_path.as_str())
                .collect::<BTreeSet<_>>()
                .len();

            self.record_cursor_and_audit(
                actor,
                pack,
                CursorUpdate {
                    source_id: &cursor_id,
                    source_kind: "vault",
                    alias: &alias,
                    active_collection: &active_collection,
                    model_fp: &model_fp,
                    last_fp: &vault_hash,
                    audit_action: "vault_indexed",
                    details_json: &json!({
                        "vault_id": vault.id,
                        "files": files_count,
                        "chunks": points.len(),
                        "model_switched": model_switched,
                    })
                    .to_string(),
                },
            )?;

            total_files += files_count;
            total_chunks += points.len();
            summaries.push(VaultSingleIndexSummary {
                vault_id: vault.id.clone(),
                vault_name: vault.name.clone(),
                role: vault.role.clone(),
                files_indexed: files_count,
                chunks_upserted: points.len(),
                skipped_unchanged: false,
            });
        }

        let single_vault_id = if !is_multi && targets.len() == 1 {
            targets.first().map(|v| v.id.clone())
        } else {
            None
        };

        Ok(VaultIndexReport {
            project_id: project_id.to_string(),
            vault_id: single_vault_id,
            collection_alias: alias,
            active_collection,
            model_fingerprint: model_fp,
            model_switched: any_model_switched,
            files_indexed: total_files,
            chunks_upserted: total_chunks,
            vaults: summaries,
        })
    }

    /// Variante asynchrone de [`Self::list_vault_notes`] : synchronise à la demande (D012)
    /// tout vault Git natif non encore présent en cache (ou si `refresh == true`).
    pub async fn list_vault_notes_synced(
        &self,
        project_id: &str,
        vault_id: Option<&str>,
        prefix: Option<&str>,
        limit: usize,
        refresh: bool,
    ) -> Result<VaultListResult, MemoryError> {
        let pack = self.require_pack(project_id)?;
        let selected: Vec<ResolvedVault> = match vault_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(vid) => {
                let found =
                    pack.find_vault(vid)
                        .cloned()
                        .ok_or_else(|| MemoryError::VaultNotFound {
                            project_id: project_id.to_string(),
                            vault_id: vid.to_string(),
                        })?;
                vec![found]
            }
            None => pack.vaults.clone(),
        };
        let is_single_explicit = vault_id.map(str::trim).is_some_and(|s| !s.is_empty());
        for vault in &selected {
            if vault.is_git() {
                let needs_sync = refresh
                    || self
                        .read_git_vault_sync_state(project_id, &vault.id)?
                        .is_none_or(|(sha, cnt, _)| sha.is_empty() && cnt == 0);
                if needs_sync {
                    // `force = false` même sur `refresh = true` : vérifie `ls-remote`, ne re-clone
                    // que si le HEAD distant a changé (D012/D015).
                    if let Err(err) = self.sync_git_vault(project_id, vault, false).await {
                        if is_single_explicit && selected.len() == 1 {
                            return Err(err);
                        }
                        tracing::warn!(
                            project_id,
                            vault_id = %vault.id,
                            error = %err,
                            "synchronisation vault Git échouée (mode dégradé multi-vault)"
                        );
                    }
                }
            }
        }
        self.list_vault_notes(project_id, vault_id, prefix, limit)
    }

    /// Variante asynchrone de [`Self::read_vault_note`] : synchronise à la demande (D012)
    /// un vault Git natif si son cache SQLite est vide (ou si `refresh == true`).
    pub async fn read_vault_note_synced(
        &self,
        project_id: &str,
        vault_id: Option<&str>,
        note_path: &str,
        max_bytes: Option<usize>,
        refresh: bool,
    ) -> Result<VaultNoteContent, MemoryError> {
        let pack = self.require_pack(project_id)?;
        let vault = match vault_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(vid) => {
                pack.find_vault(vid)
                    .cloned()
                    .ok_or_else(|| MemoryError::VaultNotFound {
                        project_id: project_id.to_string(),
                        vault_id: vid.to_string(),
                    })?
            }
            None => pack
                .vaults
                .first()
                .cloned()
                .ok_or_else(|| MemoryError::VaultDirNotConfigured(project_id.to_string()))?,
        };
        if vault.is_git() {
            let needs_sync = refresh
                || self
                    .read_git_vault_sync_state(project_id, &vault.id)?
                    .is_none_or(|(sha, cnt, _)| sha.is_empty() && cnt == 0);
            if needs_sync {
                self.sync_git_vault(project_id, &vault, false).await?;
            }
        }
        self.read_vault_note(project_id, vault_id, note_path, max_bytes)
    }

    /// Liste les vaults déclarés et leurs notes Markdown (filtrables par `vault_id` et `prefix`, anti-traversal).
    pub fn list_vault_notes(
        &self,
        project_id: &str,
        vault_id: Option<&str>,
        prefix: Option<&str>,
        limit: usize,
    ) -> Result<VaultListResult, MemoryError> {
        let pack = self.require_pack(project_id)?;
        let cap = limit.clamp(1, 500);

        let clean_prefix = match prefix.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => Some(sanitize_relative_vault_prefix(p)?),
            None => None,
        };

        let mut all_vaults = Vec::with_capacity(pack.vaults.len());
        for v in &pack.vaults {
            if v.is_git() {
                let sync_state = self.read_git_vault_sync_state(project_id, &v.id)?;
                let (available, commit_sha, last_error) = match sync_state {
                    Some((sha, cnt, err)) => {
                        let ok = cnt > 0 || (!sha.is_empty() && err.is_none());
                        (ok, (!sha.is_empty()).then_some(sha), err)
                    }
                    None => (false, None, None),
                };
                all_vaults.push(VaultSummary {
                    id: v.id.clone(),
                    name: v.name.clone(),
                    role: v.role.clone(),
                    available,
                    source: Some("git".to_string()),
                    commit_sha,
                    last_error,
                });
            } else {
                all_vaults.push(VaultSummary {
                    id: v.id.clone(),
                    name: v.name.clone(),
                    role: v.role.clone(),
                    available: v.path.is_dir(),
                    source: Some("local".to_string()),
                    commit_sha: None,
                    last_error: None,
                });
            }
        }

        let selected: Vec<&ResolvedVault> = match vault_id.map(str::trim).filter(|s| !s.is_empty())
        {
            Some(vid) => {
                let found = pack
                    .find_vault(vid)
                    .ok_or_else(|| MemoryError::VaultNotFound {
                        project_id: project_id.to_string(),
                        vault_id: vid.to_string(),
                    })?;
                vec![found]
            }
            None => pack.vaults.iter().collect(),
        };

        let mut notes = Vec::new();
        let mut total_notes = 0usize;
        let mut truncated = false;

        for vault in selected {
            if vault.is_git() {
                let remaining = cap.saturating_sub(notes.len());
                let (vault_total, cached) = self.list_cached_git_vault_notes(
                    project_id,
                    &vault.id,
                    clean_prefix.as_deref(),
                    remaining,
                )?;
                total_notes += vault_total;
                if vault_total > cached.len() {
                    truncated = true;
                }
                for (rel, title, size_bytes) in cached {
                    notes.push(VaultNoteEntry {
                        vault_id: vault.id.clone(),
                        vault_name: vault.name.clone(),
                        role: vault.role.clone(),
                        path: rel,
                        title,
                        size_bytes,
                    });
                }
                continue;
            }
            if !vault.path.is_dir() {
                continue;
            }
            let files = discover_vault_markdown_files(&vault.path)?;
            for (rel, abs, size_bytes) in files {
                if let Some(ref pfx) = clean_prefix {
                    if !rel.starts_with(pfx.as_str()) {
                        continue;
                    }
                }
                total_notes += 1;
                if notes.len() < cap {
                    let title = extract_markdown_title(&abs, &rel);
                    notes.push(VaultNoteEntry {
                        vault_id: vault.id.clone(),
                        vault_name: vault.name.clone(),
                        role: vault.role.clone(),
                        path: rel,
                        title,
                        size_bytes,
                    });
                } else {
                    truncated = true;
                }
            }
        }

        Ok(VaultListResult {
            project_id: project_id.to_string(),
            vaults: all_vaults,
            notes,
            total_notes,
            truncated,
        })
    }

    fn list_cached_git_vault_notes(
        &self,
        project_id: &str,
        vault_id: &str,
        prefix: Option<&str>,
        limit: usize,
    ) -> Result<CachedGitNotesPage, MemoryError> {
        let limit_i64 = i64::try_from(limit).unwrap_or(0);
        let like_pattern = prefix.map(|p| {
            let escaped = p
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            format!("{escaped}%")
        });
        self.db.with_conn(|conn| {
            let total_i64: i64 = if let Some(ref pat) = like_pattern {
                conn.query_row(
                    "SELECT COUNT(1) FROM vault_notes_cache
                     WHERE project_id = ?1 AND vault_id = ?2 AND rel_path LIKE ?3 ESCAPE '\\'",
                    params![project_id, vault_id, pat],
                    |r| r.get(0),
                )
                .map_err(StorageError::from)?
            } else {
                conn.query_row(
                    "SELECT COUNT(1) FROM vault_notes_cache
                     WHERE project_id = ?1 AND vault_id = ?2",
                    params![project_id, vault_id],
                    |r| r.get(0),
                )
                .map_err(StorageError::from)?
            };
            let total = usize::try_from(total_i64.max(0)).unwrap_or(0);
            if limit_i64 <= 0 || total == 0 {
                return Ok((total, Vec::new()));
            }
            let mut out = Vec::with_capacity(limit.min(total));
            if let Some(ref pat) = like_pattern {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT rel_path, title, size_bytes FROM vault_notes_cache
                         WHERE project_id = ?1 AND vault_id = ?2 AND rel_path LIKE ?3 ESCAPE '\\'
                         ORDER BY rel_path ASC
                         LIMIT ?4",
                    )
                    .map_err(StorageError::from)?;
                let mapped = stmt
                    .query_map(params![project_id, vault_id, pat, limit_i64], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                        ))
                    })
                    .map_err(StorageError::from)?;
                for row in mapped {
                    let (rel, title, size_i64) = row.map_err(StorageError::from)?;
                    out.push((rel, title, u64::try_from(size_i64.max(0)).unwrap_or(0)));
                }
            } else {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT rel_path, title, size_bytes FROM vault_notes_cache
                         WHERE project_id = ?1 AND vault_id = ?2
                         ORDER BY rel_path ASC
                         LIMIT ?3",
                    )
                    .map_err(StorageError::from)?;
                let mapped = stmt
                    .query_map(params![project_id, vault_id, limit_i64], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                        ))
                    })
                    .map_err(StorageError::from)?;
                for row in mapped {
                    let (rel, title, size_i64) = row.map_err(StorageError::from)?;
                    out.push((rel, title, u64::try_from(size_i64.max(0)).unwrap_or(0)));
                }
            }
            Ok((total, out))
        })
    }

    /// Lit en toute sécurité une note Markdown d'un vault déclaré (anti-path-traversal + anti-symlink escape).
    pub fn read_vault_note(
        &self,
        project_id: &str,
        vault_id: Option<&str>,
        note_path: &str,
        max_bytes: Option<usize>,
    ) -> Result<VaultNoteContent, MemoryError> {
        let pack = self.require_pack(project_id)?;
        let vault = match vault_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(vid) => pack
                .find_vault(vid)
                .ok_or_else(|| MemoryError::VaultNotFound {
                    project_id: project_id.to_string(),
                    vault_id: vid.to_string(),
                })?,
            None => pack
                .vaults
                .first()
                .ok_or_else(|| MemoryError::VaultDirNotConfigured(project_id.to_string()))?,
        };

        let clean_rel = sanitize_relative_note_path(note_path)?;
        let cap_bytes = max_bytes
            .unwrap_or(MAX_VAULT_FILE_BYTES as usize)
            .clamp(256, MAX_VAULT_FILE_BYTES as usize);

        if vault.is_git() {
            let row: Option<(String, i64)> = self.db.with_conn(|conn| {
                conn.query_row(
                    "SELECT content, size_bytes FROM vault_notes_cache
                     WHERE project_id = ?1 AND vault_id = ?2 AND rel_path = ?3",
                    params![project_id, vault.id, clean_rel],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(StorageError::from)
            })?;
            let Some((raw_content, size_i64)) = row else {
                return Err(MemoryError::NoteNotFound(clean_rel));
            };
            let size_bytes = u64::try_from(size_i64.max(0)).unwrap_or(raw_content.len() as u64);
            let raw_bytes = raw_content.as_bytes();
            let truncated = raw_bytes.len() > cap_bytes;
            let content = if truncated {
                let slice = raw_bytes.get(..cap_bytes).unwrap_or(raw_bytes);
                String::from_utf8_lossy(slice).into_owned()
            } else {
                raw_content
            };
            return Ok(VaultNoteContent {
                project_id: project_id.to_string(),
                vault_id: vault.id.clone(),
                vault_name: vault.name.clone(),
                role: vault.role.clone(),
                path: clean_rel,
                size_bytes,
                truncated,
                content,
            });
        }

        if !vault.path.is_dir() {
            return Err(MemoryError::MissingVaultDir(vault.path.clone()));
        }

        let candidate = vault.path.join(&clean_rel);
        if !candidate.exists() {
            return Err(MemoryError::NoteNotFound(clean_rel));
        }

        // Confinement canonique : empêche tout symlink d'échapper hors du répertoire du vault.
        let canon_root = std::fs::canonicalize(&vault.path)?;
        let canon_target = std::fs::canonicalize(&candidate)?;
        if !canon_target.starts_with(&canon_root) || !canon_target.is_file() {
            return Err(MemoryError::InvalidVaultPath(note_path.to_string()));
        }

        let meta = std::fs::metadata(&canon_target)?;
        let size_bytes = meta.len();

        let raw_bytes = std::fs::read(&canon_target)?;
        let truncated = raw_bytes.len() > cap_bytes;
        let slice = if truncated {
            raw_bytes.get(..cap_bytes).unwrap_or(&raw_bytes)
        } else {
            &raw_bytes
        };
        let content = String::from_utf8_lossy(slice).into_owned();

        Ok(VaultNoteContent {
            project_id: project_id.to_string(),
            vault_id: vault.id.clone(),
            vault_name: vault.name.clone(),
            role: vault.role.clone(),
            path: clean_rel,
            size_bytes,
            truncated,
            content,
        })
    }

    /// Synchronise les vecteurs code si et seulement si `code_embeddings` est actif pour ce projet.
    /// Ne bloque jamais l'indexation AST SQLite (D007) : renvoie `(report, warning)`.
    pub async fn sync_code_vectors_if_enabled(
        &self,
        actor: &ActorContext,
        project_id: &str,
        repo_id: &str,
    ) -> (Option<CodeSyncReport>, Option<String>) {
        let Ok(pack) = self.require_pack(project_id) else {
            return (None, None);
        };
        if !pack.inference.code_embeddings.is_enabled() {
            return (None, None);
        }
        match self.sync_code_vectors(actor, project_id, repo_id).await {
            Ok(rep) => (Some(rep), None),
            Err(err) => (None, Some(err.to_string())),
        }
    }

    /// Synchronise les vecteurs des `code_symbols` SQLite vers Qdrant (profil `code_embeddings`)
    /// par lots paginés bornés (D015) avec bascule atomique d'alias si le modèle a changé (D006, D007).
    pub async fn sync_code_vectors(
        &self,
        actor: &ActorContext,
        project_id: &str,
        repo_id: &str,
    ) -> Result<CodeSyncReport, MemoryError> {
        self.sync_code_vectors_with(actor, project_id, repo_id, &EmbedOptions::default(), None)
            .await
    }

    /// Variante de [`Self::sync_code_vectors`] avec plafonds (taille de lot, débit) et suivi
    /// d'avancement (pause, reprise, annulation) pour les jobs de réindexation V1.9.0.
    pub async fn sync_code_vectors_with(
        &self,
        actor: &ActorContext,
        project_id: &str,
        repo_id: &str,
        opts: &EmbedOptions,
        tracker: Option<&RepoTracker>,
    ) -> Result<CodeSyncReport, MemoryError> {
        let pack = self.require_pack(project_id)?;
        let embedder = EmbeddingClient::from_profile(pack.inference.code_embeddings.clone())?;
        if !embedder.is_enabled() {
            return Err(MemoryError::Inference(InferenceError::Disabled));
        }

        let alias = qdrant_collection_alias(project_id, "code");
        let model_fp = embedder.model_fingerprint().to_string();
        let active_collection = format!("{alias}__{model_fp}");

        let cursor_key = format!("codevec:{repo_id}");
        let prev_cursor = self.read_cursor(project_id, &cursor_key)?;
        let model_switched = prev_cursor
            .as_ref()
            .is_some_and(|c| c.model_fingerprint != model_fp);

        let mut total_synced = 0usize;
        let mut last_id = 0_i64;
        let mut vector_size = pack.inference.code_embeddings.dimensions.unwrap_or(0);
        let mut collection_ensured = false;
        let mut limiter = RateLimiter::new(opts.rate_per_minute);
        let batch_size = opts.batch_size.clamp(1, 256);
        if let Some(t) = tracker {
            let pending = self.count_symbols_to_embed(project_id, repo_id, model_switched)?;
            t.set_phase(ReindexPhase::Embeddings, pending);
        }

        // Pagination bornée (pages de 500 symboles, empreinte RAM constante D015)
        for _ in 0..opts.max_pages.max(1) {
            let symbols =
                self.load_symbols_to_embed_page(project_id, repo_id, model_switched, last_id)?;
            if symbols.is_empty() {
                break;
            }
            if let Some(last) = symbols.last() {
                last_id = last.id;
            }

            let mut points = Vec::with_capacity(symbols.len());
            let mut id_pairs: Vec<(i64, String)> = Vec::with_capacity(symbols.len());

            for batch in symbols.chunks(batch_size) {
                if let Some(t) = tracker {
                    t.check_async().await.map_err(interrupted)?;
                }
                limiter.wait().await;
                let texts: Vec<String> = batch
                    .iter()
                    .map(|s| {
                        let doc = s.doc_comment.as_deref().unwrap_or("");
                        format!(
                            "[{} | {}] {} {} {}\n{}",
                            s.language,
                            s.file_path,
                            s.kind.as_str(),
                            s.qualified_name,
                            s.signature,
                            doc
                        )
                    })
                    .collect();
                let vectors = embedder.embed_batch(&texts).await?;
                for (sym, vec) in batch.iter().zip(vectors) {
                    if vector_size == 0 {
                        vector_size = vec.len();
                    }
                    let point_id = deterministic_point_uuid(
                        &alias,
                        &format!("{}:{}", sym.repo_id, sym.qualified_name),
                    );
                    id_pairs.push((sym.id, point_id.clone()));
                    points.push(QdrantPoint {
                        id: point_id,
                        vector: vec,
                        payload: json!({
                            "project_id": project_id,
                            "repo_id": sym.repo_id,
                            "language": sym.language,
                            "kind": sym.kind.as_str(),
                            "symbol_id": sym.id,
                            "name": sym.name,
                            "qualified_name": sym.qualified_name,
                            "path": sym.file_path,
                            "start_line": sym.start_line,
                        }),
                    });
                }
            }

            if vector_size > 0 && !points.is_empty() {
                if !collection_ensured {
                    self.qdrant
                        .ensure_collection(&active_collection, vector_size)
                        .await?;
                    collection_ensured = true;
                }
                self.qdrant
                    .upsert_points(&active_collection, &points)
                    .await?;
            }

            self.db.with_conn(|conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(StorageError::from)?;
                let mut stmt = tx
                    .prepare_cached(
                        "UPDATE code_symbols SET qdrant_point_id = ?1 WHERE id = ?2 AND project_id = ?3",
                    )
                    .map_err(StorageError::from)?;
                for (sym_id, point_id) in &id_pairs {
                    stmt.execute(params![point_id, sym_id, project_id])
                        .map_err(StorageError::from)?;
                }
                drop(stmt);
                tx.commit().map_err(StorageError::from)?;
                Ok::<_, MemoryError>(())
            })?;

            total_synced += id_pairs.len();
            if let Some(t) = tracker {
                t.set_done(total_synced);
            }
            if symbols.len() < 500 {
                break;
            }
        }

        if total_synced == 0 && !model_switched {
            return Ok(CodeSyncReport {
                project_id: project_id.to_string(),
                repo_id: repo_id.to_string(),
                collection_alias: alias,
                active_collection,
                model_fingerprint: model_fp,
                model_switched: false,
                symbols_synced: 0,
            });
        }

        if collection_ensured {
            if let Some(t) = tracker {
                t.set_phase(ReindexPhase::Switch, 0);
            }
            self.qdrant
                .switch_alias_atomic(&alias, &active_collection)
                .await?;
        }

        self.record_cursor_and_audit(
            actor,
            &pack,
            CursorUpdate {
                source_id: &cursor_key,
                source_kind: "code",
                alias: &alias,
                active_collection: &active_collection,
                model_fp: &model_fp,
                last_fp: &format!("count:{total_synced}"),
                audit_action: "code_vectors_synced",
                details_json: &json!({
                    "repo_id": repo_id,
                    "symbols_synced": total_synced,
                    "model_switched": model_switched,
                })
                .to_string(),
            },
        )?;

        Ok(CodeSyncReport {
            project_id: project_id.to_string(),
            repo_id: repo_id.to_string(),
            collection_alias: alias,
            active_collection,
            model_fingerprint: model_fp,
            model_switched,
            symbols_synced: total_synced,
        })
    }

    /// Recherche hybride RRF (Qdrant cosinus + SQLite FTS5/BM25) sur le graphe de code avec
    /// filtres `repo_id`, `language` et `path_prefix` (repli FTS5/SQLite si embeddings `off`, D029).
    pub async fn semantic_code_search(
        &self,
        project_id: &str,
        query: &str,
        filter: SymbolSearchFilter<'_>,
        limit: usize,
    ) -> Result<SemanticCodeSearchResult, MemoryError> {
        let pack = self.require_pack(project_id)?;
        let cap = limit.clamp(1, 50);
        let norm_prefix = filter
            .path_prefix
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| p.replace('\\', "/").trim_start_matches('/').to_string());
        let norm_lang = filter
            .language
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let norm_repo = filter.repo_id.map(str::trim).filter(|s| !s.is_empty());

        let fetch_cap = (cap * 3).clamp(cap, 50);
        let lexical_hits: Vec<(CodeSymbol, f32)> = self
            .codegraph
            .search_symbols_fts_filtered(project_id, query, filter.clone(), fetch_cap)
            .unwrap_or_default()
            .into_iter()
            .filter(|(s, _)| s.kind != crate::codegraph::SymbolKind::Module)
            .collect();

        let mut vector_hits: Vec<SemanticCodeHit> = Vec::new();
        if pack.inference.code_embeddings.is_enabled() {
            if let Ok(embedder) =
                EmbeddingClient::from_profile(pack.inference.code_embeddings.clone())
            {
                if let Ok(vecs) = embedder.embed_batch(&[query.to_string()]).await {
                    if let Some(first) = vecs.first() {
                        let mut must = vec![json!({
                            "key": "project_id",
                            "match": { "value": project_id }
                        })];
                        if let Some(repo) = norm_repo {
                            must.push(json!({
                                "key": "repo_id",
                                "match": { "value": repo }
                            }));
                        }
                        if let Some(ref lang) = norm_lang {
                            must.push(json!({
                                "key": "language",
                                "match": { "value": lang }
                            }));
                        }
                        let qdrant_filter = json!({ "must": must });
                        let alias = qdrant_collection_alias(project_id, "code");
                        if let Ok(raw_hits) = self
                            .qdrant
                            .search(&alias, first, fetch_cap, Some(qdrant_filter))
                            .await
                        {
                            let mut seen = BTreeSet::new();
                            for hit in raw_hits {
                                let Some(qname) = hit
                                    .payload
                                    .get("qualified_name")
                                    .and_then(serde_json::Value::as_str)
                                else {
                                    continue;
                                };
                                let hit_repo = hit
                                    .payload
                                    .get("repo_id")
                                    .and_then(serde_json::Value::as_str)
                                    .or(norm_repo);
                                if let Ok(found) =
                                    self.codegraph.get_symbol(project_id, qname, hit_repo, 2)
                                {
                                    for sym in found {
                                        if let Some(repo) = norm_repo {
                                            if sym.repo_id != repo {
                                                continue;
                                            }
                                        }
                                        if let Some(ref lang) = norm_lang {
                                            if !sym.language.eq_ignore_ascii_case(lang) {
                                                continue;
                                            }
                                        }
                                        if let Some(ref pfx) = norm_prefix {
                                            if !sym.file_path.starts_with(pfx.as_str()) {
                                                continue;
                                            }
                                        }
                                        if seen.insert(sym.id) {
                                            vector_hits.push(SemanticCodeHit {
                                                symbol: sym,
                                                score: hit.score,
                                            });
                                            if vector_hits.len() >= fetch_cap {
                                                break;
                                            }
                                        }
                                    }
                                }
                                if vector_hits.len() >= fetch_cap {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        if !vector_hits.is_empty() {
            let fused = fuse_code_hits_rrf(&lexical_hits, &vector_hits, cap);
            return Ok(SemanticCodeSearchResult {
                source: "qdrant_semantic",
                project_id: project_id.to_string(),
                query: query.to_string(),
                hits: fused,
            });
        }

        let hits = lexical_hits
            .into_iter()
            .take(cap)
            .map(|(symbol, score)| SemanticCodeHit { symbol, score })
            .collect();
        Ok(SemanticCodeSearchResult {
            source: "codegraph_sqlite_fallback",
            project_id: project_id.to_string(),
            query: query.to_string(),
            hits,
        })
    }

    /// Recherche hybride RRF (SQLite FTS5/BM25 + Qdrant cosinus) sur vaults Obsidian + code,
    /// enrichie du voisinage tests SQLite (`code_edges`).
    pub async fn hybrid_search(
        &self,
        project_id: &str,
        query: &str,
        limit: usize,
    ) -> Result<HybridSearchResult, MemoryError> {
        self.hybrid_search_filtered(project_id, query, &MemorySearchFilter::default(), limit)
            .await
    }

    /// Variante de [`Self::hybrid_search`] avec filtres structurés Niveau 6 (`repo_id`, `vault_id`,
    /// `vault_role`, `language`, `path_prefix`, `doc_type`, `include_superseded`) et fusion RRF (D029).
    pub async fn hybrid_search_filtered(
        &self,
        project_id: &str,
        query: &str,
        filter: &MemorySearchFilter<'_>,
        limit: usize,
    ) -> Result<HybridSearchResult, MemoryError> {
        let pack = self.require_pack(project_id)?;
        let cap = limit.clamp(1, 20);
        let vault_cap = cap.min(10);
        let fetch_cap = (cap * 3).clamp(cap, 30);

        // 1. Canal Vault : fusion parallèle SQLite FTS5/BM25 + Qdrant cosinus -> RRF + autorité.
        self.ensure_local_vaults_fts_indexed(&pack);
        let fts_vault_hits = self.search_vault_fts(&pack, query, filter, fetch_cap);
        let vec_vault_hits = self
            .search_vault_hits_filtered(&pack, query, filter, fetch_cap, 0.0)
            .await;
        let vault_hits = fuse_vault_hits_rrf(&fts_vault_hits, &vec_vault_hits, vault_cap);

        // 2. Canal Code : fusion parallèle SQLite FTS5/BM25 + Qdrant cosinus -> RRF.
        let sym_filter = SymbolSearchFilter {
            repo_id: filter.repo_id,
            language: filter.language,
            path_prefix: filter.path_prefix,
        };
        let fts_code_hits: Vec<(CodeSymbol, f32)> = self
            .codegraph
            .search_symbols_fts_filtered(project_id, query, sym_filter, fetch_cap)
            .unwrap_or_default()
            .into_iter()
            .filter(|(s, _)| s.kind != crate::codegraph::SymbolKind::Module)
            .collect();

        let repo_slice: Vec<String> = filter
            .repo_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|r| vec![r.to_string()])
            .unwrap_or_default();
        let lang_owned = filter
            .language
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let lang_slice: Vec<&str> = lang_owned.iter().map(String::as_str).collect();
        let code_vec_filter = CodeVectorFilter {
            repo_ids: &repo_slice,
            languages: &lang_slice,
            min_score: 0.0,
        };
        let norm_prefix = filter
            .path_prefix
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| p.replace('\\', "/").trim_start_matches('/').to_string());
        let vec_code_hits: Vec<SemanticCodeHit> = self
            .search_code_hits_scored(&pack, query, fetch_cap, &code_vec_filter)
            .await
            .into_iter()
            .filter(|h| {
                norm_prefix
                    .as_deref()
                    .is_none_or(|pfx| h.symbol.file_path.starts_with(pfx))
            })
            .collect();

        let mut code_symbols: Vec<CodeSymbol> =
            fuse_code_hits_rrf(&fts_code_hits, &vec_code_hits, cap)
                .into_iter()
                .map(|h| h.symbol)
                .collect();

        if code_symbols.is_empty() && filter.path_prefix.is_none() {
            if let Ok(Some(slice)) = self.codegraph.build_context_slice_filtered(
                project_id,
                query,
                cap,
                &repo_slice,
                &lang_slice,
            ) {
                code_symbols = slice.symbols;
            }
        }

        let related_tests = self.collect_related_tests(project_id, &code_symbols);
        let source = if !vault_hits.is_empty() || pack.inference.code_embeddings.is_enabled() {
            "hybrid_qdrant_sqlite"
        } else {
            "codegraph_sqlite"
        };

        Ok(HybridSearchResult {
            source,
            vault_hits,
            symbols: code_symbols,
            related_tests,
        })
    }

    /// Reconstitue l'historique chronologique complet et vérifiable d'un sujet (`knowledge_timeline`,
    /// D029 Lot 3 / réponse au test Niveau 7) :
    /// - notes et décisions du vault (incluant `superseded` pour tracer les avenants/remplacements)
    ///   avec citations exactes (`start_line..=end_line`, `commit_sha`, `section_path`, `score_breakdown`) ;
    /// - tâches Trimtab, preuves de portes vérifiées (`task_evidences`) et symboles liés (`task_symbol_links`) ;
    /// - symboles de code correspondants ;
    /// - synthèse de l'autorité en vigueur (`current_authority_summary`) et empreinte SHA-256 `bundle_sha256`
    ///   signable en PQC hybride par `Trimtab-Enterprise`.
    pub async fn build_knowledge_timeline(
        &self,
        project_id: &str,
        query: &str,
        limit: usize,
    ) -> Result<KnowledgeTimeline, MemoryError> {
        let _pack = self.require_pack(project_id)?;
        let q = query.trim();
        if q.is_empty() {
            return Err(MemoryError::InvalidInput(
                "le paramètre 'query' est obligatoire".to_string(),
            ));
        }
        let cap = limit.clamp(1, 40);

        // 1. Récupération hybride complète (avec `include_superseded: true` pour l'historique intégral)
        let full_filter = MemorySearchFilter {
            include_superseded: true,
            ..MemorySearchFilter::default()
        };
        let hybrid = self
            .hybrid_search_filtered(project_id, q, &full_filter, cap.min(20))
            .await?;

        let mut steps: Vec<TimelineStep> = Vec::new();
        let mut best_authority: Option<(f32, String)> = None;

        // 2. Étapes issues du Vault Obsidian (décisions, études, procédures)
        for hit in &hybrid.vault_hits {
            let is_deprecated = hit.superseded_by.is_some()
                || matches!(hit.doc_status.as_deref(), Some("superseded" | "archived"));
            let authoritative = !is_deprecated;
            let auth_w = hit.authority_weight.unwrap_or(1.0);
            if authoritative
                && best_authority
                    .as_ref()
                    .is_none_or(|(best_w, _)| auth_w > *best_w)
            {
                let loc = match (hit.start_line, hit.end_line) {
                    (Some(s), Some(e)) => format!("{}#L{}-L{}", hit.path, s, e),
                    _ => hit.path.clone(),
                };
                best_authority = Some((
                    auth_w,
                    format!(
                        "{} ({}) — {}",
                        hit.section_path.as_deref().unwrap_or(&hit.heading),
                        loc,
                        excerpt_whole_words(&hit.excerpt, 140)
                    ),
                ));
            }

            let citation = EvidenceCitation {
                source_kind: CitationSourceKind::VaultNote,
                container_id: hit.vault_id.clone(),
                path: hit.path.clone(),
                section_or_symbol: hit
                    .section_path
                    .clone()
                    .or_else(|| Some(hit.heading.clone())),
                start_line: hit.start_line,
                end_line: hit.end_line,
                commit_sha: hit.commit_sha.clone(),
                doc_status: hit.doc_status.clone(),
                updated_at: hit.updated_at.clone(),
                excerpt: hit.excerpt.clone(),
                score: hit.score_breakdown.clone(),
            };
            steps.push(TimelineStep {
                timestamp: hit
                    .updated_at
                    .clone()
                    .unwrap_or_else(|| "0000-00-00".to_string()),
                category: hit
                    .doc_type
                    .clone()
                    .unwrap_or_else(|| "vault_note".to_string()),
                title: hit
                    .section_path
                    .clone()
                    .unwrap_or_else(|| hit.heading.clone()),
                summary: excerpt_whole_words(&hit.excerpt, 240),
                authoritative,
                superseded_by: hit.superseded_by.clone(),
                citations: vec![citation],
            });
        }

        // 3. Étapes issues des tâches Trimtab, leurs preuves (`task_evidences`) et `task_symbol_links`
        let terms = trimtab_retrieval::tokenize_query_terms(q, 5);
        let task_steps = self
            .collect_timeline_task_steps(project_id, q, &terms, cap.min(12))
            .unwrap_or_default();
        steps.extend(task_steps);

        // 4. Étapes issues des symboles de code correspondants
        for sym in hybrid.symbols.iter().take(cap.min(8)) {
            let citation = EvidenceCitation {
                source_kind: CitationSourceKind::CodeSymbol,
                container_id: sym.repo_id.clone(),
                path: sym.file_path.clone(),
                section_or_symbol: Some(sym.qualified_name.clone()),
                start_line: usize::try_from(sym.start_line.max(1)).ok(),
                end_line: usize::try_from(sym.end_line.max(1)).ok(),
                commit_sha: None,
                doc_status: Some("active".to_string()),
                updated_at: None,
                excerpt: if sym.signature.is_empty() {
                    sym.qualified_name.clone()
                } else {
                    sym.signature.clone()
                },
                score: None,
            };
            steps.push(TimelineStep {
                timestamp: "9999-12-31T00:00:00Z".to_string(),
                category: "code_symbol".to_string(),
                title: format!("{} ({})", sym.qualified_name, sym.repo_id),
                summary: sym
                    .doc_comment
                    .clone()
                    .filter(|d| !d.trim().is_empty())
                    .unwrap_or_else(|| sym.signature.clone()),
                authoritative: true,
                superseded_by: None,
                citations: vec![citation],
            });
        }

        // Tri chronologique déterministe (`timestamp` asc, puis `category`, puis `title`)
        steps.sort_by(|a, b| {
            a.timestamp
                .cmp(&b.timestamp)
                .then_with(|| a.category.cmp(&b.category))
                .then_with(|| a.title.cmp(&b.title))
        });
        steps.truncate(cap);

        let bundle_sha256 = KnowledgeTimeline::compute_bundle_sha256(project_id, q, &steps);
        Ok(KnowledgeTimeline {
            project_id: project_id.to_string(),
            query: q.to_string(),
            current_authority_summary: best_authority.map(|(_, s)| s),
            steps,
            bundle_sha256,
        })
    }

    fn collect_timeline_task_steps(
        &self,
        project_id: &str,
        raw_query: &str,
        terms: &[String],
        limit: usize,
    ) -> Result<Vec<TimelineStep>, MemoryError> {
        let cap = i64::try_from(limit.clamp(1, 20)).unwrap_or(10);
        let like_main = format!("%{}%", raw_query.trim());
        let t1 = terms.first().map(|t| format!("%{t}%"));
        let t2 = terms.get(1).map(|t| format!("%{t}%"));

        self.db.with_conn(|conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT id, title, description, state, base_commit, created_at, updated_at, closed_at
                     FROM tasks
                     WHERE project_id = ?1
                       AND (
                           title LIKE ?2 OR description LIKE ?2 OR id LIKE ?2
                           OR (?3 IS NOT NULL AND (title LIKE ?3 OR description LIKE ?3))
                           OR (?4 IS NOT NULL AND (title LIKE ?4 OR description LIKE ?4))
                       )
                     ORDER BY updated_at ASC, id ASC
                     LIMIT ?5",
                )
                .map_err(StorageError::from)?;
            let rows = stmt
                .query_map(params![project_id, like_main, t1, t2, cap], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<String>>(7)?,
                    ))
                })
                .map_err(StorageError::from)?;

            let mut tasks = Vec::new();
            for r in rows {
                tasks.push(r.map_err(StorageError::from)?);
            }
            drop(stmt);

            let mut out = Vec::with_capacity(tasks.len());
            for (tid, title, desc, state, base_commit, created_at, updated_at, closed_at) in tasks {
                let mut citations = Vec::new();
                citations.push(EvidenceCitation {
                    source_kind: CitationSourceKind::TaskAudit,
                    container_id: project_id.to_string(),
                    path: tid.clone(),
                    section_or_symbol: Some(state.clone()),
                    start_line: None,
                    end_line: None,
                    commit_sha: base_commit.clone(),
                    doc_status: Some(state.clone()),
                    updated_at: Some(updated_at),
                    excerpt: excerpt_whole_words(
                        if desc.trim().is_empty() { &title } else { &desc },
                        240,
                    ),
                    score: None,
                });

                // Preuves vérifiées associées (`task_evidences`)
                let mut ev_stmt = conn
                    .prepare_cached(
                        "SELECT gate_id, kind, status, summary, verified_at
                         FROM task_evidences
                         WHERE project_id = ?1 AND task_id = ?2 AND status = 'passed'
                         ORDER BY verified_at ASC
                         LIMIT 8",
                    )
                    .map_err(StorageError::from)?;
                let ev_rows = ev_stmt
                    .query_map(params![project_id, tid], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                        ))
                    })
                    .map_err(StorageError::from)?;
                for ev in ev_rows {
                    let (gate_id, kind, status, summary, verified_at) =
                        ev.map_err(StorageError::from)?;
                    citations.push(EvidenceCitation {
                        source_kind: CitationSourceKind::TaskEvidence,
                        container_id: project_id.to_string(),
                        path: format!("{tid}#{gate_id}"),
                        section_or_symbol: Some(kind),
                        start_line: None,
                        end_line: None,
                        commit_sha: base_commit.clone(),
                        doc_status: Some(status),
                        updated_at: Some(verified_at),
                        excerpt: excerpt_whole_words(&summary, 220),
                        score: None,
                    });
                }

                // Liaisons symboles/commits (`task_symbol_links`)
                let mut lnk_stmt = conn
                    .prepare_cached(
                        "SELECT repo_id, symbol_qname, commit_sha, link_kind, created_at
                         FROM task_symbol_links
                         WHERE project_id = ?1 AND task_id = ?2
                         ORDER BY id ASC
                         LIMIT 10",
                    )
                    .map_err(StorageError::from)?;
                let lnk_rows = lnk_stmt
                    .query_map(params![project_id, tid], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                        ))
                    })
                    .map_err(StorageError::from)?;
                for lnk in lnk_rows {
                    let (repo_id, sym_qname, csha, lkind, lts) =
                        lnk.map_err(StorageError::from)?;
                    citations.push(EvidenceCitation {
                        source_kind: CitationSourceKind::CodeSymbol,
                        container_id: repo_id,
                        path: sym_qname.clone(),
                        section_or_symbol: Some(lkind),
                        start_line: None,
                        end_line: None,
                        commit_sha: (!csha.is_empty()).then_some(csha),
                        doc_status: Some("linked".to_string()),
                        updated_at: Some(lts),
                        excerpt: format!("Symbole lié à {tid} : {sym_qname}"),
                        score: None,
                    });
                }

                out.push(TimelineStep {
                    timestamp: closed_at.unwrap_or(created_at),
                    category: "task".to_string(),
                    title: format!("[{tid}] {title} ({state})"),
                    summary: excerpt_whole_words(
                        if desc.trim().is_empty() { &title } else { &desc },
                        240,
                    ),
                    authoritative: state != "annulee",
                    superseded_by: None,
                    citations,
                });
            }
            Ok(out)
        })
    }

    fn ensure_local_vaults_fts_indexed(&self, pack: &LoadedPack) {
        let project_id = pack.project_id.as_str();
        for vault in &pack.vaults {
            if vault.is_git() || !vault.path.is_dir() {
                continue;
            }
            let existing: i64 = self
                .db
                .with_conn(|conn| {
                    conn.query_row(
                        "SELECT COUNT(1) FROM vault_chunks WHERE project_id = ?1 AND vault_id = ?2",
                        params![project_id, vault.id],
                        |r| r.get(0),
                    )
                    .map_err(StorageError::from)
                })
                .unwrap_or(0);
            if existing == 0 {
                if let Ok(chunks) = collect_vault_chunks(&vault.path) {
                    let _ = self.sync_vault_fts_chunks(project_id, vault, "", &chunks);
                }
            }
        }
    }

    fn search_vault_fts(
        &self,
        pack: &LoadedPack,
        query: &str,
        filter: &MemorySearchFilter<'_>,
        limit: usize,
    ) -> Vec<VaultHit> {
        let Some(fts_query) = build_fts5_match_query(query) else {
            return Vec::new();
        };
        let cap = i64::try_from(limit.clamp(1, 50)).unwrap_or(20);
        let vault_id = filter.vault_id.map(str::trim).filter(|s| !s.is_empty());
        let vault_role = filter
            .vault_role
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let doc_type = filter
            .doc_type
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let path_like = filter
            .path_prefix
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| format!("{}%", p.replace('\\', "/").trim_start_matches('/')));
        let include_superseded = i64::from(filter.include_superseded);

        self.db
            .with_conn(|conn| {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT c.vault_id, c.rel_path, c.heading, c.section_path,
                                c.start_line, c.end_line, c.commit_sha, c.doc_type,
                                c.doc_status, c.updated_at, c.superseded_by,
                                c.authority_weight, c.body,
                                (-bm25(vault_chunks_fts, 3.0, 5.0, 4.0, 2.0, 1.5)) AS bm25_score
                         FROM vault_chunks_fts
                         JOIN vault_chunks c ON c.id = vault_chunks_fts.rowid
                         WHERE vault_chunks_fts MATCH ?1
                           AND c.project_id = ?2
                           AND (?3 IS NULL OR c.vault_id = ?3)
                           AND (?4 IS NULL OR LOWER(c.vault_role) = ?4)
                           AND (?5 IS NULL OR LOWER(c.doc_type) = ?5)
                           AND (?6 IS NULL OR c.rel_path LIKE ?6)
                           AND (?7 = 1 OR (c.doc_status NOT IN ('superseded', 'archived') AND c.superseded_by IS NULL))
                         ORDER BY (bm25_score * c.authority_weight) DESC, c.rel_path ASC, c.start_line ASC
                         LIMIT ?8",
                    )
                    .map_err(StorageError::from)?;
                let rows = stmt
                    .query_map(
                        params![
                            fts_query,
                            pack.project_id,
                            vault_id,
                            vault_role,
                            doc_type,
                            path_like,
                            include_superseded,
                            cap
                        ],
                        |r| {
                            let body: String = r.get(12)?;
                            let start_i64: i64 = r.get(4)?;
                            let end_i64: i64 = r.get(5)?;
                            let commit_raw: String = r.get(6)?;
                            let doc_type_raw: String = r.get(7)?;
                            let doc_status_raw: String = r.get(8)?;
                            let updated_raw: String = r.get(9)?;
                            let superseded_by: Option<String> = r.get(10)?;
                            let authority_f64: f64 = r.get(11)?;
                            let bm25_f64: f64 = r.get(13)?;
                            let section_raw: String = r.get(3)?;
                            Ok(VaultHit {
                                vault_id: r.get(0)?,
                                path: r.get(1)?,
                                heading: r.get(2)?,
                                section_path: (!section_raw.is_empty()).then_some(section_raw),
                                start_line: usize::try_from(start_i64.max(1)).ok(),
                                end_line: usize::try_from(end_i64.max(1)).ok(),
                                commit_sha: (!commit_raw.is_empty()).then_some(commit_raw),
                                doc_type: (!doc_type_raw.is_empty()).then_some(doc_type_raw),
                                doc_status: (!doc_status_raw.is_empty()).then_some(doc_status_raw),
                                updated_at: (!updated_raw.is_empty()).then_some(updated_raw),
                                superseded_by,
                                authority_weight: Some(authority_f64 as f32),
                                excerpt: excerpt_whole_words(&body, 360),
                                score: (bm25_f64 as f32).max(0.0),
                                score_breakdown: None,
                            })
                        },
                    )
                    .map_err(StorageError::from)?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row.map_err(StorageError::from)?);
                }
                Ok::<_, StorageError>(out)
            })
            .unwrap_or_default()
    }

    async fn search_vault_hits_filtered(
        &self,
        pack: &LoadedPack,
        query: &str,
        filter: &MemorySearchFilter<'_>,
        limit: usize,
        min_score: f32,
    ) -> Vec<VaultHit> {
        if !pack.inference.docs_embeddings.is_enabled() {
            return Vec::new();
        }
        let Ok(embedder) = EmbeddingClient::from_profile(pack.inference.docs_embeddings.clone())
        else {
            return Vec::new();
        };
        let Ok(vecs) = embedder.embed_batch(&[query.to_string()]).await else {
            return Vec::new();
        };
        let Some(first) = vecs.first() else {
            return Vec::new();
        };
        let alias = qdrant_collection_alias(&pack.project_id, "docs");
        let mut must = vec![json!({
            "key": "project_id",
            "match": { "value": pack.project_id }
        })];
        if let Some(vid) = filter.vault_id.map(str::trim).filter(|s| !s.is_empty()) {
            must.push(json!({
                "key": "vault_id",
                "match": { "value": vid }
            }));
        }
        if let Some(role) = filter.vault_role.map(str::trim).filter(|s| !s.is_empty()) {
            must.push(json!({
                "key": "vault_role",
                "match": { "value": role }
            }));
        }
        if let Some(dt) = filter.doc_type.map(str::trim).filter(|s| !s.is_empty()) {
            must.push(json!({
                "key": "doc_type",
                "match": { "value": dt }
            }));
        }
        let qdrant_filter = Some(json!({ "must": must }));
        let Ok(hits) = self
            .qdrant
            .search(&alias, first, limit, qdrant_filter)
            .await
        else {
            return Vec::new();
        };

        let norm_prefix = filter
            .path_prefix
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| p.replace('\\', "/").trim_start_matches('/').to_string());
        let norm_vid = filter.vault_id.map(str::trim).filter(|s| !s.is_empty());
        let norm_role = filter
            .vault_role
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let norm_doc_type = filter
            .doc_type
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        hits.into_iter()
            .filter(|hit| hit.score >= min_score)
            .filter_map(|hit| {
                let vault_id = hit
                    .payload
                    .get("vault_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("default")
                    .to_string();
                let vault_role = hit
                    .payload
                    .get("vault_role")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let path = hit
                    .payload
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let doc_type = hit
                    .payload
                    .get("doc_type")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let doc_status = hit
                    .payload
                    .get("doc_status")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let superseded_by = hit
                    .payload
                    .get("superseded_by")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);

                if let Some(vid) = norm_vid {
                    if vault_id != vid {
                        return None;
                    }
                }
                if let Some(ref role) = norm_role {
                    if !vault_role.eq_ignore_ascii_case(role) {
                        return None;
                    }
                }
                if let Some(ref dt) = norm_doc_type {
                    if !doc_type
                        .as_deref()
                        .is_some_and(|v| v.eq_ignore_ascii_case(dt))
                    {
                        return None;
                    }
                }
                if let Some(ref pfx) = norm_prefix {
                    if !path.starts_with(pfx.as_str()) {
                        return None;
                    }
                }
                if !filter.include_superseded
                    && (superseded_by.is_some()
                        || matches!(doc_status.as_deref(), Some("superseded" | "archived")))
                {
                    return None;
                }

                let start_line = hit
                    .payload
                    .get("start_line")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok());
                let end_line = hit
                    .payload
                    .get("end_line")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok());
                let section_path = hit
                    .payload
                    .get("section_path")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let commit_sha = hit
                    .payload
                    .get("commit_sha")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let updated_at = hit
                    .payload
                    .get("updated_at")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let authority_weight = hit
                    .payload
                    .get("authority_weight")
                    .and_then(serde_json::Value::as_f64)
                    .map(|v| v as f32);

                Some(VaultHit {
                    vault_id,
                    path,
                    heading: hit
                        .payload
                        .get("heading")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    section_path,
                    start_line,
                    end_line,
                    commit_sha,
                    doc_type,
                    doc_status,
                    updated_at,
                    superseded_by,
                    authority_weight,
                    excerpt: hit
                        .payload
                        .get("excerpt")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    score: hit.score,
                    score_breakdown: None,
                })
            })
            .collect()
    }

    async fn search_code_hits_scored(
        &self,
        pack: &LoadedPack,
        query: &str,
        limit: usize,
        filter_opts: &CodeVectorFilter<'_>,
    ) -> Vec<SemanticCodeHit> {
        if !pack.inference.code_embeddings.is_enabled() {
            return Vec::new();
        }
        let Ok(embedder) = EmbeddingClient::from_profile(pack.inference.code_embeddings.clone())
        else {
            return Vec::new();
        };
        let Ok(vecs) = embedder.embed_batch(&[query.to_string()]).await else {
            return Vec::new();
        };
        let Some(first) = vecs.first() else {
            return Vec::new();
        };
        let alias = qdrant_collection_alias(&pack.project_id, "code");
        let mut must = vec![json!({
            "key": "project_id",
            "match": { "value": pack.project_id }
        })];
        if !filter_opts.repo_ids.is_empty() {
            must.push(json!({
                "key": "repo_id",
                "match": { "any": filter_opts.repo_ids }
            }));
        }
        if !filter_opts.languages.is_empty() {
            must.push(json!({
                "key": "language",
                "match": { "any": filter_opts.languages }
            }));
        }
        let filter = Some(json!({ "must": must }));
        let Ok(hits) = self.qdrant.search(&alias, first, limit, filter).await else {
            return Vec::new();
        };

        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for hit in hits {
            if hit.score < filter_opts.min_score {
                continue;
            }
            let Some(qname) = hit
                .payload
                .get("qualified_name")
                .and_then(serde_json::Value::as_str)
            else {
                continue;
            };
            let hit_repo = hit
                .payload
                .get("repo_id")
                .and_then(serde_json::Value::as_str);
            if let Ok(found) = self
                .codegraph
                .get_symbol(&pack.project_id, qname, hit_repo, 1)
            {
                for sym in found {
                    if !filter_opts.repo_ids.is_empty()
                        && !filter_opts.repo_ids.iter().any(|r| r == &sym.repo_id)
                    {
                        continue;
                    }
                    if !filter_opts.languages.is_empty()
                        && !filter_opts
                            .languages
                            .iter()
                            .any(|l| sym.language.eq_ignore_ascii_case(l))
                    {
                        continue;
                    }
                    if seen.insert(sym.id) {
                        out.push(SemanticCodeHit {
                            symbol: sym,
                            score: hit.score,
                        });
                    }
                }
            }
        }
        out
    }

    fn collect_related_tests(&self, project_id: &str, symbols: &[CodeSymbol]) -> Vec<CodeSymbol> {
        let mut related_tests = Vec::new();
        let mut seen_tests = BTreeSet::new();
        for sym in symbols {
            let Ok(rels) = self.codegraph.callers(project_id, &sym.name, 5) else {
                continue;
            };
            for rel in rels {
                if rel.edge_kind != EdgeKind::Tests {
                    continue;
                }
                if let Some(test_sym) = rel.symbol {
                    if seen_tests.insert(test_sym.id) && related_tests.len() < 6 {
                        related_tests.push(test_sym);
                    }
                }
            }
        }
        related_tests
    }

    /// Enrichit le paquet JSON *Just-In-Time* en hybride RRF (SQLite FTS5 + Qdrant) avec filtrage
    /// par profil, domaines et autorité (D021, D029) et repli gracieux.
    pub async fn enrich_task_context(&self, packet: &mut TaskContextPacket) {
        self.enrich_task_context_with(packet, ContextEnrichOptions::default())
            .await;
    }

    /// Variante de [`Self::enrich_task_context`] avec options explicites `include_code` / `include_vault`.
    pub async fn enrich_task_context_with(
        &self,
        packet: &mut TaskContextPacket,
        opts: ContextEnrichOptions,
    ) {
        let Ok(pack) = self.require_pack(&packet.project_id) else {
            return;
        };
        let known_repos: Vec<String> = pack
            .repos
            .repositories
            .iter()
            .map(|r| r.id.clone())
            .collect();
        let non_code = is_non_code_task(
            packet.task.profile.as_str(),
            &packet.task.domains,
            &known_repos,
        );
        let want_vault = opts.include_vault.unwrap_or(true);
        let want_code = opts.include_code.unwrap_or(!non_code);

        if !want_vault && !want_code {
            return;
        }

        let mut query = packet.task.title.clone();
        if let Some(next) = &packet.task.next_action {
            query.push(' ');
            query.push_str(next);
        }

        let vault_hits = if want_vault {
            let v_filter = MemorySearchFilter::default();
            self.ensure_local_vaults_fts_indexed(&pack);
            let fts_v = self.search_vault_fts(&pack, &query, &v_filter, 12);
            let vec_v = self
                .search_vault_hits_filtered(&pack, &query, &v_filter, 12, MIN_CONTEXT_VECTOR_SCORE)
                .await;
            fuse_vault_hits_rrf(&fts_v, &vec_v, 6)
        } else {
            Vec::new()
        };

        let mut code_symbols = Vec::new();
        let mut related_tests = Vec::new();
        if want_code {
            let (target_repos, target_langs) =
                domain_code_filters(&packet.task.domains, &known_repos);
            let mut code_query = query.clone();
            for domain in &packet.task.domains {
                if !is_non_code_domain(domain) {
                    code_query.push(' ');
                    code_query.push_str(domain);
                }
            }
            let vec_filter = CodeVectorFilter {
                repo_ids: &target_repos,
                languages: &target_langs,
                min_score: MIN_CONTEXT_VECTOR_SCORE,
            };
            let vec_code = self
                .search_code_hits_scored(&pack, &code_query, 12, &vec_filter)
                .await;

            // Recherche lexicale FTS5 filtrée par dépôts/langages en parallèle du vectoriel.
            let mut fts_code: Vec<(CodeSymbol, f32)> = Vec::new();
            let repo_opts: Vec<Option<&str>> = if target_repos.is_empty() {
                vec![None]
            } else {
                target_repos.iter().map(|r| Some(r.as_str())).collect()
            };
            let lang_opts: Vec<Option<&str>> = if target_langs.is_empty() {
                vec![None]
            } else {
                target_langs.iter().copied().map(Some).collect()
            };
            let mut seen_fts = BTreeSet::new();
            for &r_opt in &repo_opts {
                for &l_opt in &lang_opts {
                    if let Ok(found) = self.codegraph.search_symbols_fts_filtered(
                        &packet.project_id,
                        &code_query,
                        SymbolSearchFilter {
                            repo_id: r_opt,
                            language: l_opt,
                            path_prefix: None,
                        },
                        8,
                    ) {
                        for (sym, sc) in found {
                            if sym.kind != crate::codegraph::SymbolKind::Module
                                && seen_fts.insert(sym.id)
                            {
                                fts_code.push((sym, sc));
                            }
                        }
                    }
                }
            }

            code_symbols = fuse_code_hits_rrf(&fts_code, &vec_code, 6)
                .into_iter()
                .map(|h| h.symbol)
                .collect();

            if code_symbols.is_empty() {
                if let Ok(Some(slice)) = self.codegraph.build_context_slice_filtered(
                    &packet.project_id,
                    &code_query,
                    6,
                    &target_repos,
                    &target_langs,
                ) {
                    code_symbols = slice.symbols;
                    related_tests = slice.related_tests;
                }
            } else {
                related_tests = self.collect_related_tests(&packet.project_id, &code_symbols);
            }
        }

        if !vault_hits.is_empty() || !code_symbols.is_empty() {
            let source = if !want_code {
                "vault_only"
            } else if !vault_hits.is_empty() || pack.inference.code_embeddings.is_enabled() {
                "hybrid_qdrant_sqlite"
            } else {
                "codegraph_sqlite"
            };
            let result = HybridSearchResult {
                source,
                vault_hits,
                symbols: code_symbols,
                related_tests,
            };
            if let Ok(val) = serde_json::to_value(result) {
                packet.context_bundle = Some(val);
            }
        }
    }

    /// Récupère ou calcule (avec cache SQLite/mémoire) la carte vectorielle 2D/3D (PCA / UMAP).
    pub async fn vector_map(
        &self,
        project_id: &str,
        query: &VectorMapQuery,
    ) -> Result<VectorMapResponse, MemoryError> {
        self.vector_map_v14(project_id, query)
            .await
            .map(|o| o.response)
    }

    pub(crate) fn require_pack(&self, project_id: &str) -> Result<Arc<LoadedPack>, MemoryError> {
        self.packs
            .get(project_id)
            .ok_or_else(|| MemoryError::ProjectNotFound(project_id.to_string()))
    }

    fn read_cursor(
        &self,
        project_id: &str,
        source_id: &str,
    ) -> Result<Option<IndexCursorRow>, MemoryError> {
        self.db.with_conn(|conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT model_fingerprint, last_fingerprint
                     FROM index_cursors
                     WHERE project_id = ?1 AND source_id = ?2
                     LIMIT 1",
                )
                .map_err(StorageError::from)?;
            let row = stmt
                .query_row(params![project_id, source_id], |r| {
                    Ok(IndexCursorRow {
                        model_fingerprint: r.get(0)?,
                        last_fingerprint: r.get(1)?,
                    })
                })
                .optional()
                .map_err(StorageError::from)?;
            Ok(row)
        })
    }

    /// Nombre de symboles qu'un passage doit vectoriser (pour la barre d'avancement).
    fn count_symbols_to_embed(
        &self,
        project_id: &str,
        repo_id: &str,
        force_all: bool,
    ) -> Result<usize, MemoryError> {
        let sql = if force_all {
            "SELECT COUNT(1) FROM code_symbols
             WHERE project_id = ?1 AND repo_id = ?2 AND kind != 'module'"
        } else {
            "SELECT COUNT(1) FROM code_symbols
             WHERE project_id = ?1 AND repo_id = ?2 AND kind != 'module' AND qdrant_point_id IS NULL"
        };
        self.db.with_conn(|conn| {
            let n: i64 = conn
                .query_row(sql, params![project_id, repo_id], |r| r.get(0))
                .map_err(StorageError::from)?;
            Ok(usize::try_from(n).unwrap_or(0))
        })
    }

    fn load_symbols_to_embed_page(
        &self,
        project_id: &str,
        repo_id: &str,
        force_all: bool,
        after_id: i64,
    ) -> Result<Vec<CodeSymbol>, MemoryError> {
        let sql = if force_all {
            "SELECT s.id, s.project_id, s.repo_id, f.path, f.language, s.kind,
                    s.name, s.qualified_name, s.signature, s.visibility,
                    s.start_line, s.end_line, s.doc_comment
             FROM code_symbols s
             JOIN code_files f ON f.id = s.file_id
             WHERE s.project_id = ?1 AND s.repo_id = ?2
               AND s.kind != 'module' AND s.id > ?3
             ORDER BY s.id ASC
             LIMIT 500"
        } else {
            "SELECT s.id, s.project_id, s.repo_id, f.path, f.language, s.kind,
                    s.name, s.qualified_name, s.signature, s.visibility,
                    s.start_line, s.end_line, s.doc_comment
             FROM code_symbols s
             JOIN code_files f ON f.id = s.file_id
             WHERE s.project_id = ?1 AND s.repo_id = ?2
               AND s.kind != 'module' AND s.qdrant_point_id IS NULL AND s.id > ?3
             ORDER BY s.id ASC
             LIMIT 500"
        };

        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare_cached(sql).map_err(StorageError::from)?;
            let rows = stmt
                .query_map(params![project_id, repo_id, after_id], |row| {
                    let kind_raw: String = row.get(5)?;
                    let kind = crate::codegraph::SymbolKind::from_str_slug(&kind_raw)
                        .unwrap_or(crate::codegraph::SymbolKind::Function);
                    Ok(CodeSymbol {
                        id: row.get(0)?,
                        project_id: row.get(1)?,
                        repo_id: row.get(2)?,
                        file_path: row.get(3)?,
                        language: row.get(4)?,
                        kind,
                        name: row.get(6)?,
                        qualified_name: row.get(7)?,
                        signature: row.get(8)?,
                        visibility: row.get(9)?,
                        start_line: row.get(10)?,
                        end_line: row.get(11)?,
                        doc_comment: row.get(12)?,
                    })
                })
                .map_err(StorageError::from)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(StorageError::from)?);
            }
            Ok(out)
        })
    }

    fn record_cursor_and_audit(
        &self,
        actor: &ActorContext,
        pack: &LoadedPack,
        upd: CursorUpdate<'_>,
    ) -> Result<(), MemoryError> {
        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            tx.execute(
                "INSERT INTO index_cursors
                    (project_id, source_id, source_kind, collection_alias, active_collection, model_fingerprint, last_fingerprint)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(project_id, source_id) DO UPDATE SET
                    collection_alias = excluded.collection_alias,
                    active_collection = excluded.active_collection,
                    model_fingerprint = excluded.model_fingerprint,
                    last_fingerprint = excluded.last_fingerprint,
                    indexed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
                params![
                    pack.project_id,
                    upd.source_id,
                    upd.source_kind,
                    upd.alias,
                    upd.active_collection,
                    upd.model_fp,
                    upd.last_fp,
                ],
            )
            .map_err(StorageError::from)?;

            insert_audit(
                &tx,
                &AuditEntry {
                    project_id: &pack.project_id,
                    entity_type: "index",
                    entity_id: upd.source_id,
                    action: upd.audit_action,
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: upd.details_json,
                },
            )?;
            tx.commit().map_err(StorageError::from)?;
            Ok(())
        })
    }
}

struct IndexCursorRow {
    model_fingerprint: String,
    last_fingerprint: String,
}

struct CursorUpdate<'a> {
    source_id: &'a str,
    source_kind: &'a str,
    alias: &'a str,
    active_collection: &'a str,
    model_fp: &'a str,
    last_fp: &'a str,
    audit_action: &'a str,
    details_json: &'a str,
}

fn replace_vault_chunks_tx(
    tx: &rusqlite::Transaction<'_>,
    project_id: &str,
    vault_id: &str,
    vault_role: &str,
    commit_sha: &str,
    chunks: &[MarkdownChunk],
) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM vault_chunks WHERE project_id = ?1 AND vault_id = ?2",
        params![project_id, vault_id],
    )?;
    let mut stmt = tx.prepare_cached(
        "INSERT INTO vault_chunks
            (project_id, vault_id, vault_role, rel_path, heading, section_path,
             chunk_idx, start_line, end_line, commit_sha, doc_type, doc_status,
             updated_at, superseded_by, authority_weight, body, tokens)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
    )?;
    for chunk in chunks {
        let chunk_idx = i64::try_from(chunk.chunk_idx).unwrap_or(0);
        let start_line = i64::try_from(chunk.start_line).unwrap_or(1);
        let end_line = i64::try_from(chunk.end_line).unwrap_or(start_line);
        let doc_type = chunk.meta.doc_type.as_deref().unwrap_or("");
        let updated_at = chunk.meta.effective_updated().unwrap_or("");
        let token_bag = tokenize_identifiers(&format!(
            "{} {} {} {}",
            chunk.rel_path, chunk.heading, chunk.section_path, chunk.body
        ))
        .join(" ");
        stmt.execute(params![
            project_id,
            vault_id,
            vault_role,
            chunk.rel_path,
            chunk.heading,
            chunk.section_path,
            chunk_idx,
            start_line,
            end_line,
            commit_sha,
            doc_type,
            chunk.meta.status.as_str(),
            updated_at,
            chunk.meta.superseded_by,
            f64::from(chunk.authority_weight),
            chunk.body,
            token_bag,
        ])?;
    }
    Ok(())
}

fn vault_hit_key(hit: &VaultHit) -> String {
    format!(
        "{}|{}|{}|{}",
        hit.vault_id,
        hit.path,
        hit.start_line.unwrap_or(0),
        hit.heading
    )
}

fn fuse_vault_hits_rrf(
    fts_hits: &[VaultHit],
    vec_hits: &[VaultHit],
    limit: usize,
) -> Vec<VaultHit> {
    if fts_hits.is_empty() && vec_hits.is_empty() {
        return Vec::new();
    }
    let mut by_key: HashMap<String, VaultHit> =
        HashMap::with_capacity(fts_hits.len() + vec_hits.len());
    let mut lex_items = Vec::with_capacity(fts_hits.len());
    for h in fts_hits {
        let key = vault_hit_key(h);
        let auth = h.authority_weight.unwrap_or(1.0);
        lex_items.push(RankedItem::new(key.clone(), h.score).with_authority(auth));
        by_key.entry(key).or_insert_with(|| h.clone());
    }
    let mut vec_items = Vec::with_capacity(vec_hits.len());
    for h in vec_hits {
        let key = vault_hit_key(h);
        let auth = h.authority_weight.unwrap_or(1.0);
        vec_items.push(RankedItem::new(key.clone(), h.score).with_authority(auth));
        by_key.entry(key).or_insert_with(|| h.clone());
    }

    let fused = reciprocal_rank_fusion(&lex_items, &vec_items, &RrfConfig::default());
    let mut out = Vec::with_capacity(limit.min(fused.len()));
    for item in fused.into_iter().take(limit) {
        if let Some(mut hit) = by_key.remove(&item.id) {
            hit.score = item.rrf_score;
            hit.authority_weight = Some(item.authority_weight);
            hit.score_breakdown = Some(ScoreBreakdown {
                rrf_score: item.rrf_score,
                lexical_rank: item.lexical_rank,
                lexical_score: item.lexical_score,
                vector_rank: item.vector_rank,
                vector_score: item.vector_score,
                authority_weight: item.authority_weight,
            });
            out.push(hit);
        }
    }
    out
}

fn fuse_code_hits_rrf(
    fts_hits: &[(CodeSymbol, f32)],
    vec_hits: &[SemanticCodeHit],
    limit: usize,
) -> Vec<SemanticCodeHit> {
    if fts_hits.is_empty() && vec_hits.is_empty() {
        return Vec::new();
    }
    let mut by_id: HashMap<String, CodeSymbol> =
        HashMap::with_capacity(fts_hits.len() + vec_hits.len());
    let mut lex_items = Vec::with_capacity(fts_hits.len());
    for (sym, score) in fts_hits {
        let key = sym.id.to_string();
        lex_items.push(RankedItem::new(key.clone(), *score));
        by_id.entry(key).or_insert_with(|| sym.clone());
    }
    let mut vec_items = Vec::with_capacity(vec_hits.len());
    for h in vec_hits {
        let key = h.symbol.id.to_string();
        vec_items.push(RankedItem::new(key.clone(), h.score));
        by_id.entry(key).or_insert_with(|| h.symbol.clone());
    }

    let cfg = RrfConfig {
        apply_authority: false,
        ..RrfConfig::default()
    };
    let fused = reciprocal_rank_fusion(&lex_items, &vec_items, &cfg);
    let mut out = Vec::with_capacity(limit.min(fused.len()));
    for item in fused.into_iter().take(limit) {
        if let Some(symbol) = by_id.remove(&item.id) {
            out.push(SemanticCodeHit {
                symbol,
                score: item.rrf_score,
            });
        }
    }
    out
}

/// Parcourt un vault Obsidian en excluant strictement `90-Archives/` et `99-Pieces-jointes/` (D004).
fn discover_vault_markdown_files(root: &Path) -> Result<Vec<(String, PathBuf, u64)>, MemoryError> {
    let mut md_files = Vec::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if !EXCLUDED_VAULT_DIRS
                    .iter()
                    .any(|ex| ex.eq_ignore_ascii_case(name_str.as_ref()))
                {
                    stack.push(path);
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let size = entry.metadata()?.len();
            if size > MAX_VAULT_FILE_BYTES {
                continue;
            }
            let is_md = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"));
            if is_md {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                md_files.push((rel, path, size));
            }
        }
    }

    md_files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(md_files)
}

fn collect_vault_chunks(root: &Path) -> Result<Vec<MarkdownChunk>, MemoryError> {
    let md_files = discover_vault_markdown_files(root)?;
    let mut chunks = Vec::new();
    let cfg = ChunkConfig::default();
    for (rel_path, abs_path, _) in md_files {
        let Ok(content) = std::fs::read_to_string(&abs_path) else {
            continue;
        };
        chunks.extend(chunk_markdown(&rel_path, &content, &cfg));
    }
    Ok(chunks)
}

fn sanitize_relative_vault_prefix(raw: &str) -> Result<String, MemoryError> {
    let normalized = raw.trim().replace('\\', "/");
    if normalized.contains('\0') || normalized.starts_with('/') {
        return Err(MemoryError::InvalidVaultPath(raw.to_string()));
    }
    let mut parts = Vec::new();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                parts.push(s.into_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(MemoryError::InvalidVaultPath(raw.to_string()));
            }
        }
    }
    Ok(parts.join("/"))
}

fn sanitize_relative_note_path(raw: &str) -> Result<String, MemoryError> {
    let clean = sanitize_relative_vault_prefix(raw)?;
    if clean.is_empty() {
        return Err(MemoryError::InvalidVaultPath(raw.to_string()));
    }
    let is_md = Path::new(&clean)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("md"));
    if !is_md {
        return Err(MemoryError::InvalidVaultPath(format!(
            "seules les notes Markdown (.md) sont lisibles : '{raw}'"
        )));
    }
    for segment in clean.split('/') {
        if matches!(segment, ".git" | ".obsidian" | ".trash") {
            return Err(MemoryError::InvalidVaultPath(raw.to_string()));
        }
    }
    Ok(clean)
}

fn extract_markdown_title(abs_path: &Path, fallback_rel: &str) -> String {
    if let Ok(file) = std::fs::File::open(abs_path) {
        use std::io::{BufRead, BufReader};
        let reader = BufReader::new(file);
        for line in reader.lines().take(25).map_while(Result::ok) {
            let trimmed = line.trim();
            if let Some(h1) = trimmed.strip_prefix("# ") {
                let t = h1.trim();
                if !t.is_empty() {
                    return t.to_string();
                }
            }
        }
    }
    Path::new(fallback_rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(fallback_rel)
        .to_string()
}

fn extract_markdown_title_from_str(content: &str, fallback_rel: &str) -> String {
    for line in content.lines().take(25) {
        let trimmed = line.trim();
        if let Some(h1) = trimmed.strip_prefix("# ") {
            let t = h1.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
    }
    Path::new(fallback_rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(fallback_rel)
        .to_string()
}

struct CachedVaultNoteRow {
    rel_path: String,
    title: String,
    content: String,
    size_bytes: u64,
    content_sha256: String,
}

fn read_local_git_head(repo_dir: &Path) -> String {
    std::process::Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .arg("rev-parse")
        .arg("HEAD")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn hash_vault_chunks(chunks: &[MarkdownChunk]) -> String {
    let mut hasher = Sha256::new();
    for c in chunks {
        hasher.update(c.rel_path.as_bytes());
        hasher.update(b"\0");
        hasher.update(c.section_path.as_bytes());
        hasher.update(b"\0");
        hasher.update((c.start_line as u64).to_le_bytes());
        hasher.update((c.end_line as u64).to_le_bytes());
        hasher.update(c.meta.status.as_str().as_bytes());
        hasher.update(b"\0");
        hasher.update(c.body.as_bytes());
        hasher.update(b"\0");
    }
    hex::encode(hasher.finalize())
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}

#[cfg(test)]
mod tests {
    use trimtab_retrieval::excerpt_whole_words;

    #[test]
    fn excerpt_is_cut_on_a_whole_word() {
        assert_eq!(excerpt_whole_words("court", 20), "court");
        assert_eq!(
            excerpt_whole_words("établissements d'enseignement publics", 22),
            "établissements…"
        );
        // Aucun espace avant la limite : coupe nette, toujours signalée.
        assert_eq!(
            excerpt_whole_words("anticonstitutionnellement", 6),
            "antico…"
        );
    }
}
