//! Moteur d'indexation incrémentale et de requêtage exact du graphe de code (D007, D011, D012, D015).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command;

use rusqlite::{params, OptionalExtension, Row, Transaction, TransactionBehavior};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use trimtab_retrieval::{build_fts5_match_query, tokenize_identifiers};

use crate::codegraph::bridges::{analyze_cross_repo_bridges, CompactSymbol};
use crate::codegraph::parser::parse_source;
use crate::codegraph::reindex_jobs::{path_is_ignored, ReindexPhase, RepoTracker};
use crate::codegraph::viz_cache::VizMemoryCache;
use crate::codegraph::{
    BatchReindexReport, CodeGraphError, CodeGraphSlice, CodeLanguage, CodeSymbol,
    CrossRepoBridgesReport, EdgeKind, GraphRelation, ImpactReport, ReindexReport, RepoReindexError,
    SymbolKind, TaskSymbolLink,
};
use crate::domain::ActorContext;
use crate::forge::{apply_git_http_auth, sanitize_git_stderr, EphemeralWorkspace, GitProviderKind};
use crate::pack::{qdrant_collection_alias, PackStore};
use crate::security::resolve_secret;
use crate::storage::protocol::{clamp_limit, insert_audit, AuditEntry};
use crate::storage::{Database, StorageError};

const MAX_FILE_BYTES: u64 = 512 * 1024;
/// Plafond de fichiers écrits par transaction (au-delà, le verrou serait tenu trop longtemps).
pub const MAX_BATCH_FILES: usize = 1_000;
/// Plafond de fils d'analyse AST par dépôt.
pub const MAX_INDEX_THREADS: usize = 64;
/// Arêtes résolues par transaction.
const EDGE_RESOLVE_BATCH: i64 = 2_000;
const IGNORED_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "dist",
    "build",
    "__pycache__",
    ".venv",
    "venv",
    ".next",
];

#[derive(Debug, Clone, Deserialize)]
pub struct ReindexRequest {
    pub project_id: String,
    pub repo_id: String,
    pub clone_url: String,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub auth_token_env: Option<String>,
    #[serde(default)]
    pub optional: bool,
}

/// Plafonds d'une indexation (V1.9.0 / V1.10.0) : fils d'analyse, fichiers par transaction,
/// motifs ignorés et mode `force` (contourne le court-circuit HEAD `git ls-remote`).
#[derive(Debug, Clone)]
pub struct IndexOptions {
    pub threads: usize,
    pub batch_files: usize,
    pub ignore_patterns: Vec<String>,
    pub force: bool,
}

impl Default for IndexOptions {
    fn default() -> Self {
        Self {
            threads: default_index_threads(),
            batch_files: 64,
            ignore_patterns: Vec::new(),
            force: false,
        }
    }
}

/// Fils d'analyse par défaut : la moitié des cœurs disponibles, entre 1 et 4.
pub fn default_index_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| (n.get() / 2).clamp(1, 4))
        .unwrap_or(1)
}

/// Filtres facultatifs pour la recherche de symboles (AST SQLite et sémantique Qdrant).
#[derive(Debug, Clone, Default)]
pub struct SymbolSearchFilter<'a> {
    pub repo_id: Option<&'a str>,
    pub language: Option<&'a str>,
    pub path_prefix: Option<&'a str>,
}

/// Commande ergonomique de ré-indexation résolvant automatiquement `repos.yaml` si `clone_url` est omis.
#[derive(Debug, Clone)]
pub struct ReindexRepoCmd {
    pub project_id: String,
    pub repo_id: String,
    pub clone_url: Option<String>,
    pub branch: Option<String>,
    pub auth_token_env: Option<String>,
}

/// Gestionnaire du graphe de code (SQLite WAL + accès Git éphémère garanti par `Drop`).
#[derive(Clone)]
pub struct CodeGraphEngine {
    pub(super) db: Database,
    pub(super) packs: PackStore,
    pub(super) viz_cache: VizMemoryCache,
    work_dir: PathBuf,
}

impl CodeGraphEngine {
    pub fn new(db: Database, packs: impl Into<PackStore>, work_dir: PathBuf) -> Self {
        Self {
            db,
            packs: packs.into(),
            viz_cache: VizMemoryCache::default(),
            work_dir,
        }
    }

    pub fn work_dir(&self) -> &Path {
        &self.work_dir
    }

    /// Clone en shallow (`--depth 1`) dans un `EphemeralWorkspace`, indexe incrémentalement
    /// par `blob_sha`, puis détruit systématiquement le clone au `Drop` (D012).
    pub fn reindex_remote(
        &self,
        actor: &ActorContext,
        req: &ReindexRequest,
    ) -> Result<ReindexReport, CodeGraphError> {
        self.reindex_remote_with(actor, req, &IndexOptions::default(), None)
    }

    /// Variante de [`Self::reindex_remote`] avec plafonds (cœurs, taille de lot, motifs ignorés)
    /// et suivi d'avancement (pause, reprise, annulation, délai) pour les jobs V1.9.0.
    pub fn reindex_remote_with(
        &self,
        actor: &ActorContext,
        req: &ReindexRequest,
        opts: &IndexOptions,
        tracker: Option<&RepoTracker>,
    ) -> Result<ReindexReport, CodeGraphError> {
        if req.repo_id.trim().is_empty() || req.clone_url.trim().is_empty() {
            return Err(CodeGraphError::InvalidInput(
                "repo_id et clone_url sont obligatoires".to_string(),
            ));
        }
        let _ = self.require_project(&req.project_id)?;
        if let Some(t) = tracker {
            t.set_phase(ReindexPhase::Clone, 0);
            t.check_blocking()?;
        }

        let token = match req.auth_token_env.as_deref() {
            Some(env_name) if !env_name.trim().is_empty() => resolve_secret(env_name)?,
            _ => None,
        };

        let provider = self
            .packs
            .get(&req.project_id)
            .and_then(|p| p.repos.find_by_id(&req.repo_id).map(|r| r.source.provider));

        // Court-circuit incrémental strict par HEAD + filtres (`git ls-remote`, D021) : évite tout
        // clone et tout parcours disque lorsque le commit distant et les motifs d'exclusion sont
        // identiques au curseur déjà indexé.
        if !opts.force {
            if let Some(last_fp) = self.read_repo_cursor_head(&req.project_id, &req.repo_id) {
                if let Some(remote_head) = remote_head_commit(
                    &req.clone_url,
                    provider,
                    req.branch.as_deref(),
                    token.as_deref(),
                )? {
                    let expected_fp = cursor_fingerprint(&remote_head, &opts.ignore_patterns);
                    if expected_fp == last_fp {
                        let cached_files = self.count_repo_files(&req.project_id, &req.repo_id);
                        return Ok(ReindexReport {
                            project_id: req.project_id.clone(),
                            repo_id: req.repo_id.clone(),
                            head_commit: Some(remote_head),
                            files_scanned: cached_files,
                            files_indexed: 0,
                            files_skipped: cached_files,
                            files_removed: 0,
                            symbols_indexed: 0,
                            edges_indexed: 0,
                            skipped_unchanged: true,
                            vector_sync: None,
                            vector_sync_warning: None,
                        });
                    }
                }
            }
        }

        let ws = EphemeralWorkspace::create(&self.work_dir, &req.project_id, &req.repo_id)?;

        shallow_clone_into(
            &req.clone_url,
            provider,
            req.branch.as_deref(),
            token.as_deref(),
            ws.path(),
        )?;
        let head = read_head_commit(ws.path());
        self.reindex_directory_with(
            actor,
            &req.project_id,
            &req.repo_id,
            ws.path(),
            head,
            opts,
            tracker,
        )
        // `ws` est nettoyé automatiquement ici via `Drop`, succès comme erreur (D012).
    }

    /// Lit le dernier commit HEAD indexé pour `(project_id, repo_id)` dans `index_cursors`.
    pub fn read_repo_cursor_head(&self, project_id: &str, repo_id: &str) -> Option<String> {
        self.db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT last_fingerprint FROM index_cursors
                     WHERE project_id = ?1 AND source_id = ?2 AND source_kind = 'code'
                     LIMIT 1",
                    params![project_id, repo_id],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(StorageError::from)
            })
            .ok()
            .flatten()
            .filter(|fp| fp != "directory" && !fp.trim().is_empty())
    }

    fn count_repo_files(&self, project_id: &str, repo_id: &str) -> usize {
        self.db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(1) FROM code_files WHERE project_id = ?1 AND repo_id = ?2",
                    params![project_id, repo_id],
                    |r| r.get::<_, i64>(0),
                )
                .map_err(StorageError::from)
            })
            .ok()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0)
    }

    /// Nettoie les curseurs `index_cursors` (`source_kind = 'code'`) des dépôts retirés du pack
    /// afin d'éviter des alertes ou revectorisations fantômes (D021, A7=b).
    pub fn purge_orphan_repo_cursors(
        &self,
        project_id: &str,
        active_repo_ids: &[String],
    ) -> Result<usize, CodeGraphError> {
        self.db
            .with_conn(|conn| {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT source_id FROM index_cursors
                         WHERE project_id = ?1 AND source_kind = 'code'",
                    )
                    .map_err(StorageError::from)?;
                let rows = stmt
                    .query_map([project_id], |r| r.get::<_, String>(0))
                    .map_err(StorageError::from)?;
                let mut orphans = Vec::new();
                for row in rows {
                    let source_id = row.map_err(StorageError::from)?;
                    let repo = source_id.strip_prefix("codevec:").unwrap_or(&source_id);
                    if !active_repo_ids.iter().any(|r| r == repo) {
                        orphans.push(source_id);
                    }
                }
                drop(stmt);
                if orphans.is_empty() {
                    return Ok::<usize, StorageError>(0);
                }
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(StorageError::from)?;
                let mut deleted = 0usize;
                for sid in &orphans {
                    deleted += tx
                        .execute(
                            "DELETE FROM index_cursors WHERE project_id = ?1 AND source_id = ?2",
                            params![project_id, sid],
                        )
                        .map_err(StorageError::from)?;
                }
                tx.commit().map_err(StorageError::from)?;
                Ok(deleted)
            })
            .map_err(CodeGraphError::from)
    }

    /// Résout `clone_url`, `branch` et `token_env` depuis `repos.yaml` lorsque `cmd.clone_url`
    /// n'est pas fourni (utilisé par l'API, le MCP et les jobs de réindexation).
    pub fn resolve_reindex_request(
        &self,
        cmd: ReindexRepoCmd,
    ) -> Result<ReindexRequest, CodeGraphError> {
        let trimmed_repo = cmd.repo_id.trim();
        if trimmed_repo.is_empty() {
            return Err(CodeGraphError::InvalidInput(
                "repo_id est obligatoire".to_string(),
            ));
        }
        let pack = self
            .packs
            .get(&cmd.project_id)
            .ok_or_else(|| CodeGraphError::ProjectNotFound(cmd.project_id.clone()))?;

        let explicit_url = cmd
            .clone_url
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty());

        let (clone_url, branch, auth_token_env, optional) = match explicit_url {
            Some(url) => {
                let configured = pack.repos.find_by_id(trimmed_repo);
                // Le jeton déclaré d'un dépôt ne part JAMAIS vers une URL différente de celle
                // déclarée dans repos.yaml (D010). Une URL non déclarée ne peut utiliser aucun
                // `auth_token_env` et doit satisfaire `validate_git_clone_url`.
                let matched_repo = configured.filter(|r| r.source.clone_url.trim() == url);
                let effective_token = match matched_repo {
                    Some(repo) => match cmd
                        .auth_token_env
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        Some(req_env) if repo.source.token_env.as_deref() == Some(req_env) => {
                            Some(req_env.to_string())
                        }
                        Some(req_env) => {
                            return Err(CodeGraphError::InvalidInput(format!(
                                "auth_token_env '{req_env}' ne correspond pas au dépôt déclaré pour cette URL (D010)"
                            )));
                        }
                        None => repo.source.token_env.clone(),
                    },
                    None => {
                        if cmd
                            .auth_token_env
                            .as_deref()
                            .map(str::trim)
                            .is_some_and(|s| !s.is_empty())
                        {
                            return Err(CodeGraphError::InvalidInput(
                                "auth_token_env refusée pour une clone_url non déclarée dans repos.yaml (D010)".to_string(),
                            ));
                        }
                        crate::forge::validate_git_clone_url(&url)
                            .map_err(CodeGraphError::InvalidInput)?;
                        None
                    }
                };
                (
                    url,
                    cmd.branch
                        .or_else(|| matched_repo.and_then(|r| r.codegraph.branch.clone())),
                    effective_token,
                    matched_repo.is_some_and(|r| r.codegraph.optional),
                )
            }
            None => {
                let repo = pack.repos.find_by_id(trimmed_repo).ok_or_else(|| {
                    CodeGraphError::InvalidInput(format!(
                        "dépôt '{trimmed_repo}' introuvable dans repos.yaml du projet '{}' (fournissez clone_url ou déclarez-le dans repos.yaml)",
                        cmd.project_id
                    ))
                })?;
                (
                    repo.source.clone_url.clone(),
                    cmd.branch.or_else(|| repo.codegraph.branch.clone()),
                    cmd.auth_token_env.or_else(|| repo.source.token_env.clone()),
                    repo.codegraph.optional,
                )
            }
        };

        Ok(ReindexRequest {
            project_id: cmd.project_id,
            repo_id: trimmed_repo.to_string(),
            clone_url,
            branch,
            auth_token_env,
            optional,
        })
    }

    /// Ré-indexe un dépôt en résolvant automatiquement `clone_url`, `branch` et `token_env`
    /// depuis `repos.yaml` lorsque `cmd.clone_url` n'est pas fourni.
    pub fn reindex_configured_repo(
        &self,
        actor: &ActorContext,
        cmd: ReindexRepoCmd,
    ) -> Result<ReindexReport, CodeGraphError> {
        let req = self.resolve_reindex_request(cmd)?;
        self.reindex_remote(actor, &req)
    }

    /// Ré-indexe en lot tous les dépôts du projet ayant `codegraph.enabled: true` dans `repos.yaml`.
    pub fn reindex_all_enabled(
        &self,
        actor: &ActorContext,
        project_id: &str,
    ) -> Result<BatchReindexReport, CodeGraphError> {
        let pack = self
            .packs
            .get(project_id)
            .ok_or_else(|| CodeGraphError::ProjectNotFound(project_id.to_string()))?;

        let enabled_repos: Vec<_> = pack
            .repos
            .repositories
            .iter()
            .filter(|r| r.codegraph.enabled)
            .collect();

        let mut reports = Vec::with_capacity(enabled_repos.len());
        let mut errors = Vec::new();
        for repo in &enabled_repos {
            let req = ReindexRequest {
                project_id: project_id.to_string(),
                repo_id: repo.id.clone(),
                clone_url: repo.source.clone_url.clone(),
                branch: repo.codegraph.branch.clone(),
                auth_token_env: repo.source.token_env.clone(),
                optional: repo.codegraph.optional,
            };
            match self.reindex_remote(actor, &req) {
                Ok(rep) => reports.push(rep),
                Err(err) => errors.push(RepoReindexError {
                    repo_id: repo.id.clone(),
                    error: err.to_string(),
                }),
            }
        }

        Ok(BatchReindexReport {
            project_id: project_id.to_string(),
            total_repos: enabled_repos.len(),
            succeeded: reports.len(),
            failed: errors.len(),
            reports,
            errors,
        })
    }

    /// Indexe incrémentalement un répertoire déjà présent (appelé par `reindex_remote` et tests).
    pub fn reindex_directory(
        &self,
        actor: &ActorContext,
        project_id: &str,
        repo_id: &str,
        root_dir: &Path,
        head_commit: Option<String>,
    ) -> Result<ReindexReport, CodeGraphError> {
        self.reindex_directory_with(
            actor,
            project_id,
            repo_id,
            root_dir,
            head_commit,
            &IndexOptions::default(),
            None,
        )
    }

    /// Indexation incrémentale en lots courts (V1.9.0).
    ///
    /// La lecture des fichiers, l'empreinte SHA-256 et l'analyse AST se font hors du verrou
    /// SQLite, en parallèle sur `opts.threads` fils. Chaque lot de `opts.batch_files` fichiers est
    /// écrit dans sa propre transaction, puis le verrou est rendu : le reste du serveur (API,
    /// MCP, UI) n'attend jamais plus d'un lot. Chaque fichier est remplacé atomiquement ; un job
    /// interrompu reprend au prochain passage grâce aux empreintes `blob_sha`.
    #[allow(clippy::too_many_arguments)]
    pub fn reindex_directory_with(
        &self,
        actor: &ActorContext,
        project_id: &str,
        repo_id: &str,
        root_dir: &Path,
        head_commit: Option<String>,
        opts: &IndexOptions,
        tracker: Option<&RepoTracker>,
    ) -> Result<ReindexReport, CodeGraphError> {
        let pack_sha = self.require_project(project_id)?;
        let mut discovered = discover_source_files(root_dir)?;
        if !opts.ignore_patterns.is_empty() {
            discovered.retain(|f| !path_is_ignored(&f.rel_path, &opts.ignore_patterns));
        }
        let total = discovered.len();
        if let Some(t) = tracker {
            t.set_phase(ReindexPhase::Parse, total);
            t.check_blocking()?;
        }

        let mut report = ReindexReport {
            project_id: project_id.to_string(),
            repo_id: repo_id.to_string(),
            head_commit: head_commit.clone(),
            files_scanned: total,
            files_indexed: 0,
            files_skipped: 0,
            files_removed: 0,
            symbols_indexed: 0,
            edges_indexed: 0,
            skipped_unchanged: false,
            vector_sync: None,
            vector_sync_warning: None,
        };

        let existing = self.db.with_conn(|conn| {
            load_existing_file_shas(conn, project_id, repo_id).map_err(CodeGraphError::from)
        })?;

        let batch = opts.batch_files.clamp(1, MAX_BATCH_FILES);
        let threads = opts.threads.clamp(1, MAX_INDEX_THREADS);
        let mut done = 0usize;
        for chunk in discovered.chunks(batch) {
            if let Some(t) = tracker {
                t.check_blocking()?;
            }
            let prepared = prepare_files(chunk, &existing, threads)?;
            let mut to_write = Vec::with_capacity(prepared.len());
            for item in prepared {
                match item {
                    PreparedFile::Unchanged => report.files_skipped += 1,
                    PreparedFile::Parsed(entry) => to_write.push(entry),
                }
            }
            if !to_write.is_empty() {
                let (syms, edges) = self.db.with_conn(|conn| {
                    let tx = conn
                        .transaction_with_behavior(TransactionBehavior::Immediate)
                        .map_err(StorageError::from)?;
                    let mut syms = 0usize;
                    let mut edges = 0usize;
                    for entry in &to_write {
                        let (s, e) = replace_file_graph(
                            &tx,
                            &FileGraphInsert {
                                project_id,
                                repo_id,
                                rel_path: &entry.rel_path,
                                language: entry.language,
                                blob_sha: &entry.sha,
                                size_bytes: entry.size_bytes,
                                line_count: entry.line_count,
                            },
                            &entry.parsed,
                        )?;
                        syms += s;
                        edges += e;
                    }
                    tx.commit().map_err(StorageError::from)?;
                    Ok::<_, CodeGraphError>((syms, edges))
                })?;
                report.files_indexed += to_write.len();
                report.symbols_indexed += syms;
                report.edges_indexed += edges;
            }
            done += chunk.len();
            if let Some(t) = tracker {
                t.set_done(done);
            }
        }

        // Purge des fichiers supprimés du dépôt (CASCADE sur code_symbols et code_edges), par lots.
        let seen: BTreeSet<&str> = discovered.iter().map(|f| f.rel_path.as_str()).collect();
        let removed: Vec<&String> = existing
            .keys()
            .filter(|p| !seen.contains(p.as_str()))
            .collect();
        for chunk in removed.chunks(MAX_BATCH_FILES) {
            if let Some(t) = tracker {
                t.check_blocking()?;
            }
            self.db.with_conn(|conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(StorageError::from)?;
                for old_path in chunk {
                    tx.execute(
                        "DELETE FROM code_files WHERE project_id = ?1 AND repo_id = ?2 AND path = ?3",
                        params![project_id, repo_id, old_path],
                    )
                    .map_err(StorageError::from)?;
                }
                tx.commit().map_err(StorageError::from)?;
                Ok::<_, CodeGraphError>(())
            })?;
            report.files_removed += chunk.len();
        }

        if report.files_indexed > 0 || report.files_removed > 0 {
            self.resolve_internal_edge_targets_batched(project_id, repo_id, tracker)?;
            self.refresh_cross_repo_edges(project_id)?;
        }

        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            let alias = qdrant_collection_alias(project_id, "code");
            let fingerprint = head_commit
                .as_deref()
                .map(|h| cursor_fingerprint(h, &opts.ignore_patterns))
                .unwrap_or_else(|| "directory".to_string());
            tx.execute(
                "INSERT INTO index_cursors
                    (project_id, source_id, source_kind, collection_alias, active_collection, model_fingerprint, last_fingerprint)
                 VALUES (?1, ?2, 'code', ?3, ?3, 'sqlite_ast_only', ?4)
                 ON CONFLICT(project_id, source_id) DO UPDATE SET
                    last_fingerprint = excluded.last_fingerprint,
                    indexed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
                params![project_id, repo_id, alias, fingerprint],
            )
            .map_err(StorageError::from)?;

            let details = json!({
                "repo_id": repo_id,
                "indexed": report.files_indexed,
                "skipped": report.files_skipped,
                "removed": report.files_removed,
                "symbols": report.symbols_indexed,
            })
            .to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id,
                    entity_type: "codegraph",
                    entity_id: repo_id,
                    action: "codegraph_reindexed",
                    actor,
                    pack_sha256: Some(&pack_sha),
                    details_json: &details,
                },
            )?;

            tx.commit().map_err(StorageError::from)?;
            Ok::<_, CodeGraphError>(())
        })?;
        Ok(report)
    }

    /// Résout les cibles internes des arêtes hors verrou SQLite (index en mémoire O(S + I + E),
    /// correctif R-0006 / #30), puis applique les mises à jour par tranches courtes de
    /// `EDGE_RESOLVE_BATCH` lignes afin de ne jamais bloquer `/healthz` ni les autres requêtes.
    fn resolve_internal_edge_targets_batched(
        &self,
        project_id: &str,
        repo_id: &str,
        tracker: Option<&RepoTracker>,
    ) -> Result<(), CodeGraphError> {
        if let Some(t) = tracker {
            t.check_blocking()?;
        }
        let (raw_symbols, raw_imports) = self.db.with_conn(|conn| {
            let mut sym_stmt = conn
                .prepare_cached(
                    "SELECT id, file_id, name, qualified_name
                     FROM code_symbols
                     WHERE project_id = ?1 AND repo_id = ?2
                     ORDER BY id ASC",
                )
                .map_err(StorageError::from)?;
            let sym_rows = sym_stmt
                .query_map(params![project_id, repo_id], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })
                .map_err(StorageError::from)?;
            let mut symbols = Vec::new();
            for row in sym_rows {
                symbols.push(row.map_err(StorageError::from)?);
            }

            let mut imp_stmt = conn
                .prepare_cached(
                    "SELECT DISTINCT src.file_id, imp.dst_target
                     FROM code_edges imp
                     JOIN code_symbols src ON src.id = imp.src_symbol_id
                     WHERE imp.project_id = ?1 AND imp.repo_id = ?2 AND imp.kind = 'imports'",
                )
                .map_err(StorageError::from)?;
            let imp_rows = imp_stmt
                .query_map(params![project_id, repo_id], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(StorageError::from)?;
            let mut imports = Vec::new();
            for row in imp_rows {
                imports.push(row.map_err(StorageError::from)?);
            }

            Ok::<_, CodeGraphError>((symbols, imports))
        })?;

        if raw_symbols.is_empty() {
            return Ok(());
        }

        // Construction des index de résolution en mémoire (zéro verrou SQLite tenu).
        let index = EdgeResolutionIndex::build(raw_symbols, raw_imports);

        let mut last_id = 0_i64;
        loop {
            if let Some(t) = tracker {
                t.check_blocking()?;
            }
            let batch = self.db.with_conn(|conn| {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT id, src_symbol_id, dst_target
                         FROM code_edges
                         WHERE project_id = ?1 AND repo_id = ?2
                           AND dst_symbol_id IS NULL AND id > ?3
                         ORDER BY id ASC
                         LIMIT ?4",
                    )
                    .map_err(StorageError::from)?;
                let rows = stmt
                    .query_map(
                        params![project_id, repo_id, last_id, EDGE_RESOLVE_BATCH],
                        |row| {
                            Ok((
                                row.get::<_, i64>(0)?,
                                row.get::<_, i64>(1)?,
                                row.get::<_, String>(2)?,
                            ))
                        },
                    )
                    .map_err(StorageError::from)?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row.map_err(StorageError::from)?);
                }
                Ok::<_, CodeGraphError>(out)
            })?;

            let Some((hi, _, _)) = batch.last() else {
                break;
            };
            let hi = *hi;
            let count = i64::try_from(batch.len()).unwrap_or(i64::MAX);

            // Résolution 5 paliers en mémoire hors verrou SQLite.
            let mut updates: Vec<(i64, Option<i64>, &'static str)> = Vec::new();
            for (edge_id, src_symbol_id, dst_target) in &batch {
                if let Some((dst_symbol_id, confidence)) =
                    index.resolve(*src_symbol_id, dst_target.as_str())
                {
                    updates.push((*edge_id, dst_symbol_id, confidence));
                }
            }

            if !updates.is_empty() {
                self.db.with_conn(|conn| {
                    let tx = conn
                        .transaction_with_behavior(TransactionBehavior::Immediate)
                        .map_err(StorageError::from)?;
                    {
                        let mut upd = tx
                            .prepare_cached(
                                "UPDATE code_edges
                                 SET dst_symbol_id = ?2, confidence = ?3
                                 WHERE id = ?1",
                            )
                            .map_err(StorageError::from)?;
                        for (edge_id, dst_symbol_id, confidence) in &updates {
                            upd.execute(params![edge_id, dst_symbol_id, confidence])
                                .map_err(StorageError::from)?;
                        }
                    }
                    tx.commit().map_err(StorageError::from)?;
                    Ok::<_, CodeGraphError>(())
                })?;
            }

            last_id = hi;
            if count < EDGE_RESOLVE_BATCH {
                break;
            }
        }
        Ok(())
    }

    /// Recherche exacte/sous-chaîne bornée sur les symboles d'un projet (fonctionne sans LLM).
    pub fn search_symbols(
        &self,
        project_id: &str,
        query: &str,
        repo_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<CodeSymbol>, CodeGraphError> {
        self.search_symbols_filtered(
            project_id,
            query,
            SymbolSearchFilter {
                repo_id,
                language: None,
                path_prefix: None,
            },
            limit,
        )
    }

    /// Recherche lexicale BM25 via SQLite FTS5 (`code_symbols_fts`) avec filtres structurés
    /// (`repo_id`, `language`, `path_prefix`), et repli automatique sur `LIKE` si FTS5 ne retourne
    /// aucun résultat (ex. sous-chaîne interne courte). Retourne `(symbole, score_bm25_positif)`.
    pub fn search_symbols_fts_filtered(
        &self,
        project_id: &str,
        query: &str,
        filter: SymbolSearchFilter<'_>,
        limit: usize,
    ) -> Result<Vec<(CodeSymbol, f32)>, CodeGraphError> {
        let _ = self.require_project(project_id)?;
        let max_rows = clamp_limit(limit);
        let repo_opt = filter.repo_id.map(str::trim).filter(|s| !s.is_empty());
        let lang_opt = filter
            .language
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let path_like = filter
            .path_prefix
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| format!("{}%", p.replace('\\', "/").trim_start_matches('/')));

        if let Some(fts_query) = build_fts5_match_query(query) {
            let fts_hits = self.db.with_conn(|conn| {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT s.id, s.project_id, s.repo_id, f.path, f.language, s.kind,
                                s.name, s.qualified_name, s.signature, s.visibility,
                                s.start_line, s.end_line, s.doc_comment,
                                (-bm25(code_symbols_fts, 10.0, 8.0, 3.0, 2.0, 2.0, 1.5)) AS rank_score
                         FROM code_symbols_fts
                         JOIN code_symbols s ON s.id = code_symbols_fts.rowid
                         JOIN code_files f ON f.id = s.file_id
                         WHERE code_symbols_fts MATCH ?1
                           AND s.project_id = ?2
                           AND (?3 IS NULL OR s.repo_id = ?3)
                           AND (?4 IS NULL OR LOWER(f.language) = ?4)
                           AND (?5 IS NULL OR f.path LIKE ?5)
                         ORDER BY (LOWER(s.name) = LOWER(?6)) DESC, rank_score DESC, s.qualified_name ASC
                         LIMIT ?7",
                    )
                    .map_err(StorageError::from)?;
                let rows = stmt
                    .query_map(
                        params![
                            fts_query,
                            project_id,
                            repo_opt,
                            lang_opt,
                            path_like,
                            query.trim(),
                            max_rows
                        ],
                        |row| {
                            let sym = map_symbol_row(row)?;
                            let score: f64 = row.get(13)?;
                            Ok((sym, score as f32))
                        },
                    )
                    .map_err(StorageError::from)?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row.map_err(StorageError::from)?);
                }
                Ok::<_, CodeGraphError>(out)
            })?;
            if !fts_hits.is_empty() {
                return Ok(fts_hits);
            }
        }

        let fallback = self.search_symbols_filtered(project_id, query, filter, limit)?;
        Ok(fallback.into_iter().map(|s| (s, 1.0_f32)).collect())
    }

    /// Recherche exacte/sous-chaîne bornée avec filtres `repo_id`, `language` et `path_prefix`.
    pub fn search_symbols_filtered(
        &self,
        project_id: &str,
        query: &str,
        filter: SymbolSearchFilter<'_>,
        limit: usize,
    ) -> Result<Vec<CodeSymbol>, CodeGraphError> {
        let _ = self.require_project(project_id)?;
        let trimmed_q = query.trim();
        let pattern = format!("%{trimmed_q}%");
        let max_rows = clamp_limit(limit);
        let repo_opt = filter.repo_id.map(str::trim).filter(|s| !s.is_empty());
        let lang_opt = filter
            .language
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let path_like = filter
            .path_prefix
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| format!("{}%", p.replace('\\', "/").trim_start_matches('/')));

        self.db.with_conn(|conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT s.id, s.project_id, s.repo_id, f.path, f.language, s.kind,
                            s.name, s.qualified_name, s.signature, s.visibility,
                            s.start_line, s.end_line, s.doc_comment
                     FROM code_symbols s
                     JOIN code_files f ON f.id = s.file_id
                     WHERE s.project_id = ?1
                       AND (?2 IS NULL OR s.repo_id = ?2)
                       AND (?3 IS NULL OR LOWER(f.language) = ?3)
                       AND (?4 IS NULL OR f.path LIKE ?4)
                       AND (
                            s.name LIKE ?5
                            OR s.qualified_name LIKE ?5
                            OR f.path LIKE ?5
                            OR s.signature LIKE ?5
                            OR COALESCE(s.doc_comment, '') LIKE ?5
                       )
                     ORDER BY (s.name = ?6) DESC, s.qualified_name ASC
                     LIMIT ?7",
                )
                .map_err(StorageError::from)?;
            let rows = stmt
                .query_map(
                    params![
                        project_id, repo_opt, lang_opt, path_like, pattern, trimmed_q, max_rows
                    ],
                    map_symbol_row,
                )
                .map_err(StorageError::from)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(StorageError::from)?);
            }
            Ok(out)
        })
    }

    /// Résout un symbole exact par `name` ou `qualified_name`.
    pub fn get_symbol(
        &self,
        project_id: &str,
        name: &str,
        repo_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<CodeSymbol>, CodeGraphError> {
        let _ = self.require_project(project_id)?;
        let max_rows = clamp_limit(limit);
        let q = name.trim();

        self.db.with_conn(|conn| {
            let mut out = Vec::new();
            let mut stmt = conn
                .prepare_cached(
                    "SELECT s.id, s.project_id, s.repo_id, f.path, f.language, s.kind,
                            s.name, s.qualified_name, s.signature, s.visibility,
                            s.start_line, s.end_line, s.doc_comment
                     FROM code_symbols s
                     JOIN code_files f ON f.id = s.file_id
                     WHERE s.project_id = ?1
                       AND (?2 IS NULL OR s.repo_id = ?2)
                       AND (s.name = ?3 OR s.qualified_name = ?3)
                     ORDER BY s.qualified_name ASC
                     LIMIT ?4",
                )
                .map_err(StorageError::from)?;
            let rows = stmt
                .query_map(params![project_id, repo_id, q, max_rows], map_symbol_row)
                .map_err(StorageError::from)?;
            for row in rows {
                out.push(row.map_err(StorageError::from)?);
            }
            Ok(out)
        })
    }

    /// Recalcule et persiste les ponts inter-dépôts dans `code_cross_edges` (D029 Lot 3)
    /// afin que `graph_impact`, `graph_blast_radius` et `graph_bridges` traversent les dépôts.
    pub fn refresh_cross_repo_edges(&self, project_id: &str) -> Result<usize, CodeGraphError> {
        let _ = self.require_project(project_id)?;
        self.db.with_conn(|conn| {
            let repo_count: i64 = conn
                .query_row(
                    "SELECT COUNT(DISTINCT repo_id) FROM code_symbols WHERE project_id = ?1",
                    params![project_id],
                    |r| r.get(0),
                )
                .map_err(StorageError::from)?;
            if repo_count < 2 {
                conn.execute(
                    "DELETE FROM code_cross_edges WHERE project_id = ?1",
                    params![project_id],
                )
                .map_err(StorageError::from)?;
                return Ok(0);
            }

            let mut symbols = Vec::new();
            {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT s.id, s.repo_id, s.kind, s.name, s.qualified_name, f.path,
                                (s.doc_comment IS NOT NULL AND TRIM(s.doc_comment) != '')
                         FROM code_symbols s
                         JOIN code_files f ON f.id = s.file_id
                         WHERE s.project_id = ?1
                         ORDER BY s.id ASC",
                    )
                    .map_err(StorageError::from)?;
                let rows = stmt
                    .query_map(params![project_id], |r| {
                        Ok(CompactSymbol {
                            id: r.get(0)?,
                            repo_id: r.get(1)?,
                            kind: r.get(2)?,
                            name: r.get(3)?,
                            qualified_name: r.get(4)?,
                            file_path: r.get(5)?,
                            has_doc: r.get::<_, i64>(6)? != 0,
                        })
                    })
                    .map_err(StorageError::from)?;
                for row in rows {
                    symbols.push(row.map_err(StorageError::from)?);
                }
            }

            let analysis = analyze_cross_repo_bridges(conn, project_id, &symbols, 20_000)?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            tx.execute(
                "DELETE FROM code_cross_edges WHERE project_id = ?1",
                params![project_id],
            )
            .map_err(StorageError::from)?;
            {
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT OR IGNORE INTO code_cross_edges
                            (project_id, src_symbol_id, dst_symbol_id, src_repo, dst_repo, kind, target_name, confidence)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'cross_repo')",
                    )
                    .map_err(StorageError::from)?;
                for edge in &analysis.cross_edges {
                    stmt.execute(params![
                        project_id,
                        edge.source,
                        edge.target,
                        edge.src_repo,
                        edge.dst_repo,
                        edge.kind,
                        edge.target_name,
                    ])
                    .map_err(StorageError::from)?;
                }
            }
            tx.commit().map_err(StorageError::from)?;
            Ok(analysis.cross_edges.len())
        })
    }

    /// Retourne les ponts inter-dépôts et contrats partagés d'un projet (`graph_bridges`).
    pub fn list_cross_repo_bridges(
        &self,
        project_id: &str,
        repo_id: Option<&str>,
        limit: usize,
    ) -> Result<CrossRepoBridgesReport, CodeGraphError> {
        let _ = self.require_project(project_id)?;
        let cap = limit.clamp(1, 500);
        let analytics = self.compute_or_load_graph_analytics(project_id)?;
        let repo_filter = repo_id.map(str::trim).filter(|s| !s.is_empty());

        let bridges: Vec<_> = analytics
            .bridges
            .iter()
            .filter(|b| repo_filter.is_none_or(|rf| b.src_repo == rf || b.dst_repo == rf))
            .cloned()
            .collect();
        let cross_edges: Vec<_> = analytics
            .cross_edges
            .iter()
            .filter(|e| repo_filter.is_none_or(|rf| e.src_repo == rf || e.dst_repo == rf))
            .take(cap)
            .cloned()
            .collect();
        let total_cross_edges = analytics
            .cross_edges
            .iter()
            .filter(|e| repo_filter.is_none_or(|rf| e.src_repo == rf || e.dst_repo == rf))
            .count();

        Ok(CrossRepoBridgesReport {
            project_id: project_id.to_string(),
            total_cross_edges,
            bridges,
            cross_edges,
        })
    }

    /// Enregistre une liaison explicite `Tâche <-> Symbole/Commit` dans `task_symbol_links` (D029 Lot 3).
    #[allow(clippy::too_many_arguments)]
    pub fn link_task_symbol(
        &self,
        project_id: &str,
        task_id: &str,
        symbol_qname: &str,
        repo_id: Option<&str>,
        commit_sha: Option<&str>,
        link_kind: &str,
    ) -> Result<TaskSymbolLink, CodeGraphError> {
        let _ = self.require_project(project_id)?;
        let qn = symbol_qname.trim();
        if qn.is_empty() {
            return Err(CodeGraphError::InvalidInput(
                "symbol_qname est obligatoire".to_string(),
            ));
        }
        let kind = match link_kind.trim() {
            "mentioned" | "touched" | "evidence" | "decision" => link_kind.trim(),
            _ => "touched",
        };
        let resolved_sym = self
            .get_symbol(project_id, qn, repo_id, 1)?
            .into_iter()
            .next();
        let sym_id = resolved_sym.as_ref().map(|s| s.id);
        let eff_repo = repo_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| resolved_sym.as_ref().map(|s| s.repo_id.clone()))
            .unwrap_or_default();
        let eff_qname = resolved_sym
            .as_ref()
            .map_or_else(|| qn.to_string(), |s| s.qualified_name.clone());
        let sha = commit_sha.unwrap_or("").trim().to_string();

        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO task_symbol_links
                    (project_id, task_id, symbol_id, repo_id, symbol_qname, commit_sha, link_kind)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(project_id, task_id, symbol_qname, link_kind) DO UPDATE SET
                    symbol_id = COALESCE(excluded.symbol_id, task_symbol_links.symbol_id),
                    repo_id = CASE WHEN excluded.repo_id != '' THEN excluded.repo_id ELSE task_symbol_links.repo_id END,
                    commit_sha = CASE WHEN excluded.commit_sha != '' THEN excluded.commit_sha ELSE task_symbol_links.commit_sha END",
                params![project_id, task_id, sym_id, eff_repo, eff_qname, sha, kind],
            )
            .map_err(StorageError::from)?;
            let created_at: String = conn
                .query_row(
                    "SELECT created_at FROM task_symbol_links
                     WHERE project_id = ?1 AND task_id = ?2 AND symbol_qname = ?3 AND link_kind = ?4",
                    params![project_id, task_id, eff_qname, kind],
                    |r| r.get(0),
                )
                .map_err(StorageError::from)?;
            Ok(TaskSymbolLink {
                task_id: task_id.to_string(),
                symbol_id: sym_id,
                repo_id: eff_repo,
                symbol_qname: eff_qname,
                commit_sha: sha,
                link_kind: kind.to_string(),
                created_at,
            })
        })
    }

    /// Liste les liaisons `task_symbol_links` pour une tâche (ou pour tout le projet si `task_id` est `None`).
    pub fn list_task_symbol_links(
        &self,
        project_id: &str,
        task_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TaskSymbolLink>, CodeGraphError> {
        let _ = self.require_project(project_id)?;
        let cap = clamp_limit(limit);
        self.db.with_conn(|conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT task_id, symbol_id, repo_id, symbol_qname, commit_sha, link_kind, created_at
                     FROM task_symbol_links
                     WHERE project_id = ?1
                       AND (?2 IS NULL OR task_id = ?2)
                     ORDER BY created_at DESC, id DESC
                     LIMIT ?3",
                )
                .map_err(StorageError::from)?;
            let rows = stmt
                .query_map(params![project_id, task_id, cap], |r| {
                    Ok(TaskSymbolLink {
                        task_id: r.get(0)?,
                        symbol_id: r.get(1)?,
                        repo_id: r.get(2)?,
                        symbol_qname: r.get(3)?,
                        commit_sha: r.get(4)?,
                        link_kind: r.get(5)?,
                        created_at: r.get(6)?,
                    })
                })
                .map_err(StorageError::from)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(StorageError::from)?);
            }
            Ok(out)
        })
    }

    /// Retourne les appelants (y compris tests et ponts cross-repo persistés) d'un symbole donné.
    /// Les arêtes marquées `ambiguous` (noms génériques non désambiguïsés) sont exclues des
    /// correspondances aveugles sur `dst_target` pour éviter les faux positifs (D029 Lot 3).
    pub fn callers(
        &self,
        project_id: &str,
        symbol_query: &str,
        limit: usize,
    ) -> Result<Vec<GraphRelation>, CodeGraphError> {
        let _ = self.require_project(project_id)?;
        let max_rows = clamp_limit(limit);
        let q = symbol_query.trim();

        self.db.with_conn(|conn| {
            let mut out = Vec::new();
            let mut seen_src: BTreeSet<(i64, String, i64)> = BTreeSet::new();
            {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT e.kind, e.line, e.dst_target, e.confidence,
                                s.id, s.project_id, s.repo_id, f.path, f.language, s.kind,
                                s.name, s.qualified_name, s.signature, s.visibility,
                                s.start_line, s.end_line, s.doc_comment
                         FROM code_edges e
                         JOIN code_symbols s ON s.id = e.src_symbol_id
                         JOIN code_files f ON f.id = s.file_id
                         LEFT JOIN code_symbols d ON d.id = e.dst_symbol_id
                         WHERE e.project_id = ?1
                           AND e.kind IN ('calls', 'tests', 'implements', 'extends')
                           AND (
                               (e.dst_symbol_id IS NOT NULL AND (d.name = ?2 OR d.qualified_name = ?2))
                               OR (e.dst_symbol_id IS NULL AND e.confidence != 'ambiguous' AND e.dst_target = ?2)
                           )
                         ORDER BY f.path ASC, e.line ASC
                         LIMIT ?3",
                    )
                    .map_err(StorageError::from)?;
                let rows = stmt
                    .query_map(params![project_id, q, max_rows], map_relation_row)
                    .map_err(StorageError::from)?;
                for row in rows {
                    let rel = row.map_err(StorageError::from)?;
                    if let Some(ref sym) = rel.symbol {
                        seen_src.insert((sym.id, rel.edge_kind.as_str().to_string(), rel.line));
                    }
                    out.push(rel);
                }
            }

            // Complément inter-dépôts depuis `code_cross_edges` (D029 Lot 3)
            if (out.len() as i64) < max_rows {
                let remaining = max_rows - (out.len() as i64);
                let mut stmt_x = conn
                    .prepare_cached(
                        "SELECT cx.kind, 0 AS line, cx.target_name, cx.confidence,
                                s.id, s.project_id, s.repo_id, f.path, f.language, s.kind,
                                s.name, s.qualified_name, s.signature, s.visibility,
                                s.start_line, s.end_line, s.doc_comment
                         FROM code_cross_edges cx
                         JOIN code_symbols s ON s.id = cx.src_symbol_id
                         JOIN code_files f ON f.id = s.file_id
                         JOIN code_symbols d ON d.id = cx.dst_symbol_id
                         WHERE cx.project_id = ?1
                           AND (d.name = ?2 OR d.qualified_name = ?2 OR cx.target_name = ?2)
                         ORDER BY f.path ASC
                         LIMIT ?3",
                    )
                    .map_err(StorageError::from)?;
                let rows = stmt_x
                    .query_map(params![project_id, q, remaining], map_relation_row)
                    .map_err(StorageError::from)?;
                for row in rows {
                    let rel = row.map_err(StorageError::from)?;
                    let dup = rel.symbol.as_ref().is_some_and(|sym| {
                        !seen_src.insert((sym.id, rel.edge_kind.as_str().to_string(), rel.line))
                    });
                    if !dup {
                        out.push(rel);
                    }
                }
            }

            Ok(out)
        })
    }

    /// Retourne les cibles appelées par un symbole donné (intra-dépôt + ponts cross-repo).
    pub fn callees(
        &self,
        project_id: &str,
        symbol_query: &str,
        limit: usize,
    ) -> Result<Vec<GraphRelation>, CodeGraphError> {
        let _ = self.require_project(project_id)?;
        let max_rows = clamp_limit(limit);
        let q = symbol_query.trim();

        self.db.with_conn(|conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT e.kind, e.line, e.dst_target, e.confidence,
                            d.id, d.project_id, d.repo_id, df.path, df.language, d.kind,
                            d.name, d.qualified_name, d.signature, d.visibility,
                            d.start_line, d.end_line, d.doc_comment
                     FROM code_edges e
                     JOIN code_symbols s ON s.id = e.src_symbol_id
                     LEFT JOIN code_symbols d ON d.id = e.dst_symbol_id
                     LEFT JOIN code_files df ON df.id = d.file_id
                     WHERE e.project_id = ?1
                       AND e.kind IN ('calls', 'tests')
                       AND (s.name = ?2 OR s.qualified_name = ?2)
                     ORDER BY e.line ASC
                     LIMIT ?3",
                )
                .map_err(StorageError::from)?;
            let rows = stmt
                .query_map(params![project_id, q, max_rows], map_optional_relation_row)
                .map_err(StorageError::from)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(StorageError::from)?);
            }
            Ok(out)
        })
    }

    /// Analyse d'impact BFS bornée (1 à 3 sauts) : symboles impactés + tests à relancer.
    pub fn impact(
        &self,
        project_id: &str,
        target: &str,
        max_depth: usize,
        limit: usize,
    ) -> Result<ImpactReport, CodeGraphError> {
        let _ = self.require_project(project_id)?;
        let depth_cap = max_depth.clamp(1, 3);
        let max_items = limit.clamp(1, 100);

        let trimmed_target = target.trim();
        let all_matches = self.search_symbols(project_id, trimmed_target, None, 20)?;
        let exact: Vec<CodeSymbol> = all_matches
            .iter()
            .filter(|s| s.name == trimmed_target || s.qualified_name == trimmed_target)
            .cloned()
            .collect();
        let direct_symbols = if exact.is_empty() { all_matches } else { exact };
        let mut visited_ids: BTreeSet<i64> = direct_symbols.iter().map(|s| s.id).collect();
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();
        for sym in &direct_symbols {
            queue.push_back((sym.name.clone(), 0));
        }
        if queue.is_empty() {
            queue.push_back((target.trim().to_string(), 0));
        }

        let mut impacted = Vec::new();
        let mut related_tests = Vec::new();

        while let Some((sym_name, depth)) = queue.pop_front() {
            if depth >= depth_cap || impacted.len() >= max_items {
                break;
            }
            let incoming = self.callers(project_id, &sym_name, 50)?;
            for rel in incoming {
                let Some(caller_sym) = rel.symbol else {
                    continue;
                };
                if !visited_ids.insert(caller_sym.id) {
                    continue;
                }
                let is_test = rel.edge_kind == EdgeKind::Tests
                    || caller_sym.name.starts_with("test_")
                    || caller_sym.file_path.starts_with("tests/");
                if is_test {
                    related_tests.push(caller_sym);
                } else {
                    let next_name = caller_sym.name.clone();
                    impacted.push(caller_sym);
                    queue.push_back((next_name, depth + 1));
                }
                if impacted.len() >= max_items {
                    break;
                }
            }
        }

        Ok(ImpactReport {
            project_id: project_id.to_string(),
            target: target.to_string(),
            max_depth: depth_cap,
            direct_symbols,
            impacted_symbols: impacted,
            related_tests,
        })
    }

    /// Construit une tranche compacte du graphe pour le paquet JSON *Just-In-Time* (D007).
    pub fn build_context_slice(
        &self,
        project_id: &str,
        query_text: &str,
        max_symbols: usize,
    ) -> Result<Option<CodeGraphSlice>, CodeGraphError> {
        self.build_context_slice_filtered(project_id, query_text, max_symbols, &[], &[])
    }

    /// Variante de [`Self::build_context_slice`] filtrée par dépôts et langages issus des
    /// domaines de la tâche (D021, A2=a).
    pub fn build_context_slice_filtered(
        &self,
        project_id: &str,
        query_text: &str,
        max_symbols: usize,
        repo_ids: &[String],
        languages: &[&str],
    ) -> Result<Option<CodeGraphSlice>, CodeGraphError> {
        let terms = extract_query_terms(query_text);
        if terms.is_empty() {
            return Ok(None);
        }

        let cap = max_symbols.clamp(1, 12);
        let mut seen = BTreeSet::new();
        let mut symbols = Vec::new();
        let mut related_tests = Vec::new();
        let mut seen_tests = BTreeSet::new();

        let repo_filters: Vec<Option<&str>> = if repo_ids.is_empty() {
            vec![None]
        } else {
            repo_ids.iter().map(|r| Some(r.as_str())).collect()
        };
        let lang_filters: Vec<Option<&str>> = if languages.is_empty() {
            vec![None]
        } else {
            languages.iter().copied().map(Some).collect()
        };

        for term in terms {
            if symbols.len() >= cap {
                break;
            }
            for &repo_opt in &repo_filters {
                for &lang_opt in &lang_filters {
                    if symbols.len() >= cap {
                        break;
                    }
                    let found = self.search_symbols_filtered(
                        project_id,
                        &term,
                        SymbolSearchFilter {
                            repo_id: repo_opt,
                            language: lang_opt,
                            path_prefix: None,
                        },
                        4,
                    )?;
                    for sym in found {
                        if sym.kind == SymbolKind::Module {
                            continue;
                        }
                        if seen.insert(sym.id) {
                            if let Ok(incoming) = self.callers(project_id, &sym.name, 5) {
                                for rel in incoming {
                                    if rel.edge_kind == EdgeKind::Tests {
                                        if let Some(test_sym) = rel.symbol {
                                            if seen_tests.insert(test_sym.id)
                                                && related_tests.len() < 6
                                            {
                                                related_tests.push(test_sym);
                                            }
                                        }
                                    }
                                }
                            }
                            symbols.push(sym);
                            if symbols.len() >= cap {
                                break;
                            }
                        }
                    }
                }
            }
        }

        if symbols.is_empty() {
            return Ok(None);
        }

        Ok(Some(CodeGraphSlice {
            source: "codegraph_sqlite",
            symbols,
            related_tests,
        }))
    }

    /// Enrichit le champ `context_bundle` d'un paquet JSON *Just-In-Time* avec la tranche
    /// structurelle pertinente du graphe de code (sans échouer si le graphe est vide).
    /// Respecte la pertinence par profil et domaines (D021, A2=a) : n'injecte aucun symbole code
    /// sur une tâche purement documentaire ou de pilotage.
    pub fn enrich_task_context(&self, packet: &mut crate::domain::TaskContextPacket) {
        let known_repos: Vec<String> = self
            .packs
            .get(&packet.project_id)
            .map(|p| p.repos.repositories.iter().map(|r| r.id.clone()).collect())
            .unwrap_or_default();

        if is_non_code_task(
            packet.task.profile.as_str(),
            &packet.task.domains,
            &known_repos,
        ) {
            return;
        }

        let (target_repos, target_langs) = domain_code_filters(&packet.task.domains, &known_repos);
        let mut query = packet.task.title.clone();
        if let Some(next) = &packet.task.next_action {
            query.push(' ');
            query.push_str(next);
        }
        for domain in &packet.task.domains {
            if !is_non_code_domain(domain) {
                query.push(' ');
                query.push_str(domain);
            }
        }
        if let Ok(Some(slice)) = self.build_context_slice_filtered(
            &packet.project_id,
            &query,
            8,
            &target_repos,
            &target_langs,
        ) {
            if let Ok(val) = serde_json::to_value(slice) {
                packet.context_bundle = Some(val);
            }
        }
    }

    pub(super) fn require_project(&self, project_id: &str) -> Result<String, CodeGraphError> {
        self.packs
            .get(project_id)
            .map(|p| p.sha256.clone())
            .ok_or_else(|| CodeGraphError::ProjectNotFound(project_id.to_string()))
    }
}

struct DiscoveredFile {
    abs_path: PathBuf,
    rel_path: String,
    language: CodeLanguage,
}

fn discover_source_files(root: &Path) -> Result<Vec<DiscoveredFile>, CodeGraphError> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let file_type = entry.file_type()?;
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if !IGNORED_DIRS.contains(&name_str.as_ref()) {
                    stack.push(path);
                }
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            let meta = entry.metadata()?;
            if meta.len() > MAX_FILE_BYTES {
                continue;
            }
            let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
                continue;
            };
            let Some(language) = CodeLanguage::from_extension(ext) else {
                continue;
            };
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            files.push(DiscoveredFile {
                abs_path: path,
                rel_path: rel,
                language,
            });
        }
    }

    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(files)
}

fn load_existing_file_shas(
    tx: &rusqlite::Connection,
    project_id: &str,
    repo_id: &str,
) -> Result<BTreeMap<String, String>, StorageError> {
    let mut stmt = tx.prepare_cached(
        "SELECT path, blob_sha FROM code_files WHERE project_id = ?1 AND repo_id = ?2",
    )?;
    let rows = stmt.query_map(params![project_id, repo_id], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut map = BTreeMap::new();
    for row in rows {
        let (path, sha) = row?;
        map.insert(path, sha);
    }
    Ok(map)
}

/// Fichier lu, comparé et analysé hors du verrou SQLite.
enum PreparedFile {
    Unchanged,
    Parsed(Box<ParsedEntry>),
}

struct ParsedEntry {
    rel_path: String,
    language: &'static str,
    sha: String,
    size_bytes: i64,
    line_count: i64,
    parsed: crate::codegraph::ParsedFile,
}

fn prepare_one(
    entry: &DiscoveredFile,
    existing: &BTreeMap<String, String>,
) -> Result<PreparedFile, CodeGraphError> {
    let bytes = std::fs::read(&entry.abs_path)?;
    let sha = sha256_hex(&bytes);
    if existing.get(&entry.rel_path).map(String::as_str) == Some(sha.as_str()) {
        return Ok(PreparedFile::Unchanged);
    }
    let Ok(source) = std::str::from_utf8(&bytes) else {
        return Ok(PreparedFile::Unchanged);
    };
    let parsed = parse_source(&entry.rel_path, source, entry.language)?;
    Ok(PreparedFile::Parsed(Box::new(ParsedEntry {
        rel_path: entry.rel_path.clone(),
        language: entry.language.as_str(),
        sha,
        size_bytes: i64::try_from(bytes.len()).unwrap_or(0),
        line_count: i64::try_from(source.lines().count()).unwrap_or(0),
        parsed,
    })))
}

/// Prépare un lot de fichiers sur `threads` fils (parallélisme borné), en conservant l'ordre.
fn prepare_files(
    chunk: &[DiscoveredFile],
    existing: &BTreeMap<String, String>,
    threads: usize,
) -> Result<Vec<PreparedFile>, CodeGraphError> {
    let workers = threads.min(chunk.len());
    if workers <= 1 {
        return chunk.iter().map(|f| prepare_one(f, existing)).collect();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results: std::sync::Mutex<Vec<(usize, Result<PreparedFile, CodeGraphError>)>> =
        std::sync::Mutex::new(Vec::with_capacity(chunk.len()));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let idx = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(file) = chunk.get(idx) else {
                    break;
                };
                let outcome = prepare_one(file, existing);
                if let Ok(mut guard) = results.lock() {
                    guard.push((idx, outcome));
                }
            });
        }
    });
    let mut collected = results
        .into_inner()
        .map_err(|_| CodeGraphError::Storage(StorageError::LockPoisoned))?;
    if collected.len() != chunk.len() {
        return Err(CodeGraphError::Storage(StorageError::LockPoisoned));
    }
    collected.sort_by_key(|(idx, _)| *idx);
    collected.into_iter().map(|(_, r)| r).collect()
}

struct FileGraphInsert<'a> {
    project_id: &'a str,
    repo_id: &'a str,
    rel_path: &'a str,
    language: &'a str,
    blob_sha: &'a str,
    size_bytes: i64,
    line_count: i64,
}

fn replace_file_graph(
    tx: &Transaction<'_>,
    info: &FileGraphInsert<'_>,
    parsed: &crate::codegraph::ParsedFile,
) -> Result<(usize, usize), StorageError> {
    tx.execute(
        "DELETE FROM code_files WHERE project_id = ?1 AND repo_id = ?2 AND path = ?3",
        params![info.project_id, info.repo_id, info.rel_path],
    )?;

    tx.execute(
        "INSERT INTO code_files (project_id, repo_id, path, language, blob_sha, size_bytes, line_count)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            info.project_id,
            info.repo_id,
            info.rel_path,
            info.language,
            info.blob_sha,
            info.size_bytes,
            info.line_count,
        ],
    )?;
    let file_id = tx.last_insert_rowid();

    let mut qname_to_id: BTreeMap<&str, i64> = BTreeMap::new();
    let mut sym_stmt = tx.prepare_cached(
        "INSERT INTO code_symbols
            (project_id, repo_id, file_id, kind, name, qualified_name, signature, visibility, start_line, end_line, doc_comment)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;
    let mut fts_stmt = tx.prepare_cached(
        "INSERT INTO code_symbols_fts (rowid, name, qualified_name, signature, doc_comment, file_path, tokens)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;
    for sym in &parsed.symbols {
        let start_line = i64::try_from(sym.start_line).unwrap_or(1);
        let end_line = i64::try_from(sym.end_line).unwrap_or(start_line);
        let doc_str = sym.doc_comment.as_deref().unwrap_or("");
        sym_stmt.execute(params![
            info.project_id,
            info.repo_id,
            file_id,
            sym.kind.as_str(),
            sym.name,
            sym.qualified_name,
            sym.signature,
            sym.visibility,
            start_line,
            end_line,
            sym.doc_comment,
        ])?;
        let sym_id = tx.last_insert_rowid();
        let token_bag = tokenize_identifiers(&format!(
            "{} {} {} {} {}",
            sym.name, sym.qualified_name, sym.signature, doc_str, info.rel_path
        ))
        .join(" ");
        fts_stmt.execute(params![
            sym_id,
            sym.name,
            sym.qualified_name,
            sym.signature,
            doc_str,
            info.rel_path,
            token_bag,
        ])?;
        qname_to_id.insert(sym.qualified_name.as_str(), sym_id);
    }

    let mut edge_stmt = tx.prepare_cached(
        "INSERT INTO code_edges (project_id, repo_id, src_symbol_id, dst_symbol_id, dst_target, kind, line)
         VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6)",
    )?;
    let mut edges_inserted = 0usize;
    let fallback_src = qname_to_id.values().next().copied();
    for edge in &parsed.edges {
        let Some(src_id) = qname_to_id
            .get(edge.src_qualified_name.as_str())
            .copied()
            .or(fallback_src)
        else {
            continue;
        };
        let line = i64::try_from(edge.line).unwrap_or(0);
        edge_stmt.execute(params![
            info.project_id,
            info.repo_id,
            src_id,
            edge.dst_target,
            edge.kind.as_str(),
            line,
        ])?;
        edges_inserted += 1;
    }

    Ok((parsed.symbols.len(), edges_inserted))
}

/// Index en mémoire de résolution des arêtes AST à 5 paliers (D029, correctif R-0006 / #30) :
/// 1. `exact` : correspondance exacte sur `qualified_name` ;
/// 2. `same_file` : même `file_id` que la source, cible unique (`id != src_symbol_id`) ;
/// 3. `imported` : cible unique parmi les symboles dont le nom ou le chemin qualifié (`::` → `/`)
///    est référencé par un import du fichier source (insensible à la casse ASCII) ;
/// 4. `unique_name` : nom unique dans tout le dépôt (`len == 1`) ;
/// 5. `ambiguous` : homonymes multiples dans le dépôt (`len > 1`, `dst_symbol_id = None`).
struct EdgeResolutionIndex {
    symbol_file: HashMap<i64, i64>,
    by_qualified: HashMap<String, i64>,
    by_file_name: HashMap<i64, HashMap<String, Vec<i64>>>,
    by_name: HashMap<String, Vec<(i64, String)>>,
    imports_by_file: HashMap<i64, Vec<String>>,
}

impl EdgeResolutionIndex {
    fn build(symbols: Vec<(i64, i64, String, String)>, imports: Vec<(i64, String)>) -> Self {
        let mut symbol_file = HashMap::with_capacity(symbols.len());
        let mut by_qualified = HashMap::with_capacity(symbols.len());
        let mut by_file_name: HashMap<i64, HashMap<String, Vec<i64>>> = HashMap::new();
        let mut by_name: HashMap<String, Vec<(i64, String)>> = HashMap::new();

        for (sym_id, file_id, name, qualified_name) in symbols {
            symbol_file.insert(sym_id, file_id);
            let slash_lower = qualified_name.replace("::", "/").to_ascii_lowercase();
            by_qualified.entry(qualified_name).or_insert(sym_id);
            by_file_name
                .entry(file_id)
                .or_default()
                .entry(name.clone())
                .or_default()
                .push(sym_id);
            by_name.entry(name).or_default().push((sym_id, slash_lower));
        }

        let mut imports_by_file: HashMap<i64, Vec<String>> = HashMap::new();
        for (file_id, dst_target) in imports {
            let lower = dst_target.to_ascii_lowercase();
            let list = imports_by_file.entry(file_id).or_default();
            if !list.iter().any(|existing| existing == &lower) {
                list.push(lower);
            }
        }

        Self {
            symbol_file,
            by_qualified,
            by_file_name,
            by_name,
            imports_by_file,
        }
    }

    fn resolve(&self, src_symbol_id: i64, dst_target: &str) -> Option<(Option<i64>, &'static str)> {
        // 1. Match exact sur `qualified_name`
        if let Some(&dst_id) = self.by_qualified.get(dst_target) {
            return Some((Some(dst_id), "exact"));
        }

        // 2. Match sur `name` dans le même fichier que le symbole source (unique, hors auto-réf)
        let src_file = self.symbol_file.get(&src_symbol_id).copied();
        if let Some(file_id) = src_file {
            if let Some(ids) = self
                .by_file_name
                .get(&file_id)
                .and_then(|m| m.get(dst_target))
            {
                let mut iter = ids.iter().copied().filter(|&id| id != src_symbol_id);
                if let (Some(only), None) = (iter.next(), iter.next()) {
                    return Some((Some(only), "same_file"));
                }
            }
        }

        let candidates = self.by_name.get(dst_target)?;

        // 3. Match sur `name` dans un module explicitement importé par le fichier source
        if let Some(file_imports) = src_file.and_then(|fid| self.imports_by_file.get(&fid)) {
            let target_lower = dst_target.to_ascii_lowercase();
            if file_imports.iter().any(|imp| imp.contains(&target_lower)) {
                if candidates.len() == 1 {
                    if let Some(&(dst_id, _)) = candidates.first() {
                        return Some((Some(dst_id), "imported"));
                    }
                }
            } else {
                let mut matched_id: Option<i64> = None;
                let mut multiple = false;
                for &(sym_id, ref slash_lower) in candidates {
                    if file_imports.iter().any(|imp| imp.contains(slash_lower)) {
                        match matched_id {
                            None => matched_id = Some(sym_id),
                            Some(prev) if prev == sym_id => {}
                            Some(_) => {
                                multiple = true;
                                break;
                            }
                        }
                    }
                }
                if !multiple {
                    if let Some(dst_id) = matched_id {
                        return Some((Some(dst_id), "imported"));
                    }
                }
            }
        }

        // 4. Match sur `name` uniquement si ce nom est UNIQUE dans tout le dépôt
        if candidates.len() == 1 {
            if let Some(&(dst_id, _)) = candidates.first() {
                return Some((Some(dst_id), "unique_name"));
            }
        }

        // 5. Homonymes multiples (`new`, `default`, `run`…) : marque `ambiguous` sans cible
        if candidates.len() > 1 {
            return Some((None, "ambiguous"));
        }

        None
    }
}

fn validate_codegraph_git_url(clone_url: &str) -> Result<&str, CodeGraphError> {
    let trimmed = clone_url.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.contains('\0')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(CodeGraphError::InvalidInput(
            "adresse de clonage refusée (caractère invalide ou option)".to_string(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("ext::") || lower.contains("::ext:") {
        return Err(CodeGraphError::InvalidInput(
            "adresse de clonage refusée (transport ext:: interdit)".to_string(),
        ));
    }
    if !lower.starts_with("file://") {
        crate::forge::validate_git_clone_url(trimmed).map_err(CodeGraphError::InvalidInput)?;
    }
    Ok(trimmed)
}

fn validate_codegraph_branch(branch: &str) -> Result<&str, CodeGraphError> {
    let br = branch.trim();
    if br.starts_with('-')
        || br.contains('\0')
        || br.chars().any(|c| c.is_control() || c.is_whitespace())
        || br.contains("..")
    {
        return Err(CodeGraphError::InvalidInput(format!(
            "nom de branche Git invalide : '{br}'"
        )));
    }
    Ok(br)
}

fn remote_head_commit(
    clone_url: &str,
    provider: Option<GitProviderKind>,
    branch: Option<&str>,
    token: Option<&str>,
) -> Result<Option<String>, CodeGraphError> {
    let clean_url = validate_codegraph_git_url(clone_url)?;
    let mut cmd = Command::new("git");
    apply_git_http_auth(&mut cmd, clean_url, provider, token);
    cmd.arg("ls-remote");
    if let Some(br) = branch.map(str::trim).filter(|s| !s.is_empty()) {
        let clean_br = validate_codegraph_branch(br)?;
        cmd.arg("--heads").arg("--").arg(clean_url);
        cmd.arg(format!("refs/heads/{clean_br}"));
    } else {
        cmd.arg("--").arg(clean_url).arg("HEAD");
    }
    let output = cmd.output()?;
    if !output.status.success() {
        let sanitized = sanitize_git_stderr(&output.stderr, &[token], 3);
        return Err(CodeGraphError::GitFetch(sanitized));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let sha = stdout
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().next())
        .map(str::trim)
        .filter(|s| s.len() >= 40 && s.chars().all(|c| c.is_ascii_hexdigit()))
        .map(str::to_string);
    Ok(sha)
}

fn shallow_clone_into(
    clone_url: &str,
    provider: Option<GitProviderKind>,
    branch: Option<&str>,
    token: Option<&str>,
    dest: &Path,
) -> Result<(), CodeGraphError> {
    let clean_url = validate_codegraph_git_url(clone_url)?;
    let mut cmd = Command::new("git");
    apply_git_http_auth(&mut cmd, clean_url, provider, token);
    cmd.arg("clone").arg("--depth").arg("1").arg("--no-tags");
    if let Some(br) = branch.map(str::trim).filter(|s| !s.is_empty()) {
        let clean_br = validate_codegraph_branch(br)?;
        cmd.arg("--branch").arg(clean_br);
    }
    cmd.arg("--").arg(clean_url).arg(dest);

    let output = cmd.output()?;
    if !output.status.success() {
        // Ne jamais exposer un éventuel secret (brut ou base64) dans le message d'erreur (D010/D015).
        let sanitized = sanitize_git_stderr(&output.stderr, &[token], 3);
        return Err(CodeGraphError::GitFetch(sanitized));
    }
    Ok(())
}

fn read_head_commit(repo_dir: &Path) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .arg("rev-parse")
        .arg("HEAD")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if sha.is_empty() {
        None
    } else {
        Some(sha)
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Empreinte de curseur `index_cursors` pour le court-circuit `git ls-remote` (D021).
/// Conserve le SHA brut lorsque `ignore_patterns` est vide (rétro-compatibilité SQLite 100 %),
/// et suffixe une empreinte courte des motifs d'exclusion sinon afin qu'un changement de filtre
/// invalide automatiquement le court-circuit sans exiger `force: true`.
fn cursor_fingerprint(head: &str, ignore_patterns: &[String]) -> String {
    if ignore_patterns.is_empty() {
        return head.to_string();
    }
    let mut sorted: Vec<&str> = ignore_patterns.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    let mut hasher = Sha256::new();
    for pat in sorted {
        hasher.update(pat.as_bytes());
        hasher.update(b"\n");
    }
    let digest = hasher.finalize();
    let mut short = String::with_capacity(16);
    for byte in digest.iter().take(8) {
        let _ = std::fmt::Write::write_fmt(&mut short, format_args!("{byte:02x}"));
    }
    format!("{head}|ign:{short}")
}

/// Domaines reconnus comme purement documentaires / pilotage / gouvernance (D021, A2=a).
const NON_CODE_DOMAINS: &[&str] = &[
    "doc",
    "docs",
    "documentation",
    "vault",
    "gouvernance",
    "governance",
    "pilotage",
    "adr",
    "decision",
    "decisions",
    "process",
    "processus",
    "coordination",
    "roadmap",
    "planification",
    "organisation",
    "wiki",
    "audit-doc",
    "conformite",
    "compliance",
    "strategie",
    "strategy",
];

/// Vrai si un nom de domaine désigne un périmètre documentaire ou de gouvernance.
pub(crate) fn is_non_code_domain(domain: &str) -> bool {
    let lower = domain.trim().to_ascii_lowercase();
    NON_CODE_DOMAINS.contains(&lower.as_str())
}

/// Associe un domaine à un langage AST canonique s'il en désigne un.
fn canonical_language_from_domain(domain: &str) -> Option<&'static str> {
    match domain.trim().to_ascii_lowercase().as_str() {
        "rust" | "rs" | "cargo" => Some("rust"),
        "typescript" | "ts" | "tsx" => Some("typescript"),
        "javascript" | "js" | "jsx" | "node" => Some("javascript"),
        "python" | "py" => Some("python"),
        "go" | "golang" => Some("go"),
        "java" => Some("java"),
        "c" => Some("c"),
        "cpp" | "c++" | "cxx" => Some("cpp"),
        "csharp" | "c_sharp" | "c#" | "cs" | "dotnet" => Some("c_sharp"),
        _ => None,
    }
}

/// Extrait les filtres `repo_id` et `language` correspondant aux domaines d'une tâche (D021, A2=a).
pub(crate) fn domain_code_filters(
    domains: &[String],
    known_repos: &[String],
) -> (Vec<String>, Vec<&'static str>) {
    let mut repos = Vec::new();
    let mut langs = Vec::new();
    for raw in domains {
        let d = raw.trim();
        if d.is_empty() {
            continue;
        }
        if let Some(matched_repo) = known_repos.iter().find(|r| r.eq_ignore_ascii_case(d)) {
            if !repos.iter().any(|existing| existing == matched_repo) {
                repos.push(matched_repo.clone());
            }
        }
        if let Some(lang) = canonical_language_from_domain(d) {
            if !langs.contains(&lang) {
                langs.push(lang);
            }
        }
    }
    (repos, langs)
}

/// Détermine si une tâche est purement documentaire / pilotage (ne doit pas recevoir de symboles code).
pub(crate) fn is_non_code_task(profile: &str, domains: &[String], known_repos: &[String]) -> bool {
    let (repos, langs) = domain_code_filters(domains, known_repos);
    if !repos.is_empty() || !langs.is_empty() {
        return false;
    }
    let prof_lower = profile.trim().to_ascii_lowercase();
    if matches!(prof_lower.as_str(), "doc" | "pilotage" | "gouvernance") {
        return true;
    }
    let non_empty: Vec<&str> = domains
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    !non_empty.is_empty() && non_empty.iter().all(|d| is_non_code_domain(d))
}

fn extract_query_terms(text: &str) -> Vec<String> {
    const STOP_WORDS: &[&str] = &[
        "avec", "dans", "pour", "sans", "plus", "dans", "cette", "tout", "tous", "from", "with",
        "that", "this", "into", "when", "task", "tache", "faire", "ajouter", "corriger",
    ];
    let mut terms = Vec::new();
    for raw in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        let clean = raw.trim();
        if clean.len() < 4 {
            continue;
        }
        let lower = clean.to_ascii_lowercase();
        if STOP_WORDS.contains(&lower.as_str()) {
            continue;
        }
        if !terms.iter().any(|t: &String| t.eq_ignore_ascii_case(clean)) {
            terms.push(clean.to_string());
        }
        if terms.len() >= 6 {
            break;
        }
    }
    terms
}

fn map_symbol_row(row: &Row<'_>) -> rusqlite::Result<CodeSymbol> {
    map_symbol_at_offset(row, 0)
}

fn map_symbol_at_offset(row: &Row<'_>, offset: usize) -> rusqlite::Result<CodeSymbol> {
    let kind_raw: String = row.get(offset + 5)?;
    let kind = SymbolKind::from_str_slug(&kind_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            offset + 5,
            rusqlite::types::Type::Text,
            format!("kind de symbole inconnu : {kind_raw}").into(),
        )
    })?;
    Ok(CodeSymbol {
        id: row.get(offset)?,
        project_id: row.get(offset + 1)?,
        repo_id: row.get(offset + 2)?,
        file_path: row.get(offset + 3)?,
        language: row.get(offset + 4)?,
        kind,
        name: row.get(offset + 6)?,
        qualified_name: row.get(offset + 7)?,
        signature: row.get(offset + 8)?,
        visibility: row.get(offset + 9)?,
        start_line: row.get(offset + 10)?,
        end_line: row.get(offset + 11)?,
        doc_comment: row.get(offset + 12)?,
    })
}

fn map_relation_row(row: &Row<'_>) -> rusqlite::Result<GraphRelation> {
    let kind_raw: String = row.get(0)?;
    let edge_kind = EdgeKind::from_str_slug(&kind_raw).unwrap_or(EdgeKind::Calls);
    let conf_raw: String = row.get(3)?;
    let confidence = (!conf_raw.trim().is_empty()).then_some(conf_raw);
    let symbol = map_symbol_at_offset(row, 4)?;
    Ok(GraphRelation {
        edge_kind,
        line: row.get(1)?,
        target_name: row.get(2)?,
        confidence,
        symbol: Some(symbol),
    })
}

fn map_optional_relation_row(row: &Row<'_>) -> rusqlite::Result<GraphRelation> {
    let kind_raw: String = row.get(0)?;
    let edge_kind = EdgeKind::from_str_slug(&kind_raw).unwrap_or(EdgeKind::Calls);
    let conf_raw: String = row.get(3)?;
    let confidence = (!conf_raw.trim().is_empty()).then_some(conf_raw);
    let sym_id: Option<i64> = row.get(4)?;
    let symbol = match sym_id {
        Some(_) => Some(map_symbol_at_offset(row, 4)?),
        None => None,
    };
    Ok(GraphRelation {
        edge_kind,
        line: row.get(1)?,
        target_name: row.get(2)?,
        confidence,
        symbol,
    })
}
