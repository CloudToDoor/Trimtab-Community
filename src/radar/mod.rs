//! Moteur de Veille Technologique (« Tech Radar », Pilier 3 — strictement `advisory_only: true`).
//!
//! - Vérifie en lecture seule les releases et l'activité récente des ressources déclarées dans `resources.yaml`
//!   (API GitHub / GitLab publique ou jeton `*_FILE` optionnel selon D010).
//! - Découvre des dépôts open-source émergents correspondant aux catégories et `watch_queries`
//!   (filtre anti-doublon + filtrage d'étoiles hors mégaprojets déjà célèbres).
//! - Synthétise via le Conseiller Cognitif configuré (ou mode dégradé structuré sans LLM si `off`).
//! - Persiste les fiches dans SQLite (`radar_findings`) pour tri humain : promouvoir en ressource,
//!   créer une tâche, exporter en Markdown vers `05-Radar-Veille/`, ou ignorer.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::Component;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, USER_AGENT};
use reqwest::Client;
use rusqlite::{params, OptionalExtension, Row, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::domain::{
    ActorContext, CreateTaskCmd, DomainError, ProtocolEngine, RigourProfile, Task,
};
use crate::inference::{ChatClient, ChatProvider, ChatRequest};
use crate::pack::{
    upsert_resource_in_writable_pack, LoadedPack, PackSource, PackStore, PackWriteError,
    ResourceDef, ResourceStatus,
};
use crate::security::{resolve_secret, SecretError};
use crate::storage::protocol::{clamp_limit, insert_audit, AuditEntry};
use crate::storage::{Database, StorageError};

const DEFAULT_GITHUB_API: &str = "https://api.github.com";
const DEFAULT_GITLAB_API: &str = "https://gitlab.com/api/v4";

#[derive(Debug, Error)]
pub enum RadarError {
    #[error("projet introuvable : '{0}'")]
    ProjectNotFound(String),
    #[error("fiche de veille introuvable : '{0}'")]
    FindingNotFound(String),
    #[error("entrée invalide : {0}")]
    InvalidInput(String),
    #[error("erreur SQLite : {0}")]
    Storage(#[from] StorageError),
    #[error("erreur domaine : {0}")]
    Domain(#[from] DomainError),
    #[error("erreur résolution secret : {0}")]
    Secret(#[from] SecretError),
    #[error("erreur écriture pack : {0}")]
    PackWrite(#[from] PackWriteError),
    #[error("erreur HTTP veille : {0}")]
    Http(#[from] reqwest::Error),
    #[error("erreur I/O : {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RadarFindingKind {
    ReleaseUpdate,
    EmergingRepo,
    ActivitySignal,
}

impl RadarFindingKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReleaseUpdate => "release_update",
            Self::EmergingRepo => "emerging_repo",
            Self::ActivitySignal => "activity_signal",
        }
    }

    pub fn from_str_slug(s: &str) -> Option<Self> {
        match s {
            "release_update" => Some(Self::ReleaseUpdate),
            "emerging_repo" => Some(Self::EmergingRepo),
            "activity_signal" => Some(Self::ActivitySignal),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RadarFindingStatus {
    New,
    PromotedResource,
    PromotedTask,
    Dismissed,
}

impl RadarFindingStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::PromotedResource => "promoted_resource",
            Self::PromotedTask => "promoted_task",
            Self::Dismissed => "dismissed",
        }
    }

    pub fn from_str_slug(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "new" => Some(Self::New),
            "promoted_resource" => Some(Self::PromotedResource),
            "promoted_task" => Some(Self::PromotedTask),
            "dismissed" => Some(Self::Dismissed),
            _ => None,
        }
    }
}

/// Fiche de veille technologique persistée dans SQLite (`radar_findings`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadarFinding {
    pub id: String,
    pub project_id: String,
    pub kind: RadarFindingKind,
    pub source_provider: String,
    pub external_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    pub title: String,
    pub url: String,
    pub category: String,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stars: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_release: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    pub summary: String,
    pub advisor_synthesis: String,
    /// Toujours `true` (Pilier 3 sans pouvoir de mutation sur le protocole).
    pub advisory_only: bool,
    pub status: RadarFindingStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub promoted_task_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub promoted_resource_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exported_note_path: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Options configurables d'un scan Tech Radar.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadarScanOptions {
    #[serde(default)]
    pub queries: Vec<String>,
    #[serde(default = "default_min_stars")]
    pub min_stars: u64,
    #[serde(default = "default_max_stars")]
    pub max_stars: u64,
    #[serde(default = "default_max_findings")]
    pub max_findings: usize,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub include_gitlab_discovery: bool,
}

impl Default for RadarScanOptions {
    fn default() -> Self {
        Self {
            queries: Vec::new(),
            min_stars: default_min_stars(),
            max_stars: default_max_stars(),
            max_findings: default_max_findings(),
            dry_run: false,
            include_gitlab_discovery: false,
        }
    }
}

const fn default_min_stars() -> u64 {
    10
}

const fn default_max_stars() -> u64 {
    5_000
}

const fn default_max_findings() -> usize {
    15
}

/// Rapport d'exécution d'un scan Tech Radar.
#[derive(Debug, Clone, Serialize)]
pub struct RadarScanReport {
    pub advisory_only: bool,
    pub project_id: String,
    pub dry_run: bool,
    pub advisor_enabled: bool,
    pub resources_checked: usize,
    pub queries_executed: usize,
    pub findings_created: usize,
    pub findings_skipped_duplicate: usize,
    pub warnings: Vec<String>,
    pub findings: Vec<RadarFinding>,
}

/// Résultat de la promotion d'une fiche de veille en ressource du catalogue.
#[derive(Debug, Clone, Serialize)]
pub struct PromoteResourceResult {
    pub finding: RadarFinding,
    pub resource: ResourceDef,
    pub persisted_to_pack: bool,
    pub yaml_snippet: String,
}

/// Résultat de l'export Markdown vers `05-Radar-Veille/`.
#[derive(Debug, Clone, Serialize)]
pub struct ExportMarkdownResult {
    pub finding_id: String,
    pub written_to_vault: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    pub relative_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub markdown: String,
}

struct DiscoveryParams<'a> {
    category: &'a str,
    query: &'a str,
    min_stars: u64,
    max_stars: u64,
    known_urls: &'a BTreeSet<String>,
    token: Option<&'a str>,
}

struct CandidateFinding {
    kind: RadarFindingKind,
    source_provider: String,
    external_id: String,
    resource_id: Option<String>,
    title: String,
    url: String,
    category: String,
    tags: Vec<String>,
    stars: Option<i64>,
    latest_release: Option<String>,
    published_at: Option<String>,
    summary: String,
}

/// Orchestrateur de la Veille Technologique (Pilier 3, `advisory_only: true`).
#[derive(Clone)]
pub struct RadarEngine {
    db: Database,
    packs: PackStore,
    protocol: ProtocolEngine,
    http: Client,
    github_api_base: String,
    gitlab_api_base: String,
}

impl RadarEngine {
    pub fn new(
        db: Database,
        packs: impl Into<PackStore>,
        protocol: ProtocolEngine,
    ) -> Result<Self, RadarError> {
        let github_api_base = std::env::var("TRIMTAB_RADAR_GITHUB_API")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_GITHUB_API.to_string());
        let gitlab_api_base = std::env::var("TRIMTAB_RADAR_GITLAB_API")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_GITLAB_API.to_string());
        Self::with_api_bases(db, packs, protocol, github_api_base, gitlab_api_base)
    }

    pub fn with_api_bases(
        db: Database,
        packs: impl Into<PackStore>,
        protocol: ProtocolEngine,
        github_api_base: impl Into<String>,
        gitlab_api_base: impl Into<String>,
    ) -> Result<Self, RadarError> {
        let http = Client::builder().timeout(Duration::from_secs(12)).build()?;
        Ok(Self {
            db,
            packs: packs.into(),
            protocol,
            http,
            github_api_base: github_api_base.into().trim_end_matches('/').to_string(),
            gitlab_api_base: gitlab_api_base.into().trim_end_matches('/').to_string(),
        })
    }

    /// Exécute un scan de veille complet (suivi des ressources + découverte émergente + synthèse).
    pub async fn scan_project(
        &self,
        actor: &ActorContext,
        project_id: &str,
        opts: &RadarScanOptions,
    ) -> Result<RadarScanReport, RadarError> {
        let pack = self.require_pack(project_id)?;
        let cap = opts.max_findings.clamp(1, 50);

        let known_urls: BTreeSet<String> = pack
            .resources
            .resources
            .iter()
            .map(|r| normalize_repo_url(&r.url))
            .collect();

        let existing_ext_ids = self.load_existing_external_ids(project_id)?;
        let mut seen_run_ext_ids = BTreeSet::new();
        let mut candidates: Vec<CandidateFinding> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();

        let default_gh_token = resolve_secret("GITHUB_TOKEN").ok().flatten();
        let default_gl_token = resolve_secret("GITLAB_TOKEN").ok().flatten();

        // 1. Vérification des releases / activité récente des ressources suivies
        let mut resources_checked = 0usize;
        for res in &pack.resources.resources {
            if res.status == ResourceStatus::Archive {
                continue;
            }
            if candidates.len() >= cap {
                break;
            }
            let token_override = match res.token_env.as_deref() {
                Some(env) if !env.trim().is_empty() => resolve_secret(env).ok().flatten(),
                _ => None,
            };

            if let Some((owner, repo)) = parse_github_owner_repo(&res.url) {
                resources_checked += 1;
                let tok = token_override.as_deref().or(default_gh_token.as_deref());
                match self
                    .fetch_github_resource_signal(res, &owner, &repo, tok)
                    .await
                {
                    Ok(Some(cand)) => candidates.push(cand),
                    Ok(None) => {}
                    Err(msg) => warnings.push(format!("GitHub {owner}/{repo} : {msg}")),
                }
            } else if res.provider.eq_ignore_ascii_case("gitlab")
                || res.url.to_ascii_lowercase().contains("gitlab.com/")
            {
                if let Some(project_path) = parse_gitlab_project_path(&res.url) {
                    resources_checked += 1;
                    let tok = token_override.as_deref().or(default_gl_token.as_deref());
                    match self
                        .fetch_gitlab_resource_signal(res, &project_path, tok)
                        .await
                    {
                        Ok(Some(cand)) => candidates.push(cand),
                        Ok(None) => {}
                        Err(msg) => warnings.push(format!("GitLab {project_path} : {msg}")),
                    }
                }
            }
        }

        // 2. Découverte de dépôts émergents à partir des `watch_queries` et requêtes ad-hoc
        let mut queries: Vec<(String, String)> = pack.resources.all_watch_queries();
        for q in &opts.queries {
            let trimmed = q.trim();
            if !trimmed.is_empty() {
                queries.push(("custom".to_string(), trimmed.to_string()));
            }
        }

        let mut queries_executed = 0usize;
        for (cat, query) in queries.into_iter().take(6) {
            if candidates.len() >= cap {
                break;
            }
            queries_executed += 1;
            match self
                .discover_github_emerging(&DiscoveryParams {
                    category: &cat,
                    query: &query,
                    min_stars: opts.min_stars,
                    max_stars: opts.max_stars,
                    known_urls: &known_urls,
                    token: default_gh_token.as_deref(),
                })
                .await
            {
                Ok(found) => {
                    for cand in found {
                        if candidates.len() >= cap {
                            break;
                        }
                        candidates.push(cand);
                    }
                }
                Err(msg) => warnings.push(format!("Découverte GitHub '{query}' : {msg}")),
            }

            if opts.include_gitlab_discovery && candidates.len() < cap {
                match self
                    .discover_gitlab_emerging(&DiscoveryParams {
                        category: &cat,
                        query: &query,
                        min_stars: opts.min_stars,
                        max_stars: opts.max_stars,
                        known_urls: &known_urls,
                        token: default_gl_token.as_deref(),
                    })
                    .await
                {
                    Ok(found) => {
                        for cand in found {
                            if candidates.len() >= cap {
                                break;
                            }
                            candidates.push(cand);
                        }
                    }
                    Err(msg) => warnings.push(format!("Découverte GitLab '{query}' : {msg}")),
                }
            }
        }

        // 3. Dédoublonnage + synthèse cognitive (Conseiller LLM ou mode dégradé structuré)
        let advisor_client = if pack.inference.advisor.is_enabled() {
            ChatClient::from_profile(pack.inference.advisor.clone()).ok()
        } else {
            None
        };
        let advisor_enabled = advisor_client.is_some();

        let mut created_findings = Vec::new();
        let mut skipped_dup = 0usize;

        for cand in candidates {
            if existing_ext_ids.contains(&cand.external_id)
                || !seen_run_ext_ids.insert(cand.external_id.clone())
            {
                skipped_dup += 1;
                continue;
            }

            let synthesis = self
                .synthesize_candidate(&pack, advisor_client.as_ref(), &cand)
                .await;
            let finding_id = deterministic_finding_id(project_id, &cand.external_id);
            let now = now_iso_fallback();

            let finding = RadarFinding {
                id: finding_id,
                project_id: project_id.to_string(),
                kind: cand.kind,
                source_provider: cand.source_provider,
                external_id: cand.external_id,
                resource_id: cand.resource_id,
                title: cand.title,
                url: cand.url,
                category: cand.category,
                tags: cand.tags,
                stars: cand.stars,
                latest_release: cand.latest_release,
                published_at: cand.published_at,
                summary: cand.summary,
                advisor_synthesis: synthesis,
                advisory_only: true,
                status: RadarFindingStatus::New,
                promoted_task_id: None,
                promoted_resource_id: None,
                exported_note_path: None,
                created_at: now.clone(),
                updated_at: now,
            };

            if !opts.dry_run {
                self.insert_finding(actor, &pack, &finding)?;
            }
            created_findings.push(finding);
        }

        Ok(RadarScanReport {
            advisory_only: true,
            project_id: project_id.to_string(),
            dry_run: opts.dry_run,
            advisor_enabled,
            resources_checked,
            queries_executed,
            findings_created: created_findings.len(),
            findings_skipped_duplicate: skipped_dup,
            warnings,
            findings: created_findings,
        })
    }

    /// Liste les fiches de veille persistées en SQLite (`radar_findings`).
    pub fn list_findings(
        &self,
        project_id: &str,
        status: Option<RadarFindingStatus>,
        limit: usize,
    ) -> Result<Vec<RadarFinding>, RadarError> {
        let _ = self.require_pack(project_id)?;
        let cap = clamp_limit(limit);
        let status_str = status.map(RadarFindingStatus::as_str);

        self.db.with_conn(|conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT id, project_id, kind, source_provider, external_id, resource_id,
                            title, url, category, tags_json, stars, latest_release, published_at,
                            summary, advisor_synthesis, advisory_only, status, promoted_task_id,
                            promoted_resource_id, exported_note_path, created_at, updated_at
                     FROM radar_findings
                     WHERE project_id = ?1
                       AND (?2 IS NULL OR status = ?2)
                     ORDER BY created_at DESC, id DESC
                     LIMIT ?3",
                )
                .map_err(StorageError::from)?;
            let rows = stmt
                .query_map(params![project_id, status_str, cap], map_finding_row)
                .map_err(StorageError::from)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(StorageError::from)?);
            }
            Ok(out)
        })
    }

    pub fn get_finding(
        &self,
        project_id: &str,
        finding_id: &str,
    ) -> Result<RadarFinding, RadarError> {
        let _ = self.require_pack(project_id)?;
        self.db.with_conn(|conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT id, project_id, kind, source_provider, external_id, resource_id,
                            title, url, category, tags_json, stars, latest_release, published_at,
                            summary, advisor_synthesis, advisory_only, status, promoted_task_id,
                            promoted_resource_id, exported_note_path, created_at, updated_at
                     FROM radar_findings
                     WHERE project_id = ?1 AND id = ?2
                     LIMIT 1",
                )
                .map_err(StorageError::from)?;
            stmt.query_row(params![project_id, finding_id], map_finding_row)
                .optional()
                .map_err(StorageError::from)?
                .ok_or_else(|| RadarError::FindingNotFound(finding_id.to_string()))
        })
    }

    /// Tri humain : promeut une fiche de veille en ressource du catalogue (`resources.yaml` si `data_rw`, sinon snippet YAML).
    pub fn promote_to_resource(
        &self,
        actor: &ActorContext,
        project_id: &str,
        finding_id: &str,
        status_override: Option<ResourceStatus>,
        category_override: Option<String>,
    ) -> Result<PromoteResourceResult, RadarError> {
        let pack = self.require_pack(project_id)?;
        let finding = self.get_finding(project_id, finding_id)?;

        let res_id = slugify(&finding.title);
        let category = category_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if finding.category.is_empty() {
                    "radar".to_string()
                } else {
                    finding.category.clone()
                }
            });

        let resource = ResourceDef {
            id: res_id.clone(),
            name: finding.title.clone(),
            url: finding.url.clone(),
            provider: finding.source_provider.clone(),
            category,
            tags: finding.tags.clone(),
            status: status_override.unwrap_or(ResourceStatus::Evaluation),
            why: finding.advisor_synthesis,
            notes: finding.summary,
            watch_queries: Vec::new(),
            token_env: None,
        };

        let yaml_snippet = serde_yaml_ng::to_string(&resource).unwrap_or_default();
        let persisted_to_pack = if pack.source == PackSource::DataWritable {
            upsert_resource_in_writable_pack(&pack, resource.clone())?;
            true
        } else {
            false
        };

        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            tx.execute(
                "UPDATE radar_findings
                 SET status = 'promoted_resource',
                     promoted_resource_id = ?1,
                     updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE project_id = ?2 AND id = ?3",
                params![res_id, project_id, finding_id],
            )
            .map_err(StorageError::from)?;
            let details = json!({
                "finding_id": finding_id,
                "resource_id": res_id,
                "persisted_to_pack": persisted_to_pack
            })
            .to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id,
                    entity_type: "system",
                    entity_id: finding_id,
                    action: "radar_promoted_resource",
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: &details,
                },
            )?;
            tx.commit().map_err(StorageError::from)?;
            Ok::<_, RadarError>(())
        })?;

        let updated = self.get_finding(project_id, finding_id)?;
        Ok(PromoteResourceResult {
            finding: updated,
            resource,
            persisted_to_pack,
            yaml_snippet,
        })
    }

    /// Tri humain : crée une tâche `triage` dans le noyau protocole à partir d'une fiche de veille.
    pub fn promote_to_task(
        &self,
        actor: &ActorContext,
        project_id: &str,
        finding_id: &str,
        profile: RigourProfile,
    ) -> Result<(RadarFinding, Task), RadarError> {
        let pack = self.require_pack(project_id)?;
        let finding = self.get_finding(project_id, finding_id)?;

        let task = self.protocol.create_task(
            actor,
            CreateTaskCmd {
                project_id: project_id.to_string(),
                title: format!("[Veille] Évaluer {}", finding.title),
                description: format!(
                    "Source : {}\nType : {}\n\nRésumé : {}\n\nSynthèse Tech Radar (advisory_only) :\n{}",
                    finding.url,
                    finding.kind.as_str(),
                    finding.summary,
                    finding.advisor_synthesis
                ),
                profile,
                domains: if finding.category.is_empty() {
                    vec!["veille".to_string()]
                } else {
                    vec!["veille".to_string(), finding.category.clone()]
                },
                parent_task_id: None,
                git_branch: None,
                base_commit: None,
                next_action: Some(format!("Évaluer la pertinence de {}", finding.url)),
            },
        )?;

        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            tx.execute(
                "UPDATE radar_findings
                 SET status = 'promoted_task',
                     promoted_task_id = ?1,
                     updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE project_id = ?2 AND id = ?3",
                params![task.id, project_id, finding_id],
            )
            .map_err(StorageError::from)?;
            let details = json!({
                "finding_id": finding_id,
                "task_id": task.id
            })
            .to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id,
                    entity_type: "system",
                    entity_id: finding_id,
                    action: "radar_promoted_task",
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: &details,
                },
            )?;
            tx.commit().map_err(StorageError::from)?;
            Ok::<_, RadarError>(())
        })?;

        let updated = self.get_finding(project_id, finding_id)?;
        Ok((updated, task))
    }

    /// Tri humain : ignore une fiche de veille.
    pub fn dismiss_finding(
        &self,
        actor: &ActorContext,
        project_id: &str,
        finding_id: &str,
    ) -> Result<RadarFinding, RadarError> {
        let pack = self.require_pack(project_id)?;
        let _ = self.get_finding(project_id, finding_id)?;
        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            tx.execute(
                "UPDATE radar_findings
                 SET status = 'dismissed',
                     updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE project_id = ?1 AND id = ?2",
                params![project_id, finding_id],
            )
            .map_err(StorageError::from)?;
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id,
                    entity_type: "system",
                    entity_id: finding_id,
                    action: "radar_dismissed",
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: "{}",
                },
            )?;
            tx.commit().map_err(StorageError::from)?;
            Ok::<_, RadarError>(())
        })?;
        self.get_finding(project_id, finding_id)
    }

    /// Génère une fiche Markdown structurée et tente de l'exporter vers `05-Radar-Veille/` du vault ciblé.
    /// Si le vault est absent ou monté en lecture seule (`:ro`), renvoie tout de même le Markdown généré.
    pub fn export_finding_markdown(
        &self,
        actor: &ActorContext,
        project_id: &str,
        finding_id: &str,
        vault_id: Option<&str>,
    ) -> Result<ExportMarkdownResult, RadarError> {
        let pack = self.require_pack(project_id)?;
        let finding = self.get_finding(project_id, finding_id)?;

        let slug = slugify(&finding.title);
        let rel_path = format!("05-Radar-Veille/{slug}.md");
        let markdown = render_finding_markdown(&finding);

        let vault_opt = match vault_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(vid) => pack.find_vault(vid),
            None => pack.vaults.first(),
        };

        let Some(vault) = vault_opt else {
            return Ok(ExportMarkdownResult {
                finding_id: finding.id,
                written_to_vault: false,
                vault_id: None,
                relative_path: rel_path,
                note: Some(
                    "Aucun vault configuré sur ce projet : contenu Markdown prêt à copier."
                        .to_string(),
                ),
                markdown,
            });
        };

        if vault.is_git() {
            return Ok(ExportMarkdownResult {
                finding_id: finding.id,
                written_to_vault: false,
                vault_id: Some(vault.id.clone()),
                relative_path: rel_path,
                note: Some(format!(
                    "Le vault '{}' est synchronisé depuis Git en lecture seule : contenu Markdown prêt à copier dans votre vault local.",
                    vault.id
                )),
                markdown,
            });
        }

        if !vault.path.is_dir() {
            return Ok(ExportMarkdownResult {
                finding_id: finding.id,
                written_to_vault: false,
                vault_id: Some(vault.id.clone()),
                relative_path: rel_path,
                note: Some(format!(
                    "Répertoire du vault '{}' indisponible ({}) : contenu Markdown prêt à copier.",
                    vault.id,
                    vault.path.display()
                )),
                markdown,
            });
        }

        // Vérification anti-traversal stricte sur rel_path
        let rel = std::path::Path::new(&rel_path);
        for c in rel.components() {
            if !matches!(c, Component::Normal(_)) {
                return Err(RadarError::InvalidInput(
                    "chemin d'export invalide".to_string(),
                ));
            }
        }
        let target_dir = vault.path.join("05-Radar-Veille");
        let target_file = vault.path.join(rel);

        // Confinement anti-symlink strict sous `vault.path` (CWE-59).
        let canon_vault = std::fs::canonicalize(&vault.path).map_err(|e| {
            RadarError::InvalidInput(format!("répertoire vault inaccessible : {e}"))
        })?;
        for check_path in [&target_dir, &target_file] {
            if let Ok(meta) = std::fs::symlink_metadata(check_path) {
                if meta.file_type().is_symlink() {
                    return Err(RadarError::InvalidInput(format!(
                        "lien symbolique interdit pour l'export Markdown : '{}'",
                        check_path.display()
                    )));
                }
            }
        }

        let write_result = std::fs::create_dir_all(&target_dir).and_then(|()| {
            let canon_dir = std::fs::canonicalize(&target_dir)?;
            if !canon_dir.starts_with(&canon_vault) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "répertoire cible hors du vault",
                ));
            }
            std::fs::write(&target_file, &markdown)
        });

        match write_result {
            Ok(()) => {
                let _ = self.db.with_conn::<(), StorageError>(|conn| {
                    let tx = conn.transaction()?;
                    tx.execute(
                        "UPDATE radar_findings
                         SET exported_note_path = ?1,
                             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                         WHERE project_id = ?2 AND id = ?3",
                        params![rel_path, project_id, finding_id],
                    )?;
                    let details = json!({ "vault_id": vault.id, "path": rel_path }).to_string();
                    let _ = insert_audit(
                        &tx,
                        &AuditEntry {
                            project_id,
                            entity_type: "system",
                            entity_id: finding_id,
                            action: "radar_exported_markdown",
                            actor,
                            pack_sha256: Some(&pack.sha256),
                            details_json: &details,
                        },
                    );
                    tx.commit()?;
                    Ok(())
                });
                Ok(ExportMarkdownResult {
                    finding_id: finding.id,
                    written_to_vault: true,
                    vault_id: Some(vault.id.clone()),
                    relative_path: rel_path,
                    note: None,
                    markdown,
                })
            }
            Err(err) => Ok(ExportMarkdownResult {
                finding_id: finding.id,
                written_to_vault: false,
                vault_id: Some(vault.id.clone()),
                relative_path: rel_path,
                note: Some(format!(
                    "Vault '{}' non inscriptible ({err}) : contenu Markdown généré prêt à copier.",
                    vault.id
                )),
                markdown,
            }),
        }
    }

    async fn fetch_github_resource_signal(
        &self,
        res: &ResourceDef,
        owner: &str,
        repo: &str,
        token: Option<&str>,
    ) -> Result<Option<CandidateFinding>, String> {
        let headers = github_headers(token);
        let rel_url = format!(
            "{}/repos/{owner}/{repo}/releases/latest",
            self.github_api_base
        );
        let resp = self
            .http
            .get(&rel_url)
            .headers(headers.clone())
            .send()
            .await
            .map_err(|e| e.to_string())?;

        if resp.status().is_success() {
            let doc: Value = resp.json().await.map_err(|e| e.to_string())?;
            let tag = doc
                .get("tag_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if !tag.is_empty() {
                let html_url = doc
                    .get("html_url")
                    .and_then(Value::as_str)
                    .unwrap_or(&res.url)
                    .to_string();
                let published = doc
                    .get("published_at")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let body = doc.get("body").and_then(Value::as_str).unwrap_or("").trim();
                let excerpt = plain_excerpt(body, 280);
                let summary = if excerpt.is_empty() {
                    format!(
                        "Nouvelle version {tag} publiée pour {} ({owner}/{repo}).",
                        res.name
                    )
                } else {
                    format!("Version {tag} : {excerpt}")
                };
                return Ok(Some(CandidateFinding {
                    kind: RadarFindingKind::ReleaseUpdate,
                    source_provider: "github".to_string(),
                    external_id: format!("gh:release:{owner}/{repo}:{tag}"),
                    resource_id: Some(res.id.clone()),
                    title: format!("{} {}", res.name, tag),
                    url: html_url,
                    category: res.category.clone(),
                    tags: res.tags.clone(),
                    stars: None,
                    latest_release: Some(tag.to_string()),
                    published_at: published,
                    summary,
                }));
            }
        }

        // Repli : vérification de l'activité récente du dépôt (`pushed_at`, `stargazers_count`).
        let repo_url = format!("{}/repos/{owner}/{repo}", self.github_api_base);
        let repo_resp = self
            .http
            .get(&repo_url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !repo_resp.status().is_success() {
            return Err(format!("HTTP {}", repo_resp.status().as_u16()));
        }
        let doc: Value = repo_resp.json().await.map_err(|e| e.to_string())?;
        let pushed_at = doc
            .get("pushed_at")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if pushed_at.is_empty() {
            return Ok(None);
        }
        let stars = doc.get("stargazers_count").and_then(Value::as_i64);
        let desc = doc.get("description").and_then(Value::as_str).unwrap_or("");
        let day = pushed_at.get(..10).unwrap_or(&pushed_at).to_string();
        let summary = format!("Dernier push le {day}. {}", one_line(desc, 220))
            .trim_end()
            .to_string();
        Ok(Some(CandidateFinding {
            kind: RadarFindingKind::ActivitySignal,
            source_provider: "github".to_string(),
            external_id: format!("gh:activity:{owner}/{repo}:{day}"),
            resource_id: Some(res.id.clone()),
            title: format!("Activité récente : {}", res.name),
            url: res.url.clone(),
            category: res.category.clone(),
            tags: res.tags.clone(),
            stars,
            latest_release: None,
            published_at: Some(pushed_at),
            summary,
        }))
    }

    async fn fetch_gitlab_resource_signal(
        &self,
        res: &ResourceDef,
        project_path: &str,
        token: Option<&str>,
    ) -> Result<Option<CandidateFinding>, String> {
        let encoded = project_path.replace('/', "%2F");
        let headers = gitlab_headers(token);
        let url = format!("{}/projects/{encoded}/releases", self.gitlab_api_base);
        let resp = self
            .http
            .get(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status().as_u16()));
        }
        let arr: Value = resp.json().await.map_err(|e| e.to_string())?;
        let Some(first) = arr.as_array().and_then(|a| a.first()) else {
            return Ok(None);
        };
        let tag = first
            .get("tag_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if tag.is_empty() {
            return Ok(None);
        }
        let released_at = first
            .get("released_at")
            .and_then(Value::as_str)
            .map(str::to_string);
        let desc = first
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("");
        let excerpt = plain_excerpt(desc, 260);
        let summary = if excerpt.is_empty() {
            format!(
                "Nouvelle version {tag} publiée pour {} ({project_path}).",
                res.name
            )
        } else {
            format!("Version {tag} : {excerpt}")
        };
        Ok(Some(CandidateFinding {
            kind: RadarFindingKind::ReleaseUpdate,
            source_provider: "gitlab".to_string(),
            external_id: format!("gl:release:{project_path}:{tag}"),
            resource_id: Some(res.id.clone()),
            title: format!("{} {}", res.name, tag),
            url: res.url.clone(),
            category: res.category.clone(),
            tags: res.tags.clone(),
            stars: None,
            latest_release: Some(tag.to_string()),
            published_at: released_at,
            summary,
        }))
    }

    async fn discover_github_emerging(
        &self,
        p: &DiscoveryParams<'_>,
    ) -> Result<Vec<CandidateFinding>, String> {
        let headers = github_headers(p.token);
        let q_expr = format!(
            "{} stars:{}..{} archived:false",
            p.query, p.min_stars, p.max_stars
        );
        let url = format!("{}/search/repositories", self.github_api_base);
        let resp = self
            .http
            .get(&url)
            .headers(headers)
            .query(&[
                ("q", q_expr.as_str()),
                ("sort", "updated"),
                ("order", "desc"),
                ("per_page", "8"),
            ])
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status().as_u16()));
        }
        let doc: Value = resp.json().await.map_err(|e| e.to_string())?;
        let Some(items) = doc.get("items").and_then(Value::as_array) else {
            return Ok(Vec::new());
        };

        let mut out = Vec::new();
        for item in items {
            if item.get("archived").and_then(Value::as_bool) == Some(true)
                || item.get("fork").and_then(Value::as_bool) == Some(true)
            {
                continue;
            }
            let stars = item
                .get("stargazers_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if stars < p.min_stars || stars > p.max_stars {
                continue;
            }
            let Some(full_name) = item.get("full_name").and_then(Value::as_str) else {
                continue;
            };
            let html_url = item
                .get("html_url")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("https://github.com/{full_name}"));
            if p.known_urls.contains(&normalize_repo_url(&html_url)) {
                continue;
            }
            let desc = item
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("Dépôt open-source émergent")
                .trim();
            let pushed_at = item
                .get("pushed_at")
                .and_then(Value::as_str)
                .map(str::to_string);
            let mut tags: Vec<String> = item
                .get("topics")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .take(5)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            if let Some(lang) = item.get("language").and_then(Value::as_str) {
                let l = lang.to_ascii_lowercase();
                if !l.is_empty() && !tags.iter().any(|t| t.eq_ignore_ascii_case(&l)) {
                    tags.push(l);
                }
            }
            out.push(CandidateFinding {
                kind: RadarFindingKind::EmergingRepo,
                source_provider: "github".to_string(),
                external_id: format!("gh:repo:{}", full_name.to_ascii_lowercase()),
                resource_id: None,
                title: full_name.to_string(),
                url: html_url,
                category: p.category.to_string(),
                tags,
                stars: i64::try_from(stars).ok(),
                latest_release: None,
                published_at: pushed_at,
                summary: format!(
                    "Dépôt émergent ({stars} étoiles, requête « {} ») : {}",
                    p.query,
                    one_line(desc, 240)
                ),
            });
        }
        Ok(out)
    }

    async fn discover_gitlab_emerging(
        &self,
        p: &DiscoveryParams<'_>,
    ) -> Result<Vec<CandidateFinding>, String> {
        let headers = gitlab_headers(p.token);
        let url = format!("{}/projects", self.gitlab_api_base);
        let resp = self
            .http
            .get(&url)
            .headers(headers)
            .query(&[
                ("search", p.query),
                ("order_by", "last_activity_at"),
                ("per_page", "6"),
            ])
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status().as_u16()));
        }
        let items: Vec<Value> = resp.json().await.map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in items {
            let stars = item.get("star_count").and_then(Value::as_u64).unwrap_or(0);
            if stars < p.min_stars || stars > p.max_stars {
                continue;
            }
            let Some(path) = item.get("path_with_namespace").and_then(Value::as_str) else {
                continue;
            };
            let web_url = item
                .get("web_url")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("https://gitlab.com/{path}"));
            if p.known_urls.contains(&normalize_repo_url(&web_url)) {
                continue;
            }
            let desc = item
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("Projet GitLab émergent")
                .trim();
            let last_act = item
                .get("last_activity_at")
                .and_then(Value::as_str)
                .map(str::to_string);
            out.push(CandidateFinding {
                kind: RadarFindingKind::EmergingRepo,
                source_provider: "gitlab".to_string(),
                external_id: format!("gl:repo:{}", path.to_ascii_lowercase()),
                resource_id: None,
                title: path.to_string(),
                url: web_url,
                category: p.category.to_string(),
                tags: vec!["gitlab".to_string()],
                stars: i64::try_from(stars).ok(),
                latest_release: None,
                published_at: last_act,
                summary: format!(
                    "Dépôt émergent ({stars} étoiles, requête « {} ») : {}",
                    p.query,
                    one_line(desc, 240)
                ),
            });
        }
        Ok(out)
    }

    async fn synthesize_candidate(
        &self,
        pack: &LoadedPack,
        advisor: Option<&ChatClient>,
        cand: &CandidateFinding,
    ) -> String {
        let deterministic = deterministic_synthesis(cand);

        let Some(client) = advisor else {
            return deterministic;
        };

        let req = ChatRequest {
            system_prompt: "Tu es l'agent de Veille Technologique Trimtab (advisory_only: true). Rédige en 2 à 3 phrases en français une synthèse pragmatique : valeur potentielle pour le projet, niveau de maturité et point d'attention avant adoption.".to_string(),
            user_prompt: format!(
                "Projet : {} ({})\nDécouverte : {} ({})\nURL : {}\nCatégorie : {}\nTags : {:?}\nÉtoiles : {:?}\nRelease : {:?}\nRésumé : {}",
                pack.manifest.name,
                pack.manifest.description,
                cand.title,
                cand.kind.as_str(),
                cand.url,
                cand.category,
                cand.tags,
                cand.stars,
                cand.latest_release,
                cand.summary
            ),
        };
        match client.complete(&req).await {
            Ok(resp) if !resp.content.trim().is_empty() => resp.content.trim().to_string(),
            _ => deterministic,
        }
    }

    fn load_existing_external_ids(&self, project_id: &str) -> Result<BTreeSet<String>, RadarError> {
        self.db.with_conn(|conn| {
            let mut stmt = conn
                .prepare_cached("SELECT external_id FROM radar_findings WHERE project_id = ?1")
                .map_err(StorageError::from)?;
            let rows = stmt
                .query_map([project_id], |r| r.get::<_, String>(0))
                .map_err(StorageError::from)?;
            let mut set = BTreeSet::new();
            for r in rows {
                set.insert(r.map_err(StorageError::from)?);
            }
            Ok(set)
        })
    }

    fn insert_finding(
        &self,
        actor: &ActorContext,
        pack: &LoadedPack,
        f: &RadarFinding,
    ) -> Result<(), RadarError> {
        let tags_json = serde_json::to_string(&f.tags).unwrap_or_else(|_| "[]".to_string());
        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            tx.execute(
                "INSERT OR IGNORE INTO radar_findings (
                    id, project_id, kind, source_provider, external_id, resource_id,
                    title, url, category, tags_json, stars, latest_release, published_at,
                    summary, advisor_synthesis, advisory_only, status
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, 1, 'new')",
                params![
                    f.id,
                    f.project_id,
                    f.kind.as_str(),
                    f.source_provider,
                    f.external_id,
                    f.resource_id,
                    f.title,
                    f.url,
                    f.category,
                    tags_json,
                    f.stars,
                    f.latest_release,
                    f.published_at,
                    f.summary,
                    f.advisor_synthesis,
                ],
            )
            .map_err(StorageError::from)?;
            let details = json!({
                "kind": f.kind.as_str(),
                "url": f.url,
                "advisory_only": true
            })
            .to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id: &pack.project_id,
                    entity_type: "system",
                    entity_id: &f.id,
                    action: "radar_finding_created",
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: &details,
                },
            )?;
            tx.commit().map_err(StorageError::from)?;
            Ok(())
        })
    }

    fn require_pack(&self, project_id: &str) -> Result<Arc<LoadedPack>, RadarError> {
        self.packs
            .get(project_id)
            .ok_or_else(|| RadarError::ProjectNotFound(project_id.to_string()))
    }
}

fn map_finding_row(row: &Row<'_>) -> rusqlite::Result<RadarFinding> {
    let kind_raw: String = row.get(2)?;
    let tags_raw: String = row.get(9)?;
    let status_raw: String = row.get(16)?;
    let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
    Ok(RadarFinding {
        id: row.get(0)?,
        project_id: row.get(1)?,
        kind: RadarFindingKind::from_str_slug(&kind_raw).unwrap_or(RadarFindingKind::EmergingRepo),
        source_provider: row.get(3)?,
        external_id: row.get(4)?,
        resource_id: row.get(5)?,
        title: row.get(6)?,
        url: row.get(7)?,
        category: row.get(8)?,
        tags,
        stars: row.get(10)?,
        latest_release: row.get(11)?,
        published_at: row.get(12)?,
        summary: row.get(13)?,
        advisor_synthesis: row.get(14)?,
        advisory_only: row.get::<_, i64>(15)? != 0,
        status: RadarFindingStatus::from_str_slug(&status_raw).unwrap_or(RadarFindingStatus::New),
        promoted_task_id: row.get(17)?,
        promoted_resource_id: row.get(18)?,
        exported_note_path: row.get(19)?,
        created_at: row.get(20)?,
        updated_at: row.get(21)?,
    })
}

fn github_headers(token: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        USER_AGENT,
        HeaderValue::from_static("trimtab-tech-radar/1.2"),
    );
    headers.insert(
        ACCEPT,
        HeaderValue::from_static("application/vnd.github+json"),
    );
    if let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(val) = HeaderValue::from_str(&format!("Bearer {tok}")) {
            headers.insert(AUTHORIZATION, val);
        }
    }
    headers
}

fn gitlab_headers(token: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        USER_AGENT,
        HeaderValue::from_static("trimtab-tech-radar/1.2"),
    );
    if let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(val) = HeaderValue::from_str(tok) {
            headers.insert("PRIVATE-TOKEN", val);
        }
    }
    headers
}

fn parse_github_owner_repo(url: &str) -> Option<(String, String)> {
    let trimmed = url.trim().trim_end_matches('/').trim_end_matches(".git");
    let rest = trimmed
        .strip_prefix("https://github.com/")
        .or_else(|| trimmed.strip_prefix("http://github.com/"))?;
    let mut parts = rest.split('/');
    let owner = parts.next()?.trim();
    let repo = parts.next()?.trim();
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    Some((owner.to_string(), repo.to_string()))
}

fn parse_gitlab_project_path(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches('/').trim_end_matches(".git");
    let rest = trimmed
        .strip_prefix("https://gitlab.com/")
        .or_else(|| trimmed.strip_prefix("http://gitlab.com/"))?;
    if rest.contains('/') {
        Some(rest.to_string())
    } else {
        None
    }
}

fn normalize_repo_url(url: &str) -> String {
    url.trim()
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .to_ascii_lowercase()
}

fn deterministic_finding_id(project_id: &str, external_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(project_id.as_bytes());
    h.update(b":");
    h.update(external_id.as_bytes());
    let hex_str = hex::encode(h.finalize());
    format!(
        "RAD-{}",
        hex_str.get(..10).unwrap_or(&hex_str).to_ascii_uppercase()
    )
}

fn slugify(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(64));
    let mut last_dash = false;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 56 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "fiche-radar".to_string()
    } else {
        trimmed.to_string()
    }
}

fn render_finding_markdown(f: &RadarFinding) -> String {
    let tags_inline = f.tags.join(", ");
    format!(
        r#"---
type: radar_finding
id: "{id}"
project_id: "{proj}"
kind: "{kind}"
provider: "{prov}"
category: "{cat}"
status: "{status}"
advisory_only: true
url: "{url}"
---
# {title}

- **Source** : [{url}]({url}) (`{prov}`)
- **Catégorie** : `{cat}`
- **Tags** : {tags}
- **Étoiles** : {stars}
- **Dernière release** : {release}

## Résumé

{summary}

## Synthèse Conseiller (`advisory_only: true`)

{synth}
"#,
        id = f.id,
        proj = f.project_id,
        kind = f.kind.as_str(),
        prov = f.source_provider,
        cat = f.category,
        status = f.status.as_str(),
        url = f.url,
        title = f.title,
        tags = if tags_inline.is_empty() {
            "—"
        } else {
            &tags_inline
        },
        stars = f
            .stars
            .map(|s| s.to_string())
            .unwrap_or_else(|| "n/a".to_string()),
        release = f.latest_release.as_deref().unwrap_or("n/a"),
        summary = f.summary,
        synth = f.advisor_synthesis,
    )
}

/// Synthèse sans modèle (conseiller désactivé ou injoignable) : une phrase qui qualifie la
/// découverte sans répéter son résumé. Elle est affichée sous le résumé, reprise comme
/// justification d'une ressource promue et dans la tâche d'évaluation.
fn deterministic_synthesis(cand: &CandidateFinding) -> String {
    let category = if cand.category.is_empty() {
        "général"
    } else {
        cand.category.as_str()
    };
    let (fact, advice) = match cand.kind {
        RadarFindingKind::ReleaseUpdate => (
            match cand.latest_release.as_deref() {
                Some(tag) => format!("Nouvelle version {tag} d'une brique du catalogue"),
                None => "Nouvelle version d'une brique du catalogue".to_string(),
            },
            "lire les notes de version avant toute mise à jour",
        ),
        RadarFindingKind::EmergingRepo => (
            "Dépôt émergent, absent du catalogue".to_string(),
            "évaluer sa maturité et sa licence avant toute adoption",
        ),
        RadarFindingKind::ActivitySignal => (
            "Activité récente sur une brique du catalogue, sans nouvelle version".to_string(),
            "rien à faire avant la prochaine version",
        ),
    };
    format!("{fact} (catégorie {category}) : {advice}. Synthèse déterministe, sans modèle.")
}

/// Ramène un texte brut (description de dépôt) sur une seule ligne, bornée à `max_chars`
/// caractères.
fn one_line(text: &str, max_chars: usize) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() <= max_chars {
        return line;
    }
    let mut short: String = line.chars().take(max_chars).collect();
    short.push('…');
    short
}

/// Extrait lisible de notes de version en Markdown : une seule ligne sans balisage (titres,
/// puces, emphase, code, commentaires HTML ; un lien est réduit à son libellé), bornée à
/// `max_chars` caractères. Le résumé est affiché tel quel dans l'interface, exporté dans le
/// vault et renvoyé aux agents.
fn plain_excerpt(markdown: &str, max_chars: usize) -> String {
    let mut out = String::new();
    // Séparateur à poser avant le prochain segment : rien au début, « : » après un titre,
    // « · » entre deux blocs, une espace à l'intérieur d'un même paragraphe.
    let mut separator = "";
    for raw in strip_html_comments(markdown).lines() {
        let line = raw.trim();
        if line.is_empty() {
            if separator == " " {
                separator = " · ";
            }
            continue;
        }
        if is_link_reference_definition(line) {
            continue;
        }
        let heading = line
            .strip_prefix('#')
            .map(|rest| rest.trim_start_matches('#'));
        let item = if heading.is_some() {
            None
        } else {
            ["- ", "* ", "+ ", "> "]
                .iter()
                .find_map(|marker| line.strip_prefix(marker))
        };
        let words = strip_inline_markup(heading.or(item).unwrap_or(line));
        let mut body = words
            .split_whitespace()
            .map(|word| shorten_tracker_url(word).map_or(Cow::Borrowed(word), Cow::Owned))
            .collect::<Vec<_>>()
            .join(" ");
        if heading.is_some() {
            body = body.trim_end_matches(':').trim_end().to_string();
        } else if item.is_some() {
            body = strip_leading_commit_hash(&body).to_string();
        }
        if body.is_empty() {
            continue;
        }
        if (heading.is_some() || item.is_some()) && separator == " " {
            separator = " · ";
        }
        out.push_str(separator);
        out.push_str(&body);
        separator = if heading.is_some() { " : " } else { " " };
    }
    one_line(&out, max_chars)
}

/// Vrai pour une définition de lien de référence Markdown (`[#42]: https://…`, titre entre
/// guillemets facultatif) : elle ne porte aucun texte, seulement la cible d'un lien dont le
/// libellé est déjà dans la phrase.
fn is_link_reference_definition(line: &str) -> bool {
    let Some((label, target)) = line
        .strip_prefix('[')
        .and_then(|rest| rest.split_once("]:"))
    else {
        return false;
    };
    let mut parts = target.split_whitespace();
    let url = parts.next().unwrap_or("").trim_start_matches('<');
    let title_or_end = parts
        .next()
        .is_none_or(|next| next.starts_with(['"', '\'', '(']));
    !label.is_empty()
        && !label.contains(['[', ']'])
        && (url.starts_with("https://") || url.starts_with("http://"))
        && title_or_end
}

/// Retire l'empreinte de commit placée en tête d'une puce (journaux générés, par exemple
/// `* 83d9cd6 corrige le rapport`) : elle n'apprend rien au lecteur et prend la place du résumé.
/// Une empreinte fait 7 à 40 chiffres hexadécimaux en minuscules, avec au moins un chiffre et
/// une lettre ; un mot ordinaire ou un nombre reste donc en place.
fn strip_leading_commit_hash(item: &str) -> &str {
    let Some((first, rest)) = item.split_once(' ') else {
        return item;
    };
    let token = first.trim_end_matches(':');
    let is_hash = (7..=40).contains(&token.len())
        && token
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && token.bytes().any(|b| b.is_ascii_digit())
        && token.bytes().any(|b| b.is_ascii_lowercase());
    if is_hash {
        rest
    } else {
        item
    }
}

/// Réduit l'adresse d'une demande de fusion ou d'un ticket (`…/pull/42`, `…/issues/42`) à sa
/// référence courte `#42`, ponctuation voisine conservée : dans un résumé d'une ligne, l'adresse
/// complète prend la place du texte. Toute autre adresse reste telle quelle.
fn shorten_tracker_url(word: &str) -> Option<String> {
    let (open, rest) = word
        .strip_prefix('(')
        .map_or(("", word), |rest| ("(", rest));
    let url = rest.trim_end_matches([',', '.', ';', ':', ')']);
    let close = rest.get(url.len()..).unwrap_or("");
    let path = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let (parent, number) = path.rsplit_once('/')?;
    let numbered = !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
    let tracker = parent.ends_with("/pull") || parent.ends_with("/issues");
    (numbered && tracker).then(|| format!("{open}#{number}{close}"))
}

/// Retire les commentaires HTML, y compris sur plusieurs lignes (gabarits de notes de version).
fn strip_html_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after_open)) = rest.split_once("<!--") {
        out.push_str(before);
        rest = after_open.split_once("-->").map_or("", |(_, after)| after);
    }
    out.push_str(rest);
    out
}

/// Retire le balisage en ligne : `[libellé](cible)` et `![alt](cible)` sont réduits à leur
/// libellé, les marques d'emphase et de code disparaissent (les tirets bas des identifiants
/// restent).
fn strip_inline_markup(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after_open)) = rest.split_once('[') {
        let link = after_open
            .split_once("](")
            .filter(|(label, _)| !label.contains(['[', ']']))
            .and_then(|(label, tail)| tail.split_once(')').map(|(_, after)| (label, after)));
        match link {
            Some((label, after)) => {
                out.push_str(before.strip_suffix('!').unwrap_or(before));
                out.push_str(label);
                rest = after;
            }
            None => {
                out.push_str(before);
                out.push('[');
                rest = after_open;
            }
        }
    }
    out.push_str(rest);
    out.retain(|c| c != '*' && c != '`');
    out
}

fn now_iso_fallback() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}

#[cfg(test)]
mod tests {
    use super::{
        deterministic_synthesis, one_line, parse_github_owner_repo, parse_gitlab_project_path,
        plain_excerpt, slugify, CandidateFinding, RadarFindingKind,
    };

    #[test]
    fn parses_github_and_gitlab_urls_and_slugs() {
        assert_eq!(
            parse_github_owner_repo("https://github.com/qdrant/qdrant.git"),
            Some(("qdrant".to_string(), "qdrant".to_string()))
        );
        assert_eq!(
            parse_gitlab_project_path("https://gitlab.com/org/sub/repo/"),
            Some("org/sub/repo".to_string())
        );
        assert_eq!(slugify("Mon Super Outil v1.2!"), "mon-super-outil-v1-2");
    }

    #[test]
    fn plain_excerpt_turns_release_notes_into_one_readable_line() {
        let notes = "<!-- gabarit\nsur deux lignes -->\n### Added\n\n- *(transport)* add `max_line_length` ([#1522](https://example.org/pull/1522))\n- second point\n\n### Fixed:\n\n* **Important** : voir ![schéma](https://example.org/s.png)\n\nUn paragraphe\nsur deux lignes.";
        assert_eq!(
            plain_excerpt(notes, 400),
            "Added : (transport) add max_line_length (#1522) · second point · Fixed : Important : voir schéma · Un paragraphe sur deux lignes."
        );
        // Un crochet qui n'ouvre pas un lien est conservé tel quel.
        assert_eq!(
            plain_excerpt("tableau[0] et vec![1, 2]", 80),
            "tableau[0] et vec![1, 2]"
        );
        assert_eq!(plain_excerpt("  \n\n", 80), "");
        // Journal généré : l'empreinte de commit en tête de puce disparaît, nue ou en lien.
        let generated = "## Changelog\n* 83d9cd684c87d95d656c1458ef04895a7f1cbd8e update goreleaser\n* [8d1f98c](https://example.org/c/8d1f98c): its the simple things (#2020)\n* 2026010 builds, decade of fixes, 83d9cd6";
        assert_eq!(
            plain_excerpt(generated, 400),
            "Changelog : update goreleaser · its the simple things (#2020) · 2026010 builds, decade of fixes, 83d9cd6"
        );
        // Notes générées par la forge : l'adresse d'une demande de fusion devient sa référence courte.
        let forge = "## What's Changed\n* Platforms 4.4.1 by @djc in https://github.com/rustsec/rustsec/pull/1234\n* voir (https://example.org/o/r/issues/7), puis https://example.org/doc/12";
        assert_eq!(
            plain_excerpt(forge, 400),
            "What's Changed : Platforms 4.4.1 by @djc in #1234 · voir (#7), puis https://example.org/doc/12"
        );
        // Définitions de liens de référence : seule la phrase reste, le libellé garde ses crochets.
        let references = "### Fixed\n\n- time: revert the timer change ([#8692])\n\n[#8692]: https://example.org/o/r/pull/8692\n[doc]: <https://example.org/doc> \"Guide\"\n[note]: voir plus bas";
        assert_eq!(
            plain_excerpt(references, 400),
            "Fixed : time: revert the timer change ([#8692]) · [note]: voir plus bas"
        );
        // Une description de dépôt est du texte brut : rien n'en est retiré.
        assert_eq!(
            one_line("Algorithmes (BFS, A*, SCC)\n et `code`", 80),
            "Algorithmes (BFS, A*, SCC) et `code`"
        );
        let short = plain_excerpt(&"é".repeat(50), 10);
        assert_eq!(short.chars().count(), 11);
        assert!(short.ends_with('…'));
    }

    #[test]
    fn deterministic_synthesis_is_a_plain_sentence_that_does_not_repeat_the_summary() {
        let mut cand = CandidateFinding {
            kind: RadarFindingKind::ReleaseUpdate,
            source_provider: "github".to_string(),
            external_id: "gh:release:org/outil:v2.4.0".to_string(),
            resource_id: Some("outil".to_string()),
            title: "Outil v2.4.0".to_string(),
            url: "https://example.org/outil".to_string(),
            category: "vector-db".to_string(),
            tags: Vec::new(),
            stars: None,
            latest_release: Some("v2.4.0".to_string()),
            published_at: None,
            summary: "Version v2.4.0 : résumé à ne pas répéter".to_string(),
        };
        let release = deterministic_synthesis(&cand);
        assert_eq!(
            release,
            "Nouvelle version v2.4.0 d'une brique du catalogue (catégorie vector-db) : lire les notes de version avant toute mise à jour. Synthèse déterministe, sans modèle."
        );
        assert!(!release.contains("résumé à ne pas répéter"));

        cand.kind = RadarFindingKind::EmergingRepo;
        cand.category = String::new();
        let emerging = deterministic_synthesis(&cand);
        assert!(emerging.starts_with("Dépôt émergent, absent du catalogue (catégorie général) :"));
        assert!(!emerging.contains('|') && !emerging.contains("n/a"));
    }
}
