//! Orchestrateur événementiel des dépôts et de leur réplication multi-miroirs
//! (D005, D008, D011, D012, D013, D014).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::http::HeaderMap;
use reqwest::Client;
use rusqlite::{params, Row, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{interval, MissedTickBehavior};
use tracing::{debug, info, warn};

use crate::codegraph::{CodeGraphEngine, ReindexRequest};
use crate::domain::{
    ActorContext, EvidenceKind, EvidenceSource, EvidenceStatus, OpenWaitCmd, ProtocolEngine,
    RecordEvidenceCmd, TaskState, WaitKind,
};
use crate::forge::adapters::{adapter_for, NormalizedForgeEvent};
use crate::forge::transport::{replicate_ref_ephemeral, sync_github_release, TransportOutcome};
use crate::forge::{
    CanonicalForgeEventKind, ForgeError, GitProviderKind, ReplicationJob, RepoSyncState,
};
use crate::pack::repos::RepoDef;
use crate::pack::{LoadedPack, PackStore};
use crate::security::resolve_secret;
use crate::storage::protocol::{clamp_limit, insert_audit, AuditEntry};
use crate::storage::{Database, StorageError};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookIngestReport {
    pub project_id: String,
    pub repo_id: String,
    pub event_kind: CanonicalForgeEventKind,
    pub ref_name: String,
    pub commit_sha: String,
    pub jobs_enqueued: usize,
    pub ci_evidences_recorded: usize,
    pub codegraph_reindexed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobProcessReport {
    pub project_id: String,
    pub processed: usize,
    pub succeeded: usize,
    pub blocked_diverged: usize,
    pub failed: usize,
    pub opened_wait_ids: Vec<String>,
}

/// Moteur du Pilier 4 : webhooks normalisés, file SQLite, réplication éphémère et ponts Piliers 1/2.
#[derive(Clone)]
pub struct ForgeEngine {
    db: Database,
    packs: PackStore,
    protocol: ProtocolEngine,
    codegraph: CodeGraphEngine,
    work_dir: PathBuf,
    http: Client,
}

impl ForgeEngine {
    pub fn new(
        db: Database,
        packs: impl Into<PackStore>,
        protocol: ProtocolEngine,
        codegraph: CodeGraphEngine,
        work_dir: PathBuf,
    ) -> Result<Self, ForgeError> {
        let http = Client::builder().timeout(Duration::from_secs(15)).build()?;
        Ok(Self {
            db,
            packs: packs.into(),
            protocol,
            codegraph,
            work_dir,
            http,
        })
    }

    /// Reçoit un webhook brut, vérifie sa signature cryptographique, enfile les jobs de
    /// réplication ciblés et déclenche les ponts vers Pilier 1 (CI) et Pilier 2 (graphe).
    pub fn ingest_webhook(
        &self,
        project_id: &str,
        provider: GitProviderKind,
        headers: &HeaderMap,
        raw_body: &[u8],
    ) -> Result<WebhookIngestReport, ForgeError> {
        let pack = self.require_pack(project_id)?;
        let adapter = adapter_for(provider)?;
        let event = adapter.parse_webhook(headers, raw_body)?;

        let repo = pack
            .repos
            .find_by_source_repo(provider, &event.repo_full_name)
            .ok_or_else(|| ForgeError::RepoNotFound {
                project_id: project_id.to_string(),
                repo: event.repo_full_name.clone(),
            })?;

        // Vérification obligatoire (fail-closed) du secret webhook (D010 *_FILE).
        let secret_env = repo
            .source
            .webhook_secret_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(ForgeError::InvalidWebhookSignature)?;
        let secret = resolve_secret(secret_env)?.ok_or(ForgeError::InvalidWebhookSignature)?;
        adapter.verify_webhook(headers, raw_body, &secret)?;

        let ref_trimmed = event.ref_name.trim();
        if !ref_trimmed.is_empty() {
            crate::forge::transport::validate_git_ref_name(ref_trimmed)
                .map_err(ForgeError::InvalidPayload)?;
        }

        let webhook_actor = ActorContext::system(format!("webhook:{}", provider.as_str()));
        let jobs_enqueued = self.record_event_and_enqueue(&webhook_actor, &pack, repo, &event)?;
        let ci_evidences_recorded = self.bridge_ci_evidence(&webhook_actor, project_id, &event);
        let codegraph_reindexed =
            self.bridge_codegraph_reindex(&webhook_actor, project_id, repo, &event);

        Ok(WebhookIngestReport {
            project_id: project_id.to_string(),
            repo_id: repo.id.clone(),
            event_kind: event.kind,
            ref_name: event.ref_name,
            commit_sha: event.commit_sha,
            jobs_enqueued,
            ci_evidences_recorded,
            codegraph_reindexed,
        })
    }

    /// Enfile manuellement la synchronisation d'un dépôt/référence vers tous ses miroirs déclarés.
    pub fn enqueue_manual_sync(
        &self,
        actor: &ActorContext,
        project_id: &str,
        repo_id: &str,
        ref_name: &str,
        commit_sha: &str,
    ) -> Result<usize, ForgeError> {
        let clean_ref = crate::forge::transport::validate_git_ref_name(ref_name)
            .map_err(ForgeError::InvalidPayload)?;
        let ref_name = clean_ref.as_str();
        let pack = self.require_pack(project_id)?;
        let repo = pack
            .repos
            .find_by_id(repo_id)
            .ok_or_else(|| ForgeError::RepoNotFound {
                project_id: project_id.to_string(),
                repo: repo_id.to_string(),
            })?;

        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            let mut enqueued = 0usize;
            for mirror in &repo.mirrors {
                let dedupe = format!("manual:{repo_id}:{}:{ref_name}:{commit_sha}", mirror.id);
                let inserted = tx
                    .execute(
                        "INSERT OR IGNORE INTO replication_jobs
                            (project_id, repo_id, mirror_id, trigger_event, ref_name, commit_sha, dedupe_key, status)
                         VALUES (?1, ?2, ?3, 'manual', ?4, ?5, ?6, 'pending')",
                        params![project_id, repo_id, mirror.id, ref_name, commit_sha, dedupe],
                    )
                    .map_err(StorageError::from)?;
                if inserted > 0 {
                    enqueued += 1;
                }
            }
            upsert_sync_state_tx(
                &tx,
                SyncStateUpsert {
                    project_id,
                    repo_id,
                    local_provider: repo.source.provider.as_str(),
                    mirror_target: primary_mirror_target(repo),
                    last_local_ref: Some(ref_name),
                    last_local_sha: if commit_sha.is_empty() { None } else { Some(commit_sha) },
                    last_local_release: None,
                    last_ci_status: None,
                    sync_status: if enqueued > 0 { "queued" } else { "idle" },
                },
            )?;
            let details = json!({ "ref_name": ref_name, "enqueued": enqueued }).to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id,
                    entity_type: "repo",
                    entity_id: repo_id,
                    action: "manual_sync_enqueued",
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: &details,
                },
            )?;
            tx.commit().map_err(StorageError::from)?;
            Ok(enqueued)
        })
    }

    /// Exécute les jobs de réplication en attente (ou retries échus) avec clone Git éphémère (D012)
    /// et blocage + ouverture de `user_wait` sur divergence (D013).
    pub async fn process_pending_jobs(
        &self,
        project_id: &str,
        max_jobs: usize,
    ) -> Result<JobProcessReport, ForgeError> {
        let pack = self.require_pack(project_id)?;
        let jobs = self.fetch_due_jobs(project_id, max_jobs)?;
        let sys_actor = ActorContext::system("replicator");

        let mut report = JobProcessReport {
            project_id: project_id.to_string(),
            processed: 0,
            succeeded: 0,
            blocked_diverged: 0,
            failed: 0,
            opened_wait_ids: Vec::new(),
        };

        for job in jobs {
            let Some(repo) = pack.repos.find_by_id(&job.repo_id) else {
                self.mark_job_failed(&sys_actor, &pack, &job, 1, "dépôt absent de repos.yaml")?;
                report.processed += 1;
                report.failed += 1;
                continue;
            };
            let Some(mirror) = repo.mirrors.iter().find(|m| m.id == job.mirror_id) else {
                self.mark_job_failed(&sys_actor, &pack, &job, 1, "miroir absent de repos.yaml")?;
                report.processed += 1;
                report.failed += 1;
                continue;
            };

            self.mark_job_running(project_id, job.id, &repo.id)?;
            let work_dir = self.work_dir.clone();
            let proj_owned = project_id.to_string();
            let repo_owned = repo.clone();
            let mirror_owned = mirror.clone();
            let ref_owned = job.ref_name.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                replicate_ref_ephemeral(
                    &work_dir,
                    &proj_owned,
                    &repo_owned,
                    &mirror_owned,
                    &ref_owned,
                )
            })
            .await
            .map_err(|e| ForgeError::Io(std::io::Error::other(e.to_string())))??;
            report.processed += 1;

            match outcome {
                TransportOutcome::Synced { synced_sha } => {
                    if job.trigger_event == "release" {
                        if let Some(tag) = job.ref_name.strip_prefix("refs/tags/") {
                            if let Err(err_msg) =
                                sync_github_release(&self.http, mirror, tag, None, None).await
                            {
                                self.mark_job_failed(
                                    &sys_actor,
                                    &pack,
                                    &job,
                                    mirror.retry_max_attempts,
                                    &err_msg,
                                )?;
                                report.failed += 1;
                                continue;
                            }
                        }
                    }
                    let final_sha = if synced_sha.is_empty() {
                        job.commit_sha.as_str()
                    } else {
                        synced_sha.as_str()
                    };
                    self.mark_job_succeeded(&sys_actor, &pack, &job, final_sha)?;
                    report.succeeded += 1;
                }
                TransportOutcome::Diverged { details } => {
                    // D013 : aucun force-push automatique -> blocage + ouverture user_wait bloquante.
                    let wait = self.protocol.open_wait(
                        &sys_actor,
                        OpenWaitCmd {
                            project_id: project_id.to_string(),
                            task_id: None,
                            kind: WaitKind::Validation,
                            blocking: true,
                            prompt: format!(
                                "Divergence détectée lors de la réplication du dépôt '{}' (ref '{}') vers le miroir '{}'. Aucun force-push automatique effectué (D013). Détail : {}",
                                repo.id, job.ref_name, mirror.id, details
                            ),
                            options_json: Some(
                                json!(["reconcilier_manuellement", "verifier_miroir"]).to_string(),
                            ),
                        },
                    )?;
                    self.mark_job_diverged(&sys_actor, &pack, &job, &wait.id, &details)?;
                    report.blocked_diverged += 1;
                    report.opened_wait_ids.push(wait.id);
                }
                TransportOutcome::TransientError { details } => {
                    self.mark_job_failed(
                        &sys_actor,
                        &pack,
                        &job,
                        mirror.retry_max_attempts,
                        &details,
                    )?;
                    report.failed += 1;
                }
            }
        }

        Ok(report)
    }

    /// Liste de manière ultra-légère les projets disposant d'au moins un job de réplication échu (D015).
    pub fn projects_with_due_jobs(&self, limit: usize) -> Result<Vec<String>, ForgeError> {
        let cap = clamp_limit(limit);
        self.db.with_conn(|conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT DISTINCT project_id
                     FROM replication_jobs
                     WHERE status = 'pending'
                        OR (
                            status = 'failed'
                            AND finished_at IS NULL
                            AND next_retry_at IS NOT NULL
                            AND next_retry_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                        )
                     ORDER BY project_id ASC
                     LIMIT ?1",
                )
                .map_err(StorageError::from)?;
            let rows = stmt
                .query_map([cap], |r| r.get::<_, String>(0))
                .map_err(StorageError::from)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(StorageError::from)?);
            }
            Ok(out)
        })
    }

    /// Dépile les jobs de réplication échus pour tous les projets actifs.
    pub async fn process_all_due_jobs(&self, max_jobs_per_project: usize) -> Vec<JobProcessReport> {
        let Ok(project_ids) = self.projects_with_due_jobs(50) else {
            return Vec::new();
        };
        let mut reports = Vec::with_capacity(project_ids.len());
        for project_id in project_ids {
            match self
                .process_pending_jobs(&project_id, max_jobs_per_project)
                .await
            {
                Ok(rep) if rep.processed > 0 => reports.push(rep),
                Ok(_) => {}
                Err(err) => {
                    warn!(project_id = %project_id, error = %err, "échec traitement jobs de réplication");
                }
            }
        }
        reports
    }

    pub fn list_sync_states(
        &self,
        project_id: &str,
        limit: usize,
    ) -> Result<Vec<RepoSyncState>, ForgeError> {
        let _ = self.require_pack(project_id)?;
        let cap = clamp_limit(limit);
        self.db.with_conn(|conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT project_id, repo_id, local_provider, mirror_target, last_local_ref,
                            last_local_sha, last_local_release, last_ci_status, last_synced_sha,
                            last_synced_release, sync_status, blocking_wait_id, retry_count,
                            last_error, updated_at
                     FROM repo_sync_state
                     WHERE project_id = ?1
                     ORDER BY updated_at DESC
                     LIMIT ?2",
                )
                .map_err(StorageError::from)?;
            let rows = stmt
                .query_map(params![project_id, cap], map_sync_state_row)
                .map_err(StorageError::from)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(StorageError::from)?);
            }
            Ok(out)
        })
    }

    pub fn list_replication_jobs(
        &self,
        project_id: &str,
        limit: usize,
    ) -> Result<Vec<ReplicationJob>, ForgeError> {
        let _ = self.require_pack(project_id)?;
        let cap = clamp_limit(limit);
        self.db.with_conn(|conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT id, project_id, repo_id, mirror_id, trigger_event, ref_name, commit_sha,
                            dedupe_key, status, attempts, next_retry_at, last_error, created_at, finished_at
                     FROM replication_jobs
                     WHERE project_id = ?1
                     ORDER BY id DESC
                     LIMIT ?2",
                )
                .map_err(StorageError::from)?;
            let rows = stmt
                .query_map(params![project_id, cap], map_job_row)
                .map_err(StorageError::from)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(StorageError::from)?);
            }
            Ok(out)
        })
    }

    fn record_event_and_enqueue(
        &self,
        actor: &ActorContext,
        pack: &LoadedPack,
        repo: &RepoDef,
        event: &NormalizedForgeEvent,
    ) -> Result<usize, ForgeError> {
        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;

            let mut enqueued = 0usize;
            for mirror in &repo.mirrors {
                let trigger_ok = mirror
                    .triggers
                    .iter()
                    .any(|t| t.matches_event(event.kind, event.ci_passed));
                if !trigger_ok || !mirror.matches_ref(&event.ref_name) {
                    continue;
                }
                let dedupe_key = match &event.delivery_id {
                    Some(did) => format!("delivery:{did}:{}", mirror.id),
                    None => format!(
                        "{}:{}:{}:{}:{}",
                        repo.id,
                        mirror.id,
                        event.kind.job_trigger_str(),
                        event.ref_name,
                        event.commit_sha
                    ),
                };
                let inserted = tx
                    .execute(
                        "INSERT OR IGNORE INTO replication_jobs
                            (project_id, repo_id, mirror_id, trigger_event, ref_name, commit_sha, dedupe_key, status)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending')",
                        params![
                            pack.project_id,
                            repo.id,
                            mirror.id,
                            event.kind.job_trigger_str(),
                            event.ref_name,
                            event.commit_sha,
                            dedupe_key,
                        ],
                    )
                    .map_err(StorageError::from)?;
                if inserted > 0 {
                    enqueued += 1;
                }
            }

            let ci_status = match event.ci_passed {
                Some(true) => Some("passed"),
                Some(false) => Some("failed"),
                None => None,
            };
            upsert_sync_state_tx(
                &tx,
                SyncStateUpsert {
                    project_id: &pack.project_id,
                    repo_id: &repo.id,
                    local_provider: repo.source.provider.as_str(),
                    mirror_target: primary_mirror_target(repo),
                    last_local_ref: Some(&event.ref_name),
                    last_local_sha: if event.commit_sha.is_empty() {
                        None
                    } else {
                        Some(&event.commit_sha)
                    },
                    last_local_release: event.release_tag.as_deref(),
                    last_ci_status: ci_status,
                    sync_status: if enqueued > 0 { "queued" } else { "idle" },
                },
            )?;

            let details = json!({
                "event": event.kind,
                "ref_name": event.ref_name,
                "commit_sha": event.commit_sha,
                "jobs_enqueued": enqueued,
            })
            .to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id: &pack.project_id,
                    entity_type: "repo",
                    entity_id: &repo.id,
                    action: "webhook_ingested",
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: &details,
                },
            )?;

            tx.commit().map_err(StorageError::from)?;
            Ok(enqueued)
        })
    }

    /// Pont Pilier 1 : enregistre automatiquement la preuve `ci_locale_verte` sur les tâches actives
    /// de la branche concernée lorsque la CI locale passe au vert.
    fn bridge_ci_evidence(
        &self,
        actor: &ActorContext,
        project_id: &str,
        event: &NormalizedForgeEvent,
    ) -> usize {
        if event.kind != CanonicalForgeEventKind::PipelineFinished || event.ci_passed != Some(true)
        {
            return 0;
        }
        let branch_short = event
            .ref_name
            .strip_prefix("refs/heads/")
            .unwrap_or(&event.ref_name);
        let Ok(tasks) = self.protocol.list_tasks(project_id, None, 100) else {
            return 0;
        };
        let mut count = 0usize;
        for task in tasks {
            if !matches!(task.state, TaskState::Execution | TaskState::Verification) {
                continue;
            }
            if task.git_branch.as_deref() != Some(branch_short) {
                continue;
            }
            let res = self.protocol.record_evidence(
                actor,
                RecordEvidenceCmd {
                    project_id: project_id.to_string(),
                    task_id: task.id,
                    gate_id: "ci_locale_verte".to_string(),
                    kind: EvidenceKind::Ci,
                    status: EvidenceStatus::Passed,
                    summary: format!(
                        "CI verte sur {} ({})",
                        event.repo_full_name, event.commit_sha
                    ),
                    payload_json: json!({
                        "repo": event.repo_full_name,
                        "ref": event.ref_name,
                        "sha": event.commit_sha
                    })
                    .to_string(),
                    source: EvidenceSource::Webhook,
                },
            );
            if res.is_ok() {
                count += 1;
            }
        }
        count
    }

    /// Pont Pilier 2 : déclenche la ré-indexation incrémentale éphémère du graphe de code.
    fn bridge_codegraph_reindex(
        &self,
        actor: &ActorContext,
        project_id: &str,
        repo: &RepoDef,
        event: &NormalizedForgeEvent,
    ) -> bool {
        if !repo.codegraph.enabled {
            return false;
        }
        if !matches!(
            event.kind,
            CanonicalForgeEventKind::Push | CanonicalForgeEventKind::PullRequestMerged
        ) {
            return false;
        }
        let branch = repo.codegraph.branch.clone().or_else(|| {
            event
                .ref_name
                .strip_prefix("refs/heads/")
                .map(str::to_string)
        });
        self.codegraph
            .reindex_remote(
                actor,
                &ReindexRequest {
                    project_id: project_id.to_string(),
                    repo_id: repo.id.clone(),
                    clone_url: repo.source.clone_url.clone(),
                    branch,
                    auth_token_env: repo.source.token_env.clone(),
                    optional: repo.codegraph.optional,
                },
            )
            .is_ok()
    }

    fn fetch_due_jobs(
        &self,
        project_id: &str,
        max_jobs: usize,
    ) -> Result<Vec<ReplicationJob>, ForgeError> {
        let cap = clamp_limit(max_jobs);
        self.db.with_conn(|conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT id, project_id, repo_id, mirror_id, trigger_event, ref_name, commit_sha,
                            dedupe_key, status, attempts, next_retry_at, last_error, created_at, finished_at
                     FROM replication_jobs
                     WHERE project_id = ?1
                       AND (
                           status = 'pending'
                           OR (
                               status = 'failed'
                               AND finished_at IS NULL
                               AND next_retry_at IS NOT NULL
                               AND next_retry_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                           )
                       )
                     ORDER BY id ASC
                     LIMIT ?2",
                )
                .map_err(StorageError::from)?;
            let rows = stmt
                .query_map(params![project_id, cap], map_job_row)
                .map_err(StorageError::from)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(StorageError::from)?);
            }
            Ok(out)
        })
    }

    fn mark_job_running(
        &self,
        project_id: &str,
        job_id: i64,
        repo_id: &str,
    ) -> Result<(), ForgeError> {
        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            tx.execute(
                "UPDATE replication_jobs SET status = 'running', attempts = attempts + 1 WHERE id = ?1",
                [job_id],
            )
            .map_err(StorageError::from)?;
            tx.execute(
                "UPDATE repo_sync_state SET sync_status = 'syncing', updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE project_id = ?1 AND repo_id = ?2",
                params![project_id, repo_id],
            )
            .map_err(StorageError::from)?;
            tx.commit().map_err(StorageError::from)?;
            Ok(())
        })
    }

    fn mark_job_succeeded(
        &self,
        actor: &ActorContext,
        pack: &LoadedPack,
        job: &ReplicationJob,
        synced_sha: &str,
    ) -> Result<(), ForgeError> {
        let release_tag = job.ref_name.strip_prefix("refs/tags/");
        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            tx.execute(
                "UPDATE replication_jobs
                 SET status = 'succeeded', last_error = NULL, finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE id = ?1",
                [job.id],
            )
            .map_err(StorageError::from)?;
            tx.execute(
                "UPDATE repo_sync_state
                 SET sync_status = 'synced',
                     last_synced_sha = ?1,
                     last_synced_release = COALESCE(?2, last_synced_release),
                     blocking_wait_id = NULL,
                     retry_count = 0,
                     last_error = NULL,
                     updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE project_id = ?3 AND repo_id = ?4",
                params![synced_sha, release_tag, pack.project_id, job.repo_id],
            )
            .map_err(StorageError::from)?;
            let details = json!({
                "job_id": job.id,
                "mirror_id": job.mirror_id,
                "ref_name": job.ref_name,
                "synced_sha": synced_sha,
            })
            .to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id: &pack.project_id,
                    entity_type: "replication",
                    entity_id: &job.repo_id,
                    action: "replication_succeeded",
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: &details,
                },
            )?;
            tx.commit().map_err(StorageError::from)?;
            Ok(())
        })
    }

    fn mark_job_diverged(
        &self,
        actor: &ActorContext,
        pack: &LoadedPack,
        job: &ReplicationJob,
        wait_id: &str,
        details_err: &str,
    ) -> Result<(), ForgeError> {
        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            tx.execute(
                "UPDATE replication_jobs
                 SET status = 'blocked_diverged',
                     last_error = ?1,
                     finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE id = ?2",
                params![details_err, job.id],
            )
            .map_err(StorageError::from)?;
            tx.execute(
                "UPDATE repo_sync_state
                 SET sync_status = 'diverged',
                     blocking_wait_id = ?1,
                     last_error = ?2,
                     updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE project_id = ?3 AND repo_id = ?4",
                params![wait_id, details_err, pack.project_id, job.repo_id],
            )
            .map_err(StorageError::from)?;
            let details = json!({
                "job_id": job.id,
                "mirror_id": job.mirror_id,
                "blocking_wait_id": wait_id,
                "reason": details_err,
            })
            .to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id: &pack.project_id,
                    entity_type: "replication",
                    entity_id: &job.repo_id,
                    action: "replication_blocked_diverged",
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: &details,
                },
            )?;
            tx.commit().map_err(StorageError::from)?;
            Ok(())
        })
    }

    fn mark_job_failed(
        &self,
        actor: &ActorContext,
        pack: &LoadedPack,
        job: &ReplicationJob,
        max_attempts: u32,
        err_msg: &str,
    ) -> Result<(), ForgeError> {
        let next_attempt = job.attempts + 1;
        let max_att_i64 = i64::from(max_attempts.max(1));
        let backoff_secs = 30i64.saturating_mul(1i64 << next_attempt.clamp(0, 6));
        let (retry_expr, finished_expr) = if next_attempt < max_att_i64 {
            (
                format!("strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+{backoff_secs} seconds')"),
                "NULL",
            )
        } else {
            ("NULL".to_string(), "strftime('%Y-%m-%dT%H:%M:%fZ', 'now')")
        };

        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            let sql = format!(
                "UPDATE replication_jobs
                 SET status = 'failed', last_error = ?1, next_retry_at = {retry_expr}, finished_at = {finished_expr}
                 WHERE id = ?2"
            );
            tx.execute(&sql, params![err_msg, job.id])
                .map_err(StorageError::from)?;
            tx.execute(
                "UPDATE repo_sync_state
                 SET sync_status = 'error',
                     retry_count = retry_count + 1,
                     last_error = ?1,
                     updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE project_id = ?2 AND repo_id = ?3",
                params![err_msg, pack.project_id, job.repo_id],
            )
            .map_err(StorageError::from)?;
            let details = json!({
                "job_id": job.id,
                "attempt": next_attempt,
                "error": err_msg,
            })
            .to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id: &pack.project_id,
                    entity_type: "replication",
                    entity_id: &job.repo_id,
                    action: "replication_failed",
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: &details,
                },
            )?;
            tx.commit().map_err(StorageError::from)?;
            Ok(())
        })
    }

    fn require_pack(&self, project_id: &str) -> Result<Arc<LoadedPack>, ForgeError> {
        self.packs
            .get(project_id)
            .ok_or_else(|| ForgeError::ProjectNotFound(project_id.to_string()))
    }
}

/// Lance un worker Tokio léger dépilant périodiquement les jobs `pending` et retries échus
/// (`TRIMTAB_REPLICATION_POLL_SECS`, arrêt propre sur signal shutdown — D015).
///
/// `enabled` est consulté à chaque passe : quand il renvoie `false` (module de réplication hors
/// licence, ou licence expirée en cours de route), les jobs restent en file sans être traités.
pub fn spawn_replication_worker(
    forge: ForgeEngine,
    poll_interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
    enabled: impl Fn() -> bool + Send + 'static,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = interval(poll_interval.max(Duration::from_millis(50)));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        info!(
            poll_secs = poll_interval.as_secs(),
            "worker de réplication démarré"
        );
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if !enabled() {
                        continue;
                    }
                    let reports = forge.process_all_due_jobs(10).await;
                    for rep in reports {
                        debug!(
                            project_id = %rep.project_id,
                            processed = rep.processed,
                            succeeded = rep.succeeded,
                            blocked_diverged = rep.blocked_diverged,
                            failed = rep.failed,
                            "tick worker réplication traité"
                        );
                    }
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        info!("arrêt propre du worker de réplication");
                        break;
                    }
                }
            }
        }
    })
}

struct SyncStateUpsert<'a> {
    project_id: &'a str,
    repo_id: &'a str,
    local_provider: &'a str,
    mirror_target: &'a str,
    last_local_ref: Option<&'a str>,
    last_local_sha: Option<&'a str>,
    last_local_release: Option<&'a str>,
    last_ci_status: Option<&'a str>,
    sync_status: &'a str,
}

fn upsert_sync_state_tx(
    tx: &rusqlite::Transaction<'_>,
    upd: SyncStateUpsert<'_>,
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO repo_sync_state
            (project_id, repo_id, local_provider, mirror_target, last_local_ref, last_local_sha,
             last_local_release, last_ci_status, sync_status)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(project_id, repo_id) DO UPDATE SET
            local_provider = excluded.local_provider,
            mirror_target = excluded.mirror_target,
            last_local_ref = COALESCE(excluded.last_local_ref, repo_sync_state.last_local_ref),
            last_local_sha = COALESCE(excluded.last_local_sha, repo_sync_state.last_local_sha),
            last_local_release = COALESCE(excluded.last_local_release, repo_sync_state.last_local_release),
            last_ci_status = COALESCE(excluded.last_ci_status, repo_sync_state.last_ci_status),
            sync_status = CASE
                WHEN repo_sync_state.sync_status = 'diverged' THEN 'diverged'
                ELSE excluded.sync_status
            END,
            updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
        params![
            upd.project_id,
            upd.repo_id,
            upd.local_provider,
            upd.mirror_target,
            upd.last_local_ref,
            upd.last_local_sha,
            upd.last_local_release,
            upd.last_ci_status,
            upd.sync_status,
        ],
    )?;
    Ok(())
}

fn primary_mirror_target(repo: &RepoDef) -> &str {
    repo.mirrors
        .first()
        .map(|m| m.repo.as_str())
        .unwrap_or("none")
}

fn map_sync_state_row(row: &Row<'_>) -> rusqlite::Result<RepoSyncState> {
    Ok(RepoSyncState {
        project_id: row.get(0)?,
        repo_id: row.get(1)?,
        local_provider: row.get(2)?,
        mirror_target: row.get(3)?,
        last_local_ref: row.get(4)?,
        last_local_sha: row.get(5)?,
        last_local_release: row.get(6)?,
        last_ci_status: row.get(7)?,
        last_synced_sha: row.get(8)?,
        last_synced_release: row.get(9)?,
        sync_status: row.get(10)?,
        blocking_wait_id: row.get(11)?,
        retry_count: row.get(12)?,
        last_error: row.get(13)?,
        updated_at: row.get(14)?,
    })
}

fn map_job_row(row: &Row<'_>) -> rusqlite::Result<ReplicationJob> {
    Ok(ReplicationJob {
        id: row.get(0)?,
        project_id: row.get(1)?,
        repo_id: row.get(2)?,
        mirror_id: row.get(3)?,
        trigger_event: row.get(4)?,
        ref_name: row.get(5)?,
        commit_sha: row.get(6)?,
        dedupe_key: row.get(7)?,
        status: row.get(8)?,
        attempts: row.get(9)?,
        next_retry_at: row.get(10)?,
        last_error: row.get(11)?,
        created_at: row.get(12)?,
        finished_at: row.get(13)?,
    })
}
