//! Moteur d'exécution de commandes distantes Zero Trust (`ExecEngine`, V1.7.0).
//!
//! Principes de sécurité (fail-closed) :
//! - Désactivé par défaut tant que `exec.yaml` n'est pas déclaré avec `enabled: true`.
//! - Trois classes : `read_only` (exécution directe liée à une tâche active détenue par la session),
//!   `write` (approbation humaine bloquante obligatoire), `privileged` (`become: true` / `sudo`,
//!   refusée si `allow_become: false`, sinon approbation humaine explicite obligatoire).
//! - Intégrité cryptographique (`command_sha256` recalculé et vérifié à l'approbation),
//!   usage unique garanti atomiquement (`consumed_at IS NULL`) et expiration TTL stricte.
//! - Redaction anti-fuite de secrets + troncature bornée appliquées avant persistance et retour.

pub mod policy;
pub mod redact;
pub mod transport;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rusqlite::{params, OptionalExtension, Row, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

use crate::domain::{
    ActorContext, DomainError, OpenWaitCmd, ProtocolEngine, ResolveWaitCmd, TaskState, WaitKind,
};
use crate::exec::policy::{classify_command, compute_command_sha256, CommandDecision};
use crate::exec::redact::{redact_and_truncate, redact_secrets};
use crate::exec::transport::{ExecTransport, SshExecTransport, TransportRequest};
use crate::pack::{ExecSpec, ExecTargetDef, PackStore};
use crate::security::ActorRole;
use crate::storage::protocol::{clamp_limit, insert_audit, next_scoped_id, AuditEntry};
use crate::storage::{Database, StorageError};

pub use policy::ExecClassification;
pub use transport::TransportOutput;

/// Statut déterministe d'une demande / exécution distante.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecRunStatus {
    PendingApproval,
    Approved,
    Running,
    Succeeded,
    Failed,
    Rejected,
    Expired,
    Denied,
}

impl ExecRunStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingApproval => "pending_approval",
            Self::Approved => "approved",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
            Self::Denied => "denied",
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value {
            "pending_approval" => Some(Self::PendingApproval),
            "approved" => Some(Self::Approved),
            "running" => Some(Self::Running),
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            "rejected" => Some(Self::Rejected),
            "expired" => Some(Self::Expired),
            "denied" => Some(Self::Denied),
            _ => None,
        }
    }
}

/// Erreurs typées du moteur d'exécution distante (zéro `unwrap`/`expect`, D015).
#[derive(Debug, Error)]
pub enum ExecError {
    #[error("projet introuvable : '{0}'")]
    ProjectNotFound(String),
    #[error("l'exécution distante est désactivée pour le projet '{0}' (ajoutez exec.yaml avec enabled: true)")]
    Disabled(String),
    #[error("cible d'exécution '{target_id}' introuvable dans exec.yaml du projet '{project_id}'")]
    TargetNotFound {
        project_id: String,
        target_id: String,
    },
    #[error("exécution '{run_id}' introuvable dans le projet '{project_id}'")]
    RunNotFound { project_id: String, run_id: String },
    #[error("action '{action}' strictement réservée au rôle 'human' (reçu : {role:?}, D010)")]
    ForbiddenRole {
        action: &'static str,
        role: ActorRole,
    },
    #[error("commande refusée par la politique Zero Trust : {0}")]
    CommandDenied(String),
    #[error("tâche '{task_id}' non éligible à l'exécution : {reason}")]
    TaskNotEligible { task_id: String, reason: String },
    #[error("l'approbation pour '{run_id}' a déjà été consommée ou traitée (statut : {status:?})")]
    AlreadyConsumed {
        run_id: String,
        status: ExecRunStatus,
    },
    #[error("l'approbation pour '{run_id}' a expiré (TTL dépassé : {expires_at})")]
    ApprovalExpired { run_id: String, expires_at: String },
    #[error("échec d'intégrité cryptographique sur '{run_id}' : command_sha256 divergent")]
    IntegrityMismatch { run_id: String },
    #[error("empreinte SSH hôte divergente pour la cible '{target_id}' (attendu : {expected})")]
    HostKeyMismatch { target_id: String, expected: String },
    #[error("entrée invalide : {0}")]
    InvalidInput(String),
    #[error("erreur de configuration exec : {0}")]
    Configuration(String),
    #[error("erreur de transport distant : {0}")]
    Transport(String),
    #[error("erreur d'entrée/sortie : {0}")]
    Io(#[from] std::io::Error),
    #[error("erreur domaine Trimtab : {0}")]
    Domain(#[from] DomainError),
    #[error("erreur SQLite : {0}")]
    Storage(#[from] StorageError),
}

/// Enregistrement persisté et audité d'une exécution distante (sorties systématiquement redactées).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecRun {
    pub id: String,
    pub project_id: String,
    pub task_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait_id: Option<String>,
    pub target_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    pub command: String,
    pub command_sha256: String,
    #[serde(rename = "become")]
    pub become_root: bool,
    pub classification: ExecClassification,
    pub reason: String,
    pub timeout_secs: u64,
    pub status: ExecRunStatus,
    pub requested_by: String,
    pub requested_by_role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_by_role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rejection_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub stdout_redacted: String,
    pub stderr_redacted: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consumed_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// Commande métier pour soumettre une exécution distante via MCP ou REST.
#[derive(Debug, Clone)]
pub struct ExecRunCmd {
    pub project_id: String,
    pub task_id: String,
    pub target_id: String,
    pub command: String,
    pub cwd: Option<String>,
    pub become_root: bool,
    pub reason: String,
    pub timeout_secs: Option<u64>,
}

/// Filtre de consultation bornée de l'historique audité.
#[derive(Debug, Clone, Default)]
pub struct ExecListFilter {
    pub task_id: Option<String>,
    pub status: Option<ExecRunStatus>,
    pub limit: usize,
}

/// Issue de `ExecEngine::run_command`.
#[derive(Debug, Clone)]
pub enum ExecRunOutcome {
    Executed(ExecRun),
    PendingApproval(ExecRun),
}

impl ExecRunOutcome {
    pub fn run(&self) -> &ExecRun {
        match self {
            Self::Executed(r) | Self::PendingApproval(r) => r,
        }
    }
}

/// Résumé léger d'état exec par projet pour `/healthz` et l'inspection de pack (zéro secret).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecProjectSummary {
    pub project_id: String,
    pub enabled: bool,
    pub targets_count: usize,
    pub become_targets_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecHealthSummary {
    pub enabled_projects: usize,
    pub projects: Vec<ExecProjectSummary>,
}

/// Moteur d'exécution de commandes distantes Zero Trust partageable entre API, MCP et CLI.
#[derive(Clone)]
pub struct ExecEngine {
    db: Database,
    packs: PackStore,
    protocol: ProtocolEngine,
    transport: Arc<dyn ExecTransport>,
}

impl ExecEngine {
    pub fn new(
        db: Database,
        packs: PackStore,
        protocol: ProtocolEngine,
        work_dir: PathBuf,
    ) -> Self {
        Self::with_transport(
            db,
            packs,
            protocol,
            Arc::new(SshExecTransport::new(work_dir)),
        )
    }

    pub fn with_transport(
        db: Database,
        packs: PackStore,
        protocol: ProtocolEngine,
        transport: Arc<dyn ExecTransport>,
    ) -> Self {
        Self {
            db,
            packs,
            protocol,
            transport,
        }
    }

    pub fn transport_kind(&self) -> &'static str {
        self.transport.kind()
    }

    pub fn health_summary(&self) -> ExecHealthSummary {
        let registry = self.packs.snapshot();
        let mut enabled_projects = 0usize;
        let mut projects = Vec::with_capacity(registry.projects.len());
        for pack in registry.projects.values() {
            if pack.exec.enabled {
                enabled_projects = enabled_projects.saturating_add(1);
            }
            let become_targets_count = pack.exec.targets.iter().filter(|t| t.allow_become).count();
            projects.push(ExecProjectSummary {
                project_id: pack.project_id.clone(),
                enabled: pack.exec.enabled,
                targets_count: pack.exec.targets.len(),
                become_targets_count,
            });
        }
        ExecHealthSummary {
            enabled_projects,
            projects,
        }
    }

    /// Soumet une commande distante :
    /// - Refuse si `exec.yaml` est absent/désactivé ou la cible inconnue (fail-closed).
    /// - Vérifie que `task_id` est une tâche active du projet (et détenue par la session pour un `agent`).
    /// - Exécute directement uniquement si `AutoAllowReadOnly`.
    /// - Crée un enregistrement `pending_approval` + une `user_wait` bloquante pour `write` ou `become: true`.
    pub async fn run_command(
        &self,
        actor: &ActorContext,
        cmd: ExecRunCmd,
    ) -> Result<ExecRunOutcome, ExecError> {
        let reason_trimmed = cmd.reason.trim();
        if reason_trimmed.is_empty() {
            return Err(ExecError::InvalidInput(
                "le champ 'reason' (motif opérationnel) est obligatoire".to_string(),
            ));
        }

        let (pack_sha256, spec, target) =
            self.require_enabled_target(&cmd.project_id, &cmd.target_id)?;

        // Vérification stricte de la tâche active et de sa propriété de session.
        let task = self.protocol.get_task(&cmd.project_id, &cmd.task_id)?;
        if task.state == TaskState::Clos {
            return Err(ExecError::TaskNotEligible {
                task_id: task.id,
                reason: "la tâche est déjà close".to_string(),
            });
        }
        if actor.role == ActorRole::Agent {
            if !task.state.is_active() {
                return Err(ExecError::TaskNotEligible {
                    task_id: task.id,
                    reason: format!("état de tâche non actif ({})", task.state.as_str()),
                });
            }
            match (&task.owner_session, &actor.session_id) {
                (Some(owner), Some(caller)) if owner == caller => {}
                (Some(owner), caller) => {
                    return Err(ExecError::TaskNotEligible {
                        task_id: task.id,
                        reason: format!(
                            "tâche détenue par une autre session ('{owner}', appelant : {:?})",
                            caller
                        ),
                    });
                }
                (None, _) => {
                    return Err(ExecError::TaskNotEligible {
                        task_id: task.id,
                        reason: "la tâche doit être revendiquée (claim_task) par la session agent avant exécution".to_string(),
                    });
                }
            }
        }

        let command_trimmed = cmd.command.trim().to_string();
        let effective_cwd = cmd
            .cwd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| target.default_cwd.clone());
        if let Some(ref cwd) = effective_cwd {
            if cwd.chars().any(|c| c.is_control()) {
                return Err(ExecError::InvalidInput(
                    "le répertoire de travail 'cwd' contient des caractères de contrôle interdits"
                        .to_string(),
                ));
            }
        }

        let requested_timeout = cmd.timeout_secs.unwrap_or(spec.default_timeout_secs);
        let timeout_secs = requested_timeout.clamp(1, target.max_timeout_secs);
        let command_sha256 = compute_command_sha256(
            &target.id,
            effective_cwd.as_deref(),
            cmd.become_root,
            &command_trimmed,
        );

        let decision = classify_command(&target, &command_trimmed, cmd.become_root);
        let redacted_reason = redact_secrets(reason_trimmed);

        match decision {
            CommandDecision::Deny { reason } => {
                let classification = if cmd.become_root {
                    ExecClassification::Privileged
                } else {
                    ExecClassification::Write
                };
                let _ = self.record_denied_run(
                    actor,
                    &pack_sha256,
                    &cmd.project_id,
                    &cmd.task_id,
                    &target.id,
                    effective_cwd.as_deref(),
                    &command_trimmed,
                    &command_sha256,
                    cmd.become_root,
                    classification,
                    &redacted_reason,
                    timeout_secs,
                    &reason,
                );
                Err(ExecError::CommandDenied(reason))
            }
            CommandDecision::AutoAllowReadOnly => {
                let run_id = self.insert_running_readonly(
                    actor,
                    &pack_sha256,
                    &cmd.project_id,
                    &cmd.task_id,
                    &target.id,
                    effective_cwd.as_deref(),
                    &command_trimmed,
                    &command_sha256,
                    &redacted_reason,
                    timeout_secs,
                )?;
                let finished = self
                    .execute_and_finalize(
                        actor,
                        &pack_sha256,
                        &cmd.project_id,
                        &run_id,
                        &target,
                        &command_trimmed,
                        effective_cwd,
                        false,
                        timeout_secs,
                        spec.max_output_bytes,
                    )
                    .await?;
                Ok(ExecRunOutcome::Executed(finished))
            }
            CommandDecision::RequireHumanApproval {
                classification,
                reason: policy_reason,
            } => {
                let run = self.create_pending_approval_with_wait(
                    actor,
                    &pack_sha256,
                    &cmd.project_id,
                    &cmd.task_id,
                    &target.id,
                    effective_cwd.as_deref(),
                    &command_trimmed,
                    &command_sha256,
                    cmd.become_root,
                    classification,
                    &redacted_reason,
                    &policy_reason,
                    timeout_secs,
                    spec.approval_ttl_secs,
                )?;
                Ok(ExecRunOutcome::PendingApproval(run))
            }
        }
    }

    /// Approuve une demande `pending_approval` (rôle `human` strictement vérifié côté serveur),
    /// contrôle `command_sha256`, TTL et usage unique (`consumed_at IS NULL`), résout l'attente liée
    /// et exécute la commande sur la cible distante.
    pub async fn approve_run(
        &self,
        actor: &ActorContext,
        project_id: &str,
        run_id: &str,
        approval_note: Option<&str>,
        skip_wait_resolve: bool,
    ) -> Result<ExecRun, ExecError> {
        if actor.role != ActorRole::Human || !actor.role.can_resolve_wait(true) {
            return Err(ExecError::ForbiddenRole {
                action: "approve_exec",
                role: actor.role,
            });
        }

        let (pack_sha256, spec, run) = self.claim_approval_atomically(actor, project_id, run_id)?;

        // Résout la `user_wait` bloquante associée si elle est encore ouverte.
        if !skip_wait_resolve {
            if let Some(ref wait_id) = run.wait_id {
                let note = approval_note
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        format!(
                            "Exécution {} approuvée par {} (sha256:{})",
                            run.id,
                            actor.actor,
                            run.command_sha256.get(..12).unwrap_or(&run.command_sha256)
                        )
                    });
                match self.protocol.resolve_wait(
                    actor,
                    ResolveWaitCmd {
                        project_id: project_id.to_string(),
                        wait_id: wait_id.clone(),
                        resolution_note: note,
                        satisfies_gate_id: None,
                    },
                ) {
                    Ok(_) | Err(DomainError::WaitAlreadyClosed { .. }) => {}
                    Err(err) => return Err(ExecError::Domain(err)),
                }
            }
        }

        let target =
            spec.find_target(&run.target_id)
                .cloned()
                .ok_or_else(|| ExecError::TargetNotFound {
                    project_id: project_id.to_string(),
                    target_id: run.target_id.clone(),
                })?;

        self.execute_and_finalize(
            actor,
            &pack_sha256,
            project_id,
            &run.id,
            &target,
            &run.command,
            run.cwd.clone(),
            run.become_root,
            run.timeout_secs,
            spec.max_output_bytes,
        )
        .await
    }

    /// Refuse une demande `pending_approval` (rôle `human` strictement requis) et annule sa `user_wait`.
    pub fn reject_run(
        &self,
        actor: &ActorContext,
        project_id: &str,
        run_id: &str,
        reason: Option<&str>,
    ) -> Result<ExecRun, ExecError> {
        if actor.role != ActorRole::Human || !actor.role.can_resolve_wait(true) {
            return Err(ExecError::ForbiddenRole {
                action: "reject_exec",
                role: actor.role,
            });
        }

        let pack = self
            .packs
            .get(project_id)
            .ok_or_else(|| ExecError::ProjectNotFound(project_id.to_string()))?;
        let clean_reason = redact_secrets(
            reason
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Refusé par validation humaine"),
        );

        let updated = self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;

            let current = fetch_exec_run_tx(&tx, project_id, run_id)?.ok_or_else(|| {
                ExecError::RunNotFound {
                    project_id: project_id.to_string(),
                    run_id: run_id.to_string(),
                }
            })?;

            if current.status != ExecRunStatus::PendingApproval || current.consumed_at.is_some() {
                return Err(ExecError::AlreadyConsumed {
                    run_id: current.id,
                    status: current.status,
                });
            }

            let changed = tx
                .execute(
                    "UPDATE exec_runs
                     SET status = 'rejected',
                         rejection_reason = ?1,
                         consumed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
                         finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                     WHERE project_id = ?2 AND id = ?3 AND status = 'pending_approval' AND consumed_at IS NULL",
                    params![clean_reason, project_id, run_id],
                )
                .map_err(StorageError::from)?;
            if changed != 1 {
                return Err(ExecError::AlreadyConsumed {
                    run_id: run_id.to_string(),
                    status: current.status,
                });
            }

            let details = json!({
                "target_id": current.target_id,
                "become": current.become_root,
                "command_sha256": current.command_sha256,
                "rejection_reason": clean_reason,
            })
            .to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id,
                    entity_type: "system",
                    entity_id: run_id,
                    action: "exec_rejected",
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: &details,
                },
            )?;

            let refreshed = fetch_exec_run_tx(&tx, project_id, run_id)?.ok_or_else(|| {
                ExecError::RunNotFound {
                    project_id: project_id.to_string(),
                    run_id: run_id.to_string(),
                }
            })?;
            tx.commit().map_err(StorageError::from)?;
            Ok(refreshed)
        })?;

        if let Some(ref wait_id) = updated.wait_id {
            let _ = self
                .protocol
                .cancel_wait(actor, project_id, wait_id, &clean_reason);
        }

        Ok(updated)
    }

    pub fn get_run(&self, project_id: &str, run_id: &str) -> Result<ExecRun, ExecError> {
        if self.packs.get(project_id).is_none() {
            return Err(ExecError::ProjectNotFound(project_id.to_string()));
        }
        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Deferred)
                .map_err(StorageError::from)?;
            let run = fetch_exec_run_tx(&tx, project_id, run_id)?.ok_or_else(|| {
                ExecError::RunNotFound {
                    project_id: project_id.to_string(),
                    run_id: run_id.to_string(),
                }
            })?;
            Ok(run)
        })
    }

    pub fn list_runs(
        &self,
        project_id: &str,
        filter: ExecListFilter,
    ) -> Result<Vec<ExecRun>, ExecError> {
        if self.packs.get(project_id).is_none() {
            return Err(ExecError::ProjectNotFound(project_id.to_string()));
        }
        let limit = clamp_limit(if filter.limit == 0 { 50 } else { filter.limit });
        let status_slug = filter.status.map(ExecRunStatus::as_str);

        self.db.with_conn(|conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT id, project_id, task_id, wait_id, target_id, cwd, command, command_sha256,
                            become, classification, reason, timeout_secs, status, requested_by,
                            requested_by_role, approved_by, approved_by_role, rejection_reason,
                            exit_code, stdout_redacted, stderr_redacted, duration_ms, created_at,
                            approved_at, consumed_at, finished_at, expires_at
                     FROM exec_runs
                     WHERE project_id = ?1
                       AND (?2 IS NULL OR task_id = ?2)
                       AND (?3 IS NULL OR status = ?3)
                     ORDER BY created_at DESC, id DESC
                     LIMIT ?4",
                )
                .map_err(StorageError::from)?;

            let rows = stmt
                .query_map(params![project_id, filter.task_id, status_slug, limit], map_exec_run_row)
                .map_err(StorageError::from)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(StorageError::from)?);
            }
            Ok(out)
        })
    }

    /// Recherche une exécution `pending_approval` liée à une `user_wait` donnée.
    pub fn find_pending_by_wait_id(
        &self,
        project_id: &str,
        wait_id: &str,
    ) -> Result<Option<ExecRun>, ExecError> {
        self.db.with_conn(|conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT id, project_id, task_id, wait_id, target_id, cwd, command, command_sha256,
                            become, classification, reason, timeout_secs, status, requested_by,
                            requested_by_role, approved_by, approved_by_role, rejection_reason,
                            exit_code, stdout_redacted, stderr_redacted, duration_ms, created_at,
                            approved_at, consumed_at, finished_at, expires_at
                     FROM exec_runs
                     WHERE project_id = ?1 AND wait_id = ?2 AND status = 'pending_approval' AND consumed_at IS NULL
                     LIMIT 1",
                )
                .map_err(StorageError::from)?;
            stmt.query_row(params![project_id, wait_id], map_exec_run_row)
                .optional()
                .map_err(StorageError::from)
                .map_err(ExecError::from)
        })
    }

    fn require_enabled_target(
        &self,
        project_id: &str,
        target_id: &str,
    ) -> Result<(String, ExecSpec, ExecTargetDef), ExecError> {
        let pack = self
            .packs
            .get(project_id)
            .ok_or_else(|| ExecError::ProjectNotFound(project_id.to_string()))?;
        if !pack.exec.enabled {
            return Err(ExecError::Disabled(project_id.to_string()));
        }
        let target =
            pack.exec
                .find_target(target_id)
                .cloned()
                .ok_or_else(|| ExecError::TargetNotFound {
                    project_id: project_id.to_string(),
                    target_id: target_id.to_string(),
                })?;
        Ok((pack.sha256.clone(), pack.exec.clone(), target))
    }

    #[allow(clippy::too_many_arguments)]
    fn record_denied_run(
        &self,
        actor: &ActorContext,
        pack_sha256: &str,
        project_id: &str,
        task_id: &str,
        target_id: &str,
        cwd: Option<&str>,
        command: &str,
        command_sha256: &str,
        become_root: bool,
        classification: ExecClassification,
        reason: &str,
        timeout_secs: u64,
        deny_reason: &str,
    ) -> Result<String, ExecError> {
        let redacted_cmd = redact_secrets(command);
        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            let run_id = next_scoped_id(&tx, "exec_runs", project_id, "EX")?;
            tx.execute(
                "INSERT INTO exec_runs
                    (id, project_id, task_id, wait_id, target_id, cwd, command, command_sha256,
                     become, classification, reason, timeout_secs, status, requested_by,
                     requested_by_role, rejection_reason, consumed_at, finished_at)
                 VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'denied', ?12, ?13, ?14,
                         strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
                params![
                    run_id,
                    project_id,
                    task_id,
                    target_id,
                    cwd,
                    redacted_cmd,
                    command_sha256,
                    i64::from(become_root),
                    classification.as_str(),
                    reason,
                    i64::try_from(timeout_secs).unwrap_or(60),
                    actor.actor,
                    actor.role.as_str(),
                    deny_reason,
                ],
            )
            .map_err(StorageError::from)?;

            let details = json!({
                "target_id": target_id,
                "task_id": task_id,
                "become": become_root,
                "classification": classification.as_str(),
                "command_sha256": command_sha256,
                "deny_reason": deny_reason,
            })
            .to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id,
                    entity_type: "system",
                    entity_id: &run_id,
                    action: "exec_denied",
                    actor,
                    pack_sha256: Some(pack_sha256),
                    details_json: &details,
                },
            )?;

            tx.commit().map_err(StorageError::from)?;
            Ok(run_id)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_running_readonly(
        &self,
        actor: &ActorContext,
        pack_sha256: &str,
        project_id: &str,
        task_id: &str,
        target_id: &str,
        cwd: Option<&str>,
        command: &str,
        command_sha256: &str,
        reason: &str,
        timeout_secs: u64,
    ) -> Result<String, ExecError> {
        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            let run_id = next_scoped_id(&tx, "exec_runs", project_id, "EX")?;
            tx.execute(
                "INSERT INTO exec_runs
                    (id, project_id, task_id, wait_id, target_id, cwd, command, command_sha256,
                     become, classification, reason, timeout_secs, status, requested_by,
                     requested_by_role, consumed_at)
                 VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6, ?7, 0, 'read_only', ?8, ?9, 'running', ?10, ?11,
                         strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
                params![
                    run_id,
                    project_id,
                    task_id,
                    target_id,
                    cwd,
                    command,
                    command_sha256,
                    reason,
                    i64::try_from(timeout_secs).unwrap_or(60),
                    actor.actor,
                    actor.role.as_str(),
                ],
            )
            .map_err(StorageError::from)?;

            let details = json!({
                "target_id": target_id,
                "task_id": task_id,
                "classification": "read_only",
                "become": false,
                "command_sha256": command_sha256,
            })
            .to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id,
                    entity_type: "system",
                    entity_id: &run_id,
                    action: "exec_started_readonly",
                    actor,
                    pack_sha256: Some(pack_sha256),
                    details_json: &details,
                },
            )?;
            tx.commit().map_err(StorageError::from)?;
            Ok(run_id)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn create_pending_approval_with_wait(
        &self,
        actor: &ActorContext,
        pack_sha256: &str,
        project_id: &str,
        task_id: &str,
        target_id: &str,
        cwd: Option<&str>,
        command: &str,
        command_sha256: &str,
        become_root: bool,
        classification: ExecClassification,
        reason: &str,
        policy_reason: &str,
        timeout_secs: u64,
        approval_ttl_secs: u64,
    ) -> Result<ExecRun, ExecError> {
        let ttl_modifier = format!("+{approval_ttl_secs} seconds");
        let (run_id, expires_at) = self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            let run_id = next_scoped_id(&tx, "exec_runs", project_id, "EX")?;
            let expires_at: String = tx
                .query_row(
                    "SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?1)",
                    [&ttl_modifier],
                    |r| r.get(0),
                )
                .map_err(StorageError::from)?;
            Ok::<(String, String), ExecError>((run_id, expires_at))
        })?;

        let short_sha = command_sha256.get(..12).unwrap_or(command_sha256);
        let become_banner = if become_root { "[BECOME / SUDO] " } else { "" };
        let prompt = format!(
            "{become_banner}Approbation requise ({run_id}) sur la cible '{target_id}' (become={become_root}, sha256={short_sha}) : `{command}` — Motif : {reason}"
        );
        let options_json = json!({
            "type": "exec_approval",
            "run_id": run_id,
            "target_id": target_id,
            "cwd": cwd,
            "command": command,
            "become": become_root,
            "classification": classification.as_str(),
            "reason": reason,
            "policy_reason": policy_reason,
            "command_sha256": command_sha256,
            "expires_at": expires_at,
        })
        .to_string();

        let wait = self.protocol.open_wait(
            actor,
            OpenWaitCmd {
                project_id: project_id.to_string(),
                task_id: Some(task_id.to_string()),
                kind: WaitKind::Validation,
                blocking: true,
                prompt,
                options_json: Some(options_json),
            },
        )?;

        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            tx.execute(
                "INSERT INTO exec_runs
                    (id, project_id, task_id, wait_id, target_id, cwd, command, command_sha256,
                     become, classification, reason, timeout_secs, status, requested_by,
                     requested_by_role, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'pending_approval', ?13, ?14, ?15)",
                params![
                    run_id,
                    project_id,
                    task_id,
                    wait.id,
                    target_id,
                    cwd,
                    command,
                    command_sha256,
                    i64::from(become_root),
                    classification.as_str(),
                    reason,
                    i64::try_from(timeout_secs).unwrap_or(60),
                    actor.actor,
                    actor.role.as_str(),
                    expires_at,
                ],
            )
            .map_err(StorageError::from)?;

            let details = json!({
                "wait_id": wait.id,
                "target_id": target_id,
                "task_id": task_id,
                "become": become_root,
                "classification": classification.as_str(),
                "command_sha256": command_sha256,
                "expires_at": expires_at,
            })
            .to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id,
                    entity_type: "system",
                    entity_id: &run_id,
                    action: "exec_pending_approval",
                    actor,
                    pack_sha256: Some(pack_sha256),
                    details_json: &details,
                },
            )?;

            let created = fetch_exec_run_tx(&tx, project_id, &run_id)?.ok_or_else(|| {
                ExecError::RunNotFound {
                    project_id: project_id.to_string(),
                    run_id: run_id.clone(),
                }
            })?;
            tx.commit().map_err(StorageError::from)?;
            Ok(created)
        })
    }

    fn claim_approval_atomically(
        &self,
        actor: &ActorContext,
        project_id: &str,
        run_id: &str,
    ) -> Result<(String, ExecSpec, ExecRun), ExecError> {
        let pack = self
            .packs
            .get(project_id)
            .ok_or_else(|| ExecError::ProjectNotFound(project_id.to_string()))?;
        if !pack.exec.enabled {
            return Err(ExecError::Disabled(project_id.to_string()));
        }

        let mut expired_wait_to_cancel: Option<(String, String)> = None;

        let claimed = self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;

            let current = fetch_exec_run_tx(&tx, project_id, run_id)?.ok_or_else(|| {
                ExecError::RunNotFound {
                    project_id: project_id.to_string(),
                    run_id: run_id.to_string(),
                }
            })?;

            // 1. Usage unique strict (`consumed_at IS NULL` + `status == pending_approval`).
            if current.status != ExecRunStatus::PendingApproval || current.consumed_at.is_some() {
                return Err(ExecError::AlreadyConsumed {
                    run_id: current.id,
                    status: current.status,
                });
            }

            // 2. Vérification cryptographique d'intégrité (`command_sha256`).
            let recomputed = compute_command_sha256(
                &current.target_id,
                current.cwd.as_deref(),
                current.become_root,
                &current.command,
            );
            if recomputed != current.command_sha256 {
                tx.execute(
                    "UPDATE exec_runs
                     SET status = 'denied',
                         rejection_reason = 'intégrité command_sha256 invalide',
                         consumed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
                         finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                     WHERE project_id = ?1 AND id = ?2",
                    params![project_id, run_id],
                )
                .map_err(StorageError::from)?;
                tx.commit().map_err(StorageError::from)?;
                return Err(ExecError::IntegrityMismatch {
                    run_id: current.id,
                });
            }

            // 3. Vérification TTL d'expiration.
            if let Some(ref expires_at) = current.expires_at {
                let now_iso: String = tx
                    .query_row("SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now')", [], |r| {
                        r.get(0)
                    })
                    .map_err(StorageError::from)?;
                if now_iso > *expires_at {
                    tx.execute(
                        "UPDATE exec_runs
                         SET status = 'expired',
                             rejection_reason = 'TTL d''approbation expiré',
                             consumed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
                             finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                         WHERE project_id = ?1 AND id = ?2 AND status = 'pending_approval'",
                        params![project_id, run_id],
                    )
                    .map_err(StorageError::from)?;
                    insert_audit(
                        &tx,
                        &AuditEntry {
                            project_id,
                            entity_type: "system",
                            entity_id: run_id,
                            action: "exec_expired",
                            actor,
                            pack_sha256: Some(&pack.sha256),
                            details_json: &json!({ "expires_at": expires_at }).to_string(),
                        },
                    )?;
                    tx.commit().map_err(StorageError::from)?;
                    if let Some(ref wid) = current.wait_id {
                        expired_wait_to_cancel = Some((wid.clone(), expires_at.clone()));
                    }
                    return Err(ExecError::ApprovalExpired {
                        run_id: current.id,
                        expires_at: expires_at.clone(),
                    });
                }
            }

            // 4. Re-vérifie que la cible autorise toujours `become` si requis.
            let target = pack
                .exec
                .find_target(&current.target_id)
                .ok_or_else(|| ExecError::TargetNotFound {
                    project_id: project_id.to_string(),
                    target_id: current.target_id.clone(),
                })?;
            if current.become_root && !target.allow_become {
                return Err(ExecError::CommandDenied(format!(
                    "allow_become désactivé sur la cible '{}'",
                    target.id
                )));
            }
            // Re-vérifie `denied_patterns` à l'approbation en cas de rechargement de `exec.yaml`.
            if let Some(matched) = target
                .denied_patterns
                .iter()
                .find(|pat| crate::exec::policy::matches_denied_pattern(pat, &current.command))
            {
                return Err(ExecError::CommandDenied(format!(
                    "commande désormais interdite par denied_patterns ('{matched}')"
                )));
            }

            // 5. Consomme atomiquement le jeton d'approbation (`consumed_at IS NULL`).
            let changed = tx
                .execute(
                    "UPDATE exec_runs
                     SET status = 'running',
                         approved_by = ?1,
                         approved_by_role = 'human',
                         approved_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
                         consumed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                     WHERE project_id = ?2 AND id = ?3 AND status = 'pending_approval' AND consumed_at IS NULL",
                    params![actor.actor, project_id, run_id],
                )
                .map_err(StorageError::from)?;
            if changed != 1 {
                return Err(ExecError::AlreadyConsumed {
                    run_id: run_id.to_string(),
                    status: current.status,
                });
            }

            let details = json!({
                "target_id": current.target_id,
                "task_id": current.task_id,
                "become": current.become_root,
                "classification": current.classification.as_str(),
                "command_sha256": current.command_sha256,
                "approved_by": actor.actor,
            })
            .to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id,
                    entity_type: "system",
                    entity_id: run_id,
                    action: "exec_approved",
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: &details,
                },
            )?;

            let refreshed = fetch_exec_run_tx(&tx, project_id, run_id)?.ok_or_else(|| {
                ExecError::RunNotFound {
                    project_id: project_id.to_string(),
                    run_id: run_id.to_string(),
                }
            })?;
            tx.commit().map_err(StorageError::from)?;
            Ok(refreshed)
        });

        if let Some((wid, exp)) = expired_wait_to_cancel {
            let _ = self.protocol.cancel_wait(
                actor,
                project_id,
                &wid,
                &format!("Approbation d'exécution expirée (TTL : {exp})"),
            );
        }

        let run = claimed?;
        Ok((pack.sha256.clone(), pack.exec.clone(), run))
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_and_finalize(
        &self,
        actor: &ActorContext,
        pack_sha256: &str,
        project_id: &str,
        run_id: &str,
        target: &ExecTargetDef,
        command: &str,
        cwd: Option<String>,
        become_root: bool,
        timeout_secs: u64,
        max_output_bytes: usize,
    ) -> Result<ExecRun, ExecError> {
        let req = TransportRequest {
            target: target.clone(),
            command: command.to_string(),
            cwd,
            become_root,
            timeout: Duration::from_secs(timeout_secs),
            max_output_bytes,
        };

        let (final_status, exit_code, stdout_redacted, stderr_redacted, duration_ms) =
            match self.transport.execute(&req).await {
                Ok(out) => {
                    let st = if !out.timed_out && out.exit_code == 0 {
                        ExecRunStatus::Succeeded
                    } else {
                        ExecRunStatus::Failed
                    };
                    (
                        st,
                        Some(out.exit_code),
                        redact_and_truncate(&out.stdout, max_output_bytes),
                        redact_and_truncate(&out.stderr, max_output_bytes),
                        out.duration_ms,
                    )
                }
                Err(err) => (
                    ExecRunStatus::Failed,
                    Some(-1),
                    String::new(),
                    redact_and_truncate(&err.to_string(), max_output_bytes),
                    0,
                ),
            };

        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            tx.execute(
                "UPDATE exec_runs
                 SET status = ?1,
                     exit_code = ?2,
                     stdout_redacted = ?3,
                     stderr_redacted = ?4,
                     duration_ms = ?5,
                     finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE project_id = ?6 AND id = ?7",
                params![
                    final_status.as_str(),
                    exit_code.map(i64::from),
                    stdout_redacted,
                    stderr_redacted,
                    i64::try_from(duration_ms).unwrap_or(i64::MAX),
                    project_id,
                    run_id,
                ],
            )
            .map_err(StorageError::from)?;

            let details = json!({
                "target_id": target.id,
                "become": become_root,
                "status": final_status.as_str(),
                "exit_code": exit_code,
                "duration_ms": duration_ms,
                "transport": self.transport.kind(),
            })
            .to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id,
                    entity_type: "system",
                    entity_id: run_id,
                    action: "exec_finished",
                    actor,
                    pack_sha256: Some(pack_sha256),
                    details_json: &details,
                },
            )?;

            let refreshed = fetch_exec_run_tx(&tx, project_id, run_id)?.ok_or_else(|| {
                ExecError::RunNotFound {
                    project_id: project_id.to_string(),
                    run_id: run_id.to_string(),
                }
            })?;
            tx.commit().map_err(StorageError::from)?;
            Ok(refreshed)
        })
    }
}

fn fetch_exec_run_tx(
    tx: &rusqlite::Transaction<'_>,
    project_id: &str,
    run_id: &str,
) -> Result<Option<ExecRun>, StorageError> {
    let mut stmt = tx.prepare_cached(
        "SELECT id, project_id, task_id, wait_id, target_id, cwd, command, command_sha256,
                become, classification, reason, timeout_secs, status, requested_by,
                requested_by_role, approved_by, approved_by_role, rejection_reason,
                exit_code, stdout_redacted, stderr_redacted, duration_ms, created_at,
                approved_at, consumed_at, finished_at, expires_at
         FROM exec_runs
         WHERE project_id = ?1 AND id = ?2
         LIMIT 1",
    )?;
    stmt.query_row(params![project_id, run_id], map_exec_run_row)
        .optional()
        .map_err(StorageError::from)
}

fn map_exec_run_row(row: &Row<'_>) -> rusqlite::Result<ExecRun> {
    let become_raw: i64 = row.get(8)?;
    let class_raw: String = row.get(9)?;
    let timeout_raw: i64 = row.get(11)?;
    let status_raw: String = row.get(12)?;
    let exit_raw: Option<i64> = row.get(18)?;
    let dur_raw: Option<i64> = row.get(21)?;

    let classification = ExecClassification::from_str_slug(&class_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            9,
            rusqlite::types::Type::Text,
            format!("classification exec inconnue : {class_raw}").into(),
        )
    })?;
    let status = ExecRunStatus::from_str_slug(&status_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            12,
            rusqlite::types::Type::Text,
            format!("statut exec inconnu : {status_raw}").into(),
        )
    })?;

    Ok(ExecRun {
        id: row.get(0)?,
        project_id: row.get(1)?,
        task_id: row.get(2)?,
        wait_id: row.get(3)?,
        target_id: row.get(4)?,
        cwd: row.get(5)?,
        command: row.get(6)?,
        command_sha256: row.get(7)?,
        become_root: become_raw == 1,
        classification,
        reason: row.get(10)?,
        timeout_secs: u64::try_from(timeout_raw.max(1)).unwrap_or(60),
        status,
        requested_by: row.get(13)?,
        requested_by_role: row.get(14)?,
        approved_by: row.get(15)?,
        approved_by_role: row.get(16)?,
        rejection_reason: row.get(17)?,
        exit_code: exit_raw.and_then(|v| i32::try_from(v).ok()),
        stdout_redacted: row.get(19)?,
        stderr_redacted: row.get(20)?,
        duration_ms: dur_raw.and_then(|v| u64::try_from(v).ok()),
        created_at: row.get(22)?,
        approved_at: row.get(23)?,
        consumed_at: row.get(24)?,
        finished_at: row.get(25)?,
        expires_at: row.get(26)?,
    })
}
