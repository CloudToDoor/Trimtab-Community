//! Jobs de réindexation en tâche de fond (V1.9.0).
//!
//! - `graph_reindex` répond tout de suite avec un `job_id` ; le travail tourne dans une tâche
//!   tokio, l'analyse AST dans `spawn_blocking`, les écritures SQLite en lots courts.
//! - Un seul job actif par projet, un seul job en cours sur l'instance (les autres attendent en
//!   file), dépôts traités en parallèle borné (`parallel_repos`).
//! - Pause, reprise et annulation aux points de contrôle (entre deux lots de fichiers, entre deux
//!   appels au moteur d'embeddings) ; délai par dépôt, pauses exclues.
//! - Avancement diffusé en direct sur le flux SSE (`codegraph_reindex_progress`, au plus deux
//!   fois par seconde et à chaque changement de phase), historique borné en base, métriques
//!   Prometheus.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::codegraph::memory::{EmbedOptions, MemoryEngine, MemoryError};
use crate::codegraph::reindex_settings::{window_key_at, ReembedPolicy, ReindexSettings};
use crate::codegraph::store::{CodeGraphEngine, IndexOptions, ReindexRepoCmd, ReindexRequest};
use crate::codegraph::{BatchReindexReport, CodeGraphError, ReindexReport, RepoReindexError};
use crate::domain::ActorContext;
use crate::inference::{EmbeddingClient, EmbeddingProvider};
use crate::pack::PackStore;
use crate::security::ActorRole;
use crate::storage::{Database, StorageError};

pub use crate::codegraph::reindex_settings::path_is_ignored;

/// Jobs conservés en historique par projet.
const HISTORY_PER_PROJECT: i64 = 200;
/// Intervalle minimal entre deux événements d'avancement d'un même job.
const EMIT_INTERVAL: Duration = Duration::from_millis(500);
/// Pas de la planification.
const SCHEDULER_TICK: Duration = Duration::from_secs(60);
/// Raison d'interruption d'une annulation demandée.
const CANCEL_REASON: &str = "annulé à la demande";

/// Origine d'un job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobTrigger {
    Human,
    Agent,
    Schedule,
    ModelChange,
}

impl JobTrigger {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
            Self::Schedule => "schedule",
            Self::ModelChange => "model_change",
        }
    }

    /// Déclencheur d'une demande humaine ou d'agent selon le rôle vérifié.
    pub fn from_actor(actor: &ActorContext) -> Self {
        if actor.role == ActorRole::Human {
            Self::Human
        } else {
            Self::Agent
        }
    }
}

/// État d'un job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Running,
    Paused,
    Succeeded,
    Partial,
    Failed,
    Cancelled,
    Interrupted,
}

impl JobStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Succeeded => "succeeded",
            Self::Partial => "partial",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Interrupted => "interrupted",
        }
    }

    pub const fn is_active(self) -> bool {
        matches!(self, Self::Queued | Self::Running | Self::Paused)
    }
}

/// Phase d'un dépôt dans un job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReindexPhase {
    Pending,
    Clone,
    Parse,
    Embeddings,
    Switch,
    Done,
    Skipped,
    Failed,
    Cancelled,
}

impl ReindexPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Clone => "clone",
            Self::Parse => "parse",
            Self::Embeddings => "embeddings",
            Self::Switch => "switch",
            Self::Done => "done",
            Self::Skipped => "skipped",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Done | Self::Skipped | Self::Failed | Self::Cancelled
        )
    }
}

/// Avancement d'un dépôt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoProgressSnapshot {
    pub repo_id: String,
    pub phase: ReindexPhase,
    pub files_done: usize,
    pub files_total: usize,
    pub symbols_done: usize,
    pub symbols_total: usize,
    pub ratio: f64,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub duration_ms: Option<u64>,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<ReindexReport>,
}

/// Vue complète d'un job (API, MCP, SSE, historique).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReindexJobSnapshot {
    pub job_id: String,
    pub project_id: String,
    pub scope: String,
    pub repo_ids: Vec<String>,
    pub trigger: JobTrigger,
    pub actor: String,
    pub status: JobStatus,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub duration_ms: Option<u64>,
    pub progress_ratio: f64,
    pub files_done: usize,
    pub files_total: usize,
    pub eta_seconds: Option<u64>,
    pub errors: Vec<String>,
    pub repos: Vec<RepoProgressSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<BatchReindexReport>,
}

impl ReindexJobSnapshot {
    /// Version allégée pour les listes (sans rapports détaillés).
    pub fn compact(mut self) -> Self {
        self.result = None;
        for r in &mut self.repos {
            r.report = None;
        }
        self
    }
}

/// Rappel de diffusion : `(projet, action, job_id, données)`.
pub type ReindexEmitter = Arc<dyn Fn(&str, &'static str, &str, Value) + Send + Sync>;

struct RepoState {
    repo_id: String,
    phase: ReindexPhase,
    files_done: usize,
    files_total: usize,
    symbols_done: usize,
    symbols_total: usize,
    started: Option<(Instant, jiff::Timestamp)>,
    finished: Option<jiff::Timestamp>,
    duration_ms: Option<u64>,
    error: Option<String>,
    report: Option<ReindexReport>,
}

impl RepoState {
    fn new(repo_id: String) -> Self {
        Self {
            repo_id,
            phase: ReindexPhase::Pending,
            files_done: 0,
            files_total: 0,
            symbols_done: 0,
            symbols_total: 0,
            started: None,
            finished: None,
            duration_ms: None,
            error: None,
            report: None,
        }
    }

    fn ratio(&self) -> f64 {
        let frac = |done: usize, total: usize| {
            if total == 0 {
                1.0
            } else {
                (to_f64(done) / to_f64(total)).clamp(0.0, 1.0)
            }
        };
        match self.phase {
            ReindexPhase::Pending => 0.0,
            ReindexPhase::Clone => 0.03,
            ReindexPhase::Parse => 0.05 + 0.6 * frac(self.files_done, self.files_total),
            ReindexPhase::Embeddings => 0.65 + 0.32 * frac(self.symbols_done, self.symbols_total),
            ReindexPhase::Switch => 0.98,
            ReindexPhase::Done
            | ReindexPhase::Skipped
            | ReindexPhase::Failed
            | ReindexPhase::Cancelled => 1.0,
        }
    }

    fn snapshot(&self) -> RepoProgressSnapshot {
        RepoProgressSnapshot {
            repo_id: self.repo_id.clone(),
            phase: self.phase,
            files_done: self.files_done,
            files_total: self.files_total,
            symbols_done: self.symbols_done,
            symbols_total: self.symbols_total,
            ratio: round3(self.ratio()),
            started_at: self.started.map(|(_, ts)| ts.to_string()),
            finished_at: self.finished.map(|ts| ts.to_string()),
            duration_ms: self.duration_ms.or_else(|| {
                self.started
                    .map(|(i, _)| u64::try_from(i.elapsed().as_millis()).unwrap_or(u64::MAX))
            }),
            error: self.error.clone(),
            report: self.report.clone(),
        }
    }
}

struct JobState {
    status: JobStatus,
    started: Option<(Instant, jiff::Timestamp)>,
    finished: Option<jiff::Timestamp>,
    paused_total: Duration,
    paused_since: Option<Instant>,
    repos: Vec<RepoState>,
    errors: Vec<String>,
    result: Option<BatchReindexReport>,
}

#[derive(Default)]
struct ControlFlags {
    paused: bool,
    cancelled: bool,
}

/// État partagé d'un job entre la tâche orchestratrice, les fils d'analyse et l'API.
pub struct JobShared {
    id: String,
    project_id: String,
    scope: &'static str,
    trigger: JobTrigger,
    actor: String,
    created: jiff::Timestamp,
    state: Mutex<JobState>,
    control: Mutex<ControlFlags>,
    cv: Condvar,
    notify: tokio::sync::Notify,
    emitter: Option<ReindexEmitter>,
    last_emit: Mutex<Option<Instant>>,
}

impl JobShared {
    fn snapshot(&self) -> ReindexJobSnapshot {
        let created_at = self.created.to_string();
        let Ok(st) = self.state.lock() else {
            return ReindexJobSnapshot {
                job_id: self.id.clone(),
                project_id: self.project_id.clone(),
                scope: self.scope.to_string(),
                repo_ids: Vec::new(),
                trigger: self.trigger,
                actor: self.actor.clone(),
                status: JobStatus::Failed,
                created_at,
                started_at: None,
                finished_at: None,
                duration_ms: None,
                progress_ratio: 0.0,
                files_done: 0,
                files_total: 0,
                eta_seconds: None,
                errors: vec!["état interne illisible".to_string()],
                repos: Vec::new(),
                result: None,
            };
        };
        let repos: Vec<RepoProgressSnapshot> = st.repos.iter().map(RepoState::snapshot).collect();
        let ratio = if st.repos.is_empty() {
            0.0
        } else {
            st.repos.iter().map(RepoState::ratio).sum::<f64>() / to_f64(st.repos.len())
        };
        let active_elapsed = st.started.map(|(i, _)| {
            let mut paused = st.paused_total;
            if let Some(since) = st.paused_since {
                paused += since.elapsed();
            }
            i.elapsed().saturating_sub(paused)
        });
        let eta_seconds = match (st.status, active_elapsed) {
            // Une ETA calculée sur le seul clonage ou sur moins d'une seconde ne veut rien dire.
            (JobStatus::Running, Some(el)) if (0.05..1.0).contains(&ratio) && el.as_secs() >= 1 => {
                let remaining = el.as_secs_f64() * (1.0 - ratio) / ratio;
                Some(f64_to_u64(remaining))
            }
            _ => None,
        };
        let duration_ms = st
            .started
            .map(|(i, _)| u64::try_from(i.elapsed().as_millis()).unwrap_or(u64::MAX));
        ReindexJobSnapshot {
            job_id: self.id.clone(),
            project_id: self.project_id.clone(),
            scope: self.scope.to_string(),
            repo_ids: st.repos.iter().map(|r| r.repo_id.clone()).collect(),
            trigger: self.trigger,
            actor: self.actor.clone(),
            status: st.status,
            created_at,
            started_at: st.started.map(|(_, ts)| ts.to_string()),
            finished_at: st.finished.map(|ts| ts.to_string()),
            duration_ms: if st.finished.is_some() {
                st.started.zip(st.finished).map(|((_, a), b)| span_ms(a, b))
            } else {
                duration_ms
            },
            progress_ratio: round3(ratio),
            files_done: st.repos.iter().map(|r| r.files_done).sum(),
            files_total: st.repos.iter().map(|r| r.files_total).sum(),
            eta_seconds,
            errors: st.errors.clone(),
            repos,
            result: st.result.clone(),
        }
    }

    fn emit(&self, force: bool) {
        let Some(emitter) = &self.emitter else {
            return;
        };
        if let Ok(mut last) = self.last_emit.lock() {
            if !force && last.is_some_and(|t| t.elapsed() < EMIT_INTERVAL) {
                return;
            }
            *last = Some(Instant::now());
        }
        let snap = self.snapshot().compact();
        if let Ok(data) = serde_json::to_value(&snap) {
            emitter(
                &self.project_id,
                "codegraph_reindex_progress",
                &self.id,
                data,
            );
        }
    }

    fn with_state<T>(&self, f: impl FnOnce(&mut JobState) -> T) -> Option<T> {
        self.state.lock().ok().map(|mut st| f(&mut st))
    }

    fn flags(&self) -> (bool, bool) {
        self.control
            .lock()
            .map(|c| (c.paused, c.cancelled))
            .unwrap_or((false, true))
    }

    fn set_paused(&self, paused: bool) {
        if let Ok(mut c) = self.control.lock() {
            c.paused = paused;
        }
        self.with_state(|st| {
            if !st.status.is_active() {
                return;
            }
            if paused {
                if st.paused_since.is_none() {
                    st.paused_since = Some(Instant::now());
                }
                st.status = JobStatus::Paused;
            } else {
                if let Some(since) = st.paused_since.take() {
                    st.paused_total += since.elapsed();
                }
                st.status = if st.started.is_some() {
                    JobStatus::Running
                } else {
                    JobStatus::Queued
                };
            }
        });
        self.cv.notify_all();
        self.notify.notify_waiters();
        self.emit(true);
    }

    fn cancel(&self) {
        if let Ok(mut c) = self.control.lock() {
            c.cancelled = true;
            c.paused = false;
        }
        self.cv.notify_all();
        self.notify.notify_waiters();
        self.emit(true);
    }
}

/// Suivi d'un dépôt dans un job : avancement, points de contrôle et délai (pauses exclues).
#[derive(Clone)]
pub struct RepoTracker {
    job: Arc<JobShared>,
    idx: usize,
    deadline: Arc<Mutex<Option<Instant>>>,
}

impl RepoTracker {
    fn new(job: Arc<JobShared>, idx: usize, timeout: Option<Duration>) -> Self {
        Self {
            job,
            idx,
            deadline: Arc::new(Mutex::new(timeout.map(|t| Instant::now() + t))),
        }
    }

    /// Passe à une nouvelle phase ; `total` est le nombre de fichiers (analyse) ou de symboles
    /// (embeddings) à traiter.
    pub fn set_phase(&self, phase: ReindexPhase, total: usize) {
        self.job.with_state(|st| {
            if let Some(r) = st.repos.get_mut(self.idx) {
                r.phase = phase;
                match phase {
                    ReindexPhase::Parse => {
                        r.files_total = total;
                        r.files_done = 0;
                    }
                    ReindexPhase::Embeddings => {
                        r.symbols_total = total;
                        r.symbols_done = 0;
                    }
                    _ => {}
                }
            }
        });
        self.job.emit(true);
    }

    /// Avance le compteur de la phase courante.
    pub fn set_done(&self, done: usize) {
        self.job.with_state(|st| {
            if let Some(r) = st.repos.get_mut(self.idx) {
                match r.phase {
                    ReindexPhase::Parse => r.files_done = done.min(r.files_total),
                    ReindexPhase::Embeddings => {
                        r.symbols_done = done.min(r.symbols_total.max(done))
                    }
                    _ => {}
                }
            }
        });
        self.job.emit(false);
    }

    fn check_deadline(&self) -> Result<(), CodeGraphError> {
        let expired = self
            .deadline
            .lock()
            .ok()
            .and_then(|d| *d)
            .is_some_and(|d| Instant::now() >= d);
        if expired {
            Err(CodeGraphError::Interrupted(
                "délai maximal du dépôt dépassé".to_string(),
            ))
        } else {
            Ok(())
        }
    }

    fn extend_deadline(&self, by: Duration) {
        if let Ok(mut d) = self.deadline.lock() {
            if let Some(at) = d.as_mut() {
                *at += by;
            }
        }
    }

    /// Point de contrôle depuis un fil bloquant : attend pendant une pause, échoue sur
    /// annulation ou délai dépassé.
    pub fn check_blocking(&self) -> Result<(), CodeGraphError> {
        let waited_from = Instant::now();
        let mut waited = false;
        {
            let mut guard = self
                .job
                .control
                .lock()
                .map_err(|_| CodeGraphError::Interrupted("verrou de contrôle".to_string()))?;
            loop {
                if guard.cancelled {
                    return Err(CodeGraphError::Interrupted(CANCEL_REASON.to_string()));
                }
                if !guard.paused {
                    break;
                }
                waited = true;
                guard =
                    self.job.cv.wait(guard).map_err(|_| {
                        CodeGraphError::Interrupted("verrou de contrôle".to_string())
                    })?;
            }
        }
        if waited {
            self.extend_deadline(waited_from.elapsed());
        }
        self.check_deadline()
    }

    /// Point de contrôle depuis une tâche asynchrone (aucun fil bloqué pendant une pause).
    pub async fn check_async(&self) -> Result<(), CodeGraphError> {
        let waited_from = Instant::now();
        let mut waited = false;
        loop {
            let notified = self.job.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let (paused, cancelled) = self.job.flags();
            if cancelled {
                return Err(CodeGraphError::Interrupted(CANCEL_REASON.to_string()));
            }
            if !paused {
                break;
            }
            waited = true;
            notified.await;
        }
        if waited {
            self.extend_deadline(waited_from.elapsed());
        }
        self.check_deadline()
    }
}

#[derive(Default)]
struct ReindexMetrics {
    errors_total: BTreeMap<String, u64>,
    last_success_unix: BTreeMap<String, f64>,
    last_duration_seconds: BTreeMap<String, f64>,
    repo_last_success_unix: BTreeMap<(String, String), f64>,
    repo_errors_total: BTreeMap<(String, String), u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SchedulerState {
    #[serde(default)]
    last_window_key: Option<String>,
    #[serde(default)]
    model_change_handled: Option<String>,
}

struct ManagerInner {
    db: Database,
    packs: PackStore,
    codegraph: CodeGraphEngine,
    memory: MemoryEngine,
    active: Mutex<BTreeMap<String, Arc<JobShared>>>,
    run_slot: Arc<tokio::sync::Semaphore>,
    emitter: RwLock<Option<ReindexEmitter>>,
    metrics: Mutex<ReindexMetrics>,
    seq: AtomicU64,
}

/// Demande de lancement d'un job.
#[derive(Debug, Clone)]
pub struct StartJobRequest {
    pub project_id: String,
    /// `None` : tous les dépôts actifs retenus par les réglages.
    pub repo_id: Option<String>,
    pub clone_url: Option<String>,
    pub branch: Option<String>,
    pub auth_token_env: Option<String>,
    pub trigger: JobTrigger,
    /// Si `true`, contourne le court-circuit HEAD (`git ls-remote`) et force un recalcul complet.
    pub force: bool,
}

/// Résultat d'un lancement : le job créé, ou celui qui tournait déjà pour ce projet.
#[derive(Debug, Clone, Serialize)]
pub struct StartJobOutcome {
    pub already_running: bool,
    #[serde(flatten)]
    pub job: ReindexJobSnapshot,
}

/// Gestionnaire des jobs de réindexation de l'instance.
#[derive(Clone)]
pub struct ReindexJobManager {
    inner: Arc<ManagerInner>,
}

impl ReindexJobManager {
    pub fn new(
        db: Database,
        packs: PackStore,
        codegraph: CodeGraphEngine,
        memory: MemoryEngine,
    ) -> Self {
        Self {
            inner: Arc::new(ManagerInner {
                db,
                packs,
                codegraph,
                memory,
                active: Mutex::new(BTreeMap::new()),
                run_slot: Arc::new(tokio::sync::Semaphore::new(1)),
                emitter: RwLock::new(None),
                metrics: Mutex::new(ReindexMetrics::default()),
                seq: AtomicU64::new(1),
            }),
        }
    }

    /// Branche la diffusion des événements (flux SSE).
    pub fn set_emitter(&self, emitter: ReindexEmitter) {
        if let Ok(mut slot) = self.inner.emitter.write() {
            *slot = Some(emitter);
        }
    }

    /// Au démarrage : les jobs laissés actifs par un arrêt du processus passent en
    /// `interrupted`, et les métriques reprennent la dernière réussite connue.
    pub fn recover_after_restart(&self) -> Result<usize, StorageError> {
        let (count, successes) = self.inner.db.with_conn(|conn| {
            let count = conn.execute(
                "UPDATE reindex_jobs
                 SET status = 'interrupted',
                     finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE status IN ('queued', 'running', 'paused')",
                [],
            )?;
            let mut stmt = conn.prepare(
                "SELECT project_id, MAX(finished_at) FROM reindex_jobs
                 WHERE status = 'succeeded' AND finished_at IS NOT NULL
                 GROUP BY project_id",
            )?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok::<_, StorageError>((count, out))
        })?;
        if let Ok(mut m) = self.inner.metrics.lock() {
            for (project, finished) in successes {
                if let Ok(ts) = finished.parse::<jiff::Timestamp>() {
                    m.last_success_unix
                        .insert(project, to_f64_i64(ts.as_millisecond()) / 1000.0);
                }
            }
        }
        Ok(count)
    }

    fn next_job_id(&self) -> String {
        let seq = self.inner.seq.fetch_add(1, Ordering::Relaxed);
        format!("rj-{}-{seq:04}", jiff::Timestamp::now().as_millisecond())
    }

    /// Job actif d'un projet, s'il y en a un.
    pub fn active_for_project(&self, project_id: &str) -> Option<ReindexJobSnapshot> {
        let active = self.inner.active.lock().ok()?;
        active
            .values()
            .find(|j| j.project_id == project_id)
            .map(|j| j.snapshot())
    }

    /// Nombre de jobs en cours d'exécution (hors file d'attente et pause).
    pub fn running_count(&self) -> usize {
        self.inner.active.lock().map_or(0, |active| {
            active
                .values()
                .filter(|j| {
                    j.with_state(|st| st.status == JobStatus::Running)
                        .unwrap_or(false)
                })
                .count()
        })
    }

    /// Lance un job (ou renvoie le job déjà actif du projet). Doit être appelé depuis le
    /// runtime tokio.
    pub fn start(
        &self,
        actor: &ActorContext,
        req: StartJobRequest,
    ) -> Result<StartJobOutcome, CodeGraphError> {
        let pack = self
            .inner
            .packs
            .get(&req.project_id)
            .ok_or_else(|| CodeGraphError::ProjectNotFound(req.project_id.clone()))?;
        // Une requête API ou MCP ne peut nommer qu'une variable de jeton associée à l'URL exacte
        // du dépôt déclaré dans repos.yaml (D010). Un acteur `Agent` ne peut pas surcharger
        // librement `clone_url` ou `auth_token_env` en dehors des dépôts déclarés.
        let requested_url = req
            .clone_url
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty());
        let requested_env = req
            .auth_token_env
            .as_deref()
            .map(str::trim)
            .filter(|e| !e.is_empty());

        if actor.role == ActorRole::Agent && (requested_url.is_some() || requested_env.is_some()) {
            let matching_declared = pack.repos.repositories.iter().any(|r| {
                let id_ok = req
                    .repo_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none_or(|id| r.id == id);
                let url_ok = requested_url.is_none_or(|u| r.source.clone_url.trim() == u);
                let env_ok = requested_env.is_none_or(|e| r.source.token_env.as_deref() == Some(e));
                id_ok && url_ok && env_ok
            });
            if !matching_declared {
                return Err(CodeGraphError::InvalidInput(
                    "un agent ne peut pas fournir un clone_url ou auth_token_env non déclaré dans repos.yaml (D010)".to_string(),
                ));
            }
        }

        if let Some(env) = requested_env {
            let declared_for_target = pack.repos.repositories.iter().any(|r| {
                r.source.token_env.as_deref() == Some(env)
                    && requested_url.is_none_or(|u| r.source.clone_url.trim() == u)
            });
            if !declared_for_target {
                return Err(CodeGraphError::InvalidInput(format!(
                    "auth_token_env '{env}' n'est pas associée à cette URL dans repos.yaml"
                )));
            }
        }
        if let Some(existing) = self.active_for_project(&req.project_id) {
            return Ok(StartJobOutcome {
                already_running: true,
                job: existing,
            });
        }
        let settings = self.settings(&req.project_id)?;

        let targets: Vec<ReindexRequest> = match req.repo_id.as_deref().map(str::trim) {
            Some(repo_id) if !repo_id.is_empty() => {
                let branch = req
                    .branch
                    .clone()
                    .or_else(|| settings.branch_overrides.get(repo_id).cloned());
                vec![self
                    .inner
                    .codegraph
                    .resolve_reindex_request(ReindexRepoCmd {
                        project_id: req.project_id.clone(),
                        repo_id: repo_id.to_string(),
                        clone_url: req.clone_url.clone(),
                        branch,
                        auth_token_env: req.auth_token_env.clone(),
                    })?]
            }
            _ => {
                let active_ids: Vec<String> = pack
                    .repos
                    .repositories
                    .iter()
                    .map(|r| r.id.clone())
                    .collect();
                let _ = self
                    .inner
                    .codegraph
                    .purge_orphan_repo_cursors(&req.project_id, &active_ids);
                pack.repos
                    .repositories
                    .iter()
                    .filter(|r| r.codegraph.enabled && settings.repo_selected(&r.id))
                    .map(|r| ReindexRequest {
                        project_id: req.project_id.clone(),
                        repo_id: r.id.clone(),
                        clone_url: r.source.clone_url.clone(),
                        branch: settings
                            .branch_overrides
                            .get(&r.id)
                            .cloned()
                            .or_else(|| r.codegraph.branch.clone()),
                        auth_token_env: r.source.token_env.clone(),
                        optional: r.codegraph.optional,
                    })
                    .collect()
            }
        };
        if targets.is_empty() {
            return Err(CodeGraphError::InvalidInput(
                "aucun dépôt à réindexer (codegraph.enabled dans repos.yaml, dépôts inclus ou exclus dans les réglages)"
                    .to_string(),
            ));
        }

        let scope = if req.repo_id.as_deref().is_some_and(|r| !r.trim().is_empty()) {
            "repo"
        } else {
            "all"
        };
        let job = Arc::new(JobShared {
            id: self.next_job_id(),
            project_id: req.project_id.clone(),
            scope,
            trigger: req.trigger,
            actor: actor.actor.clone(),
            created: jiff::Timestamp::now(),
            state: Mutex::new(JobState {
                status: JobStatus::Queued,
                started: None,
                finished: None,
                paused_total: Duration::ZERO,
                paused_since: None,
                repos: targets
                    .iter()
                    .map(|t| RepoState::new(t.repo_id.clone()))
                    .collect(),
                errors: Vec::new(),
                result: None,
            }),
            control: Mutex::new(ControlFlags::default()),
            cv: Condvar::new(),
            notify: tokio::sync::Notify::new(),
            emitter: self.inner.emitter.read().ok().and_then(|e| e.clone()),
            last_emit: Mutex::new(None),
        });

        {
            let mut active = self
                .inner
                .active
                .lock()
                .map_err(|_| CodeGraphError::Storage(StorageError::LockPoisoned))?;
            if let Some(existing) = active.values().find(|j| j.project_id == req.project_id) {
                return Ok(StartJobOutcome {
                    already_running: true,
                    job: existing.snapshot(),
                });
            }
            active.insert(job.id.clone(), Arc::clone(&job));
        }
        if let Err(err) = self.persist_created(&job) {
            if let Ok(mut active) = self.inner.active.lock() {
                active.remove(&job.id);
            }
            return Err(err.into());
        }
        job.emit(true);

        let manager = self.clone();
        let job_run = Arc::clone(&job);
        let actor_run = actor.clone();
        let force = req.force;
        tokio::spawn(async move {
            manager
                .run_job(job_run, targets, settings, actor_run, force)
                .await;
        });

        Ok(StartJobOutcome {
            already_running: false,
            job: job.snapshot(),
        })
    }

    async fn run_job(
        &self,
        job: Arc<JobShared>,
        targets: Vec<ReindexRequest>,
        settings: ReindexSettings,
        actor: ActorContext,
        force: bool,
    ) {
        let permit = Arc::clone(&self.inner.run_slot).acquire_owned().await;
        let (_, cancelled_early) = job.flags();
        if permit.is_err() || cancelled_early {
            job.with_state(|st| {
                for r in &mut st.repos {
                    r.phase = ReindexPhase::Cancelled;
                }
            });
            self.finish_job(&job, Some(JobStatus::Cancelled));
            return;
        }
        let now = jiff::Timestamp::now();
        job.with_state(|st| {
            st.started = Some((Instant::now(), now));
            if st.status == JobStatus::Queued {
                st.status = JobStatus::Running;
            }
        });
        let _ = self.persist_started(&job);
        job.emit(true);

        let parallel = usize::try_from(settings.limits.parallel_repos.max(1)).unwrap_or(1);
        let repo_slots = Arc::new(tokio::sync::Semaphore::new(parallel));
        let mut set = tokio::task::JoinSet::new();
        let index_opts = IndexOptions {
            threads: settings.effective_threads(),
            batch_files: usize::try_from(settings.limits.batch_files).unwrap_or(64),
            ignore_patterns: settings.ignore_patterns.clone(),
            force,
        };
        let embed_opts = EmbedOptions {
            batch_size: usize::try_from(settings.limits.embed_batch_size).unwrap_or(16),
            rate_per_minute: settings.limits.embed_rate_per_minute,
            max_pages: 10_000,
        };
        let timeout = (settings.limits.repo_timeout_secs > 0)
            .then(|| Duration::from_secs(settings.limits.repo_timeout_secs));

        for (idx, req) in targets.into_iter().enumerate() {
            let Ok(slot) = Arc::clone(&repo_slots).acquire_owned().await else {
                break;
            };
            if job.flags().1 {
                break;
            }
            let tracker = RepoTracker::new(Arc::clone(&job), idx, timeout);
            let manager = self.clone();
            let actor = actor.clone();
            let index_opts = index_opts.clone();
            let embed_opts = embed_opts.clone();
            set.spawn(async move {
                manager
                    .run_repo(&actor, req, &index_opts, &embed_opts, tracker)
                    .await;
                drop(slot);
            });
        }
        while set.join_next().await.is_some() {}
        self.finish_job(&job, None);
        drop(permit);
    }

    async fn run_repo(
        &self,
        actor: &ActorContext,
        req: ReindexRequest,
        index_opts: &IndexOptions,
        embed_opts: &EmbedOptions,
        tracker: RepoTracker,
    ) {
        let idx = tracker.idx;
        let job = Arc::clone(&tracker.job);
        job.with_state(|st| {
            if let Some(r) = st.repos.get_mut(idx) {
                r.started = Some((Instant::now(), jiff::Timestamp::now()));
            }
        });

        let cg = self.inner.codegraph.clone();
        let actor_bl = actor.clone();
        let req_bl = req.clone();
        let opts_bl = index_opts.clone();
        let tracker_bl = tracker.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            cg.reindex_remote_with(&actor_bl, &req_bl, &opts_bl, Some(&tracker_bl))
        })
        .await;

        let result: Result<ReindexReport, CodeGraphError> = match outcome {
            Ok(Ok(mut report)) => {
                let embeddings_on = self
                    .inner
                    .packs
                    .get(&req.project_id)
                    .is_some_and(|p| p.inference.code_embeddings.is_enabled());
                if embeddings_on {
                    match self
                        .inner
                        .memory
                        .sync_code_vectors_with(
                            actor,
                            &req.project_id,
                            &req.repo_id,
                            embed_opts,
                            Some(&tracker),
                        )
                        .await
                    {
                        Ok(sync) => {
                            report.vector_sync = Some(sync);
                            Ok(report)
                        }
                        Err(MemoryError::Interrupted(reason)) => {
                            Err(CodeGraphError::Interrupted(reason))
                        }
                        Err(err) => {
                            report.vector_sync_warning = Some(err.to_string());
                            Ok(report)
                        }
                    }
                } else {
                    Ok(report)
                }
            }
            Ok(Err(err)) => Err(err),
            Err(join_err) => Err(CodeGraphError::Io(std::io::Error::other(
                join_err.to_string(),
            ))),
        };

        let finished = jiff::Timestamp::now();
        let is_optional = req.optional;
        job.with_state(|st| {
            let mut job_error = None;
            if let Some(r) = st.repos.get_mut(idx) {
                r.finished = Some(finished);
                r.duration_ms = r
                    .started
                    .map(|(i, _)| u64::try_from(i.elapsed().as_millis()).unwrap_or(u64::MAX));
                match result {
                    Ok(report) => {
                        if let Some(warn) = &report.vector_sync_warning {
                            job_error = Some(format!("{} (embeddings) : {warn}", r.repo_id));
                        }
                        r.files_done = r.files_total;
                        r.phase = if report.skipped_unchanged {
                            ReindexPhase::Skipped
                        } else {
                            ReindexPhase::Done
                        };
                        r.report = Some(report);
                    }
                    Err(CodeGraphError::Interrupted(reason)) if reason == CANCEL_REASON => {
                        r.phase = ReindexPhase::Cancelled;
                        r.error = Some(reason);
                    }
                    Err(err) if is_optional => {
                        // A7=b : un dépôt explicitement marqué `optional: true` dans repos.yaml
                        // n'échoue pas le job et ne bloque pas `last_success`.
                        r.phase = ReindexPhase::Skipped;
                        r.error = Some(format!("dépôt optionnel indisponible : {err}"));
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        job_error = Some(format!("{} : {msg}", r.repo_id));
                        r.phase = ReindexPhase::Failed;
                        r.error = Some(msg);
                    }
                }
            }
            if let Some(e) = job_error {
                st.errors.push(e);
            }
        });
        job.emit(true);
    }

    fn finish_job(&self, job: &Arc<JobShared>, forced: Option<JobStatus>) {
        let (_, cancelled) = job.flags();
        let finished = jiff::Timestamp::now();
        let status = job
            .with_state(|st| {
                if let Some(since) = st.paused_since.take() {
                    st.paused_total += since.elapsed();
                }
                for r in &mut st.repos {
                    if !r.phase.is_terminal() {
                        r.phase = ReindexPhase::Cancelled;
                    }
                }
                let done = st
                    .repos
                    .iter()
                    .filter(|r| matches!(r.phase, ReindexPhase::Done | ReindexPhase::Skipped))
                    .count();
                let failed = st
                    .repos
                    .iter()
                    .filter(|r| r.phase == ReindexPhase::Failed)
                    .count();
                let status = forced.unwrap_or(if cancelled {
                    JobStatus::Cancelled
                } else if failed == 0 && done == st.repos.len() {
                    JobStatus::Succeeded
                } else if done > 0 {
                    JobStatus::Partial
                } else {
                    JobStatus::Failed
                });
                st.status = status;
                st.finished = Some(finished);
                st.result = Some(BatchReindexReport {
                    project_id: job.project_id.clone(),
                    total_repos: st.repos.len(),
                    succeeded: done,
                    failed,
                    reports: st.repos.iter().filter_map(|r| r.report.clone()).collect(),
                    errors: st
                        .repos
                        .iter()
                        .filter_map(|r| {
                            (r.phase == ReindexPhase::Failed)
                                .then_some(r.error.as_ref())
                                .flatten()
                                .map(|e| RepoReindexError {
                                    repo_id: r.repo_id.clone(),
                                    error: e.clone(),
                                })
                        })
                        .collect(),
                });
                status
            })
            .unwrap_or(JobStatus::Failed);

        let snap = job.snapshot();
        if let Ok(mut m) = self.inner.metrics.lock() {
            let errors = u64::try_from(snap.errors.len()).unwrap_or(0);
            *m.errors_total.entry(job.project_id.clone()).or_insert(0) += errors;
            let fin_secs = to_f64_i64(finished.as_millisecond()) / 1000.0;
            for r in &snap.repos {
                let key = (job.project_id.clone(), r.repo_id.clone());
                match r.phase {
                    ReindexPhase::Done | ReindexPhase::Skipped if r.report.is_some() => {
                        m.repo_last_success_unix.insert(key, fin_secs);
                    }
                    ReindexPhase::Failed => {
                        *m.repo_errors_total.entry(key).or_insert(0) += 1;
                    }
                    _ => {}
                }
            }
            if let Some(ms) = snap.duration_ms {
                m.last_duration_seconds
                    .insert(job.project_id.clone(), to_f64_u64(ms) / 1000.0);
            }
            if status == JobStatus::Succeeded {
                m.last_success_unix.insert(job.project_id.clone(), fin_secs);
            }
        }
        if let Err(err) = self.persist_finished(&snap) {
            tracing::warn!(job_id = %job.id, error = %err, "historique de réindexation non enregistré");
        }
        if let Ok(mut active) = self.inner.active.lock() {
            active.remove(&job.id);
        }
        job.emit(true);
        if let Some(emitter) = &job.emitter {
            if let Ok(data) = serde_json::to_value(snap.compact()) {
                emitter(&job.project_id, "codegraph_reindex_finished", &job.id, data);
            }
        }
    }

    /// Vue d'un job (actif en mémoire, sinon historique en base).
    pub fn get(&self, job_id: &str) -> Result<Option<ReindexJobSnapshot>, StorageError> {
        if let Some(job) = self
            .inner
            .active
            .lock()
            .ok()
            .and_then(|a| a.get(job_id).cloned())
        {
            return Ok(Some(job.snapshot()));
        }
        self.inner.db.with_conn(|conn| {
            conn.query_row(
                "SELECT summary_json FROM reindex_jobs WHERE id = ?1",
                [job_id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map(|raw| raw.and_then(|s| serde_json::from_str::<ReindexJobSnapshot>(&s).ok()))
            .map_err(StorageError::from)
        })
    }

    /// Jobs actifs et derniers jobs terminés d'un projet (vues allégées).
    pub fn list(&self, project_id: &str, limit: usize) -> Result<Value, StorageError> {
        let active: Vec<ReindexJobSnapshot> = self
            .inner
            .active
            .lock()
            .map(|a| {
                a.values()
                    .filter(|j| j.project_id == project_id)
                    .map(|j| j.snapshot().compact())
                    .collect()
            })
            .unwrap_or_default();
        let limit = i64::try_from(limit.clamp(1, 100)).unwrap_or(20);
        let history: Vec<ReindexJobSnapshot> = self.inner.db.with_conn(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT summary_json FROM reindex_jobs
                 WHERE project_id = ?1 AND status NOT IN ('queued', 'running', 'paused')
                 ORDER BY created_at DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![project_id, limit], |r| r.get::<_, String>(0))?;
            let mut out = Vec::new();
            for row in rows {
                if let Ok(snap) = serde_json::from_str::<ReindexJobSnapshot>(&row?) {
                    out.push(snap.compact());
                }
            }
            Ok::<_, StorageError>(out)
        })?;
        Ok(json!({ "project_id": project_id, "active": active, "history": history }))
    }

    /// Job encore actif (un job dont le statut est déjà final n'est plus pilotable, même s'il
    /// n'a pas encore quitté la table des jobs actifs).
    fn active_job(&self, job_id: &str) -> Option<Arc<JobShared>> {
        let job = self.inner.active.lock().ok()?.get(job_id).cloned()?;
        job.with_state(|st| st.status.is_active())
            .unwrap_or(false)
            .then_some(job)
    }

    /// Met en pause (`true`) ou reprend (`false`) un job actif.
    pub fn set_paused(&self, job_id: &str, paused: bool) -> Option<ReindexJobSnapshot> {
        let job = self.active_job(job_id)?;
        job.set_paused(paused);
        Some(job.snapshot())
    }

    /// Demande l'annulation d'un job actif (effective au prochain point de contrôle).
    pub fn cancel(&self, job_id: &str) -> Option<ReindexJobSnapshot> {
        let job = self.active_job(job_id)?;
        job.cancel();
        Some(job.snapshot())
    }

    /// Réglages d'un projet (valeurs par défaut s'il n'en a pas).
    pub fn settings(&self, project_id: &str) -> Result<ReindexSettings, StorageError> {
        Ok(self
            .settings_row(project_id)?
            .map(|(s, _, _, _)| s)
            .unwrap_or_default())
    }

    /// Réglages, date et auteur de la dernière modification.
    pub fn settings_with_meta(&self, project_id: &str) -> Result<Value, StorageError> {
        let row = self.settings_row(project_id)?;
        let (settings, updated_at, updated_by, state) = row.unwrap_or_default();
        Ok(json!({
            "project_id": project_id,
            "settings": settings,
            "updated_at": updated_at,
            "updated_by": updated_by,
            "scheduler_state": state,
        }))
    }

    #[allow(clippy::type_complexity)]
    fn settings_row(
        &self,
        project_id: &str,
    ) -> Result<Option<(ReindexSettings, Option<String>, Option<String>, Value)>, StorageError>
    {
        self.inner.db.with_conn(|conn| {
            conn.query_row(
                "SELECT settings_json, updated_at, updated_by, state_json
                 FROM reindex_settings WHERE project_id = ?1",
                [project_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()
            .map(|row| {
                row.map(|(s, at, by, st)| {
                    (
                        serde_json::from_str(&s).unwrap_or_default(),
                        at,
                        by,
                        serde_json::from_str(&st).unwrap_or(Value::Null),
                    )
                })
            })
            .map_err(StorageError::from)
        })
    }

    /// Enregistre des réglages validés.
    pub fn save_settings(
        &self,
        project_id: &str,
        settings: &ReindexSettings,
        actor: &ActorContext,
    ) -> Result<(), CodeGraphError> {
        settings.validate()?;
        let raw = serde_json::to_string(settings)
            .map_err(|e| CodeGraphError::InvalidInput(e.to_string()))?;
        self.inner.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO reindex_settings (project_id, settings_json, updated_by)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(project_id) DO UPDATE SET
                    settings_json = excluded.settings_json,
                    updated_by = excluded.updated_by,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
                params![project_id, raw, actor.actor],
            )
            .map_err(StorageError::from)?;
            Ok::<_, CodeGraphError>(())
        })
    }

    fn scheduler_state(&self, project_id: &str) -> SchedulerState {
        self.settings_row(project_id)
            .ok()
            .flatten()
            .and_then(|(_, _, _, st)| serde_json::from_value(st).ok())
            .unwrap_or_default()
    }

    fn save_scheduler_state(&self, project_id: &str, state: &SchedulerState) {
        let Ok(raw) = serde_json::to_string(state) else {
            return;
        };
        let defaults = serde_json::to_string(&ReindexSettings::default()).unwrap_or_default();
        let _ = self.inner.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO reindex_settings (project_id, settings_json, state_json)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(project_id) DO UPDATE SET state_json = excluded.state_json",
                params![project_id, defaults, raw],
            )
            .map_err(StorageError::from)
        });
    }

    /// Empreintes des modèles avec lesquels les vecteurs code des dépôts actifs du projet ont
    /// été calculés (ignore les curseurs orphelins des dépôts retirés de `repos.yaml`, D021 A7=b).
    fn indexed_model_fingerprints(&self, project_id: &str, active_repos: &[String]) -> Vec<String> {
        self.inner
            .db
            .with_conn(|conn| {
                let mut stmt = conn.prepare_cached(
                    "SELECT source_id, model_fingerprint FROM index_cursors
                     WHERE project_id = ?1 AND source_id LIKE 'codevec:%'",
                )?;
                let rows = stmt.query_map([project_id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?;
                let mut out = Vec::new();
                for row in rows {
                    let (source_id, fp) = row?;
                    let repo = source_id.strip_prefix("codevec:").unwrap_or(&source_id);
                    if active_repos.iter().any(|r| r == repo) && !out.contains(&fp) {
                        out.push(fp);
                    }
                }
                Ok::<_, StorageError>(out)
            })
            .unwrap_or_default()
    }

    /// Un pas de planification : créneaux de nuit et revectorisation au changement de modèle.
    /// Renvoie les jobs lancés.
    pub fn scheduler_tick(&self, now: jiff::Timestamp) -> Vec<String> {
        let mut started = Vec::new();
        let registry = self.inner.packs.snapshot();
        let system = ActorContext::system("trimtab-scheduler");
        for pack in registry.projects.values() {
            let project_id = pack.project_id.as_str();
            let Ok(settings) = self.settings(project_id) else {
                continue;
            };
            if self.active_for_project(project_id).is_some() {
                continue;
            }
            let active_repos: Vec<String> = pack
                .repos
                .repositories
                .iter()
                .filter(|r| r.codegraph.enabled && settings.repo_selected(&r.id))
                .map(|r| r.id.clone())
                .collect();
            let mut state = self.scheduler_state(project_id);
            let window = window_key_at(&settings.schedule, now).ok().flatten();

            let profile = &pack.inference.code_embeddings;
            if profile.is_enabled() && settings.reembed_on_model_change != ReembedPolicy::Never {
                let current = profile.model_fingerprint();
                let indexed = self.indexed_model_fingerprints(project_id, &active_repos);
                let changed = indexed.iter().any(|fp| fp != &current);
                let handled = state.model_change_handled.as_deref() == Some(current.as_str());
                let due = match settings.reembed_on_model_change {
                    ReembedPolicy::Immediate => true,
                    ReembedPolicy::NextWindow => window.is_some(),
                    ReembedPolicy::Never => false,
                };
                if changed && !handled && due {
                    state.model_change_handled = Some(current);
                    if let Some(key) = &window {
                        state.last_window_key = Some(key.clone());
                    }
                    self.save_scheduler_state(project_id, &state);
                    if let Ok(out) = self.start(
                        &system,
                        StartJobRequest {
                            project_id: project_id.to_string(),
                            repo_id: None,
                            clone_url: None,
                            branch: None,
                            auth_token_env: None,
                            trigger: JobTrigger::ModelChange,
                            force: false,
                        },
                    ) {
                        started.push(out.job.job_id);
                    }
                    continue;
                }
            }

            if settings.schedule.enabled {
                if let Some(key) = window {
                    if state.last_window_key.as_deref() != Some(key.as_str()) {
                        state.last_window_key = Some(key);
                        self.save_scheduler_state(project_id, &state);
                        if let Ok(out) = self.start(
                            &system,
                            StartJobRequest {
                                project_id: project_id.to_string(),
                                repo_id: None,
                                clone_url: None,
                                branch: None,
                                auth_token_env: None,
                                trigger: JobTrigger::Schedule,
                                force: false,
                            },
                        ) {
                            started.push(out.job.job_id);
                        }
                    }
                }
            }
        }
        started
    }

    /// Lance au démarrage uniquement les projets qui ont explicitement activé `reindex_on_boot`
    /// (faux par défaut, D021) — toujours en mode incrémental par HEAD (`force: false`).
    pub fn trigger_boot_reindex_if_enabled(&self) -> Vec<String> {
        let mut started = Vec::new();
        let registry = self.inner.packs.snapshot();
        let system = ActorContext::system("trimtab-boot");
        for pack in registry.projects.values() {
            let project_id = pack.project_id.as_str();
            let Ok(settings) = self.settings(project_id) else {
                continue;
            };
            if !settings.reindex_on_boot {
                continue;
            }
            if let Ok(out) = self.start(
                &system,
                StartJobRequest {
                    project_id: project_id.to_string(),
                    repo_id: None,
                    clone_url: None,
                    branch: None,
                    auth_token_env: None,
                    trigger: JobTrigger::Schedule,
                    force: false,
                },
            ) {
                started.push(out.job.job_id);
            }
        }
        started
    }

    /// Démarre la boucle de planification (un pas par minute).
    /// Le premier pas attend `SCHEDULER_TICK` afin d'éviter toute charge automatique au boot (D021).
    pub fn spawn_scheduler(&self) -> tokio::task::JoinHandle<()> {
        let manager = self.clone();
        tokio::spawn(async move {
            let boot_jobs = manager.trigger_boot_reindex_if_enabled();
            for job_id in boot_jobs {
                tracing::info!(%job_id, "réindexation incrémentale au démarrage (reindex_on_boot=true)");
            }
            let first = tokio::time::Instant::now() + SCHEDULER_TICK;
            let mut ticker = tokio::time::interval_at(first, SCHEDULER_TICK);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                let launched = manager.scheduler_tick(jiff::Timestamp::now());
                for job_id in launched {
                    tracing::info!(%job_id, "réindexation planifiée lancée");
                }
            }
        })
    }

    /// Essai du moteur d'embeddings du projet : latence et dimensions, sans rien écrire.
    pub async fn probe_embeddings(&self, project_id: &str) -> Result<Value, CodeGraphError> {
        let pack = self
            .inner
            .packs
            .get(project_id)
            .ok_or_else(|| CodeGraphError::ProjectNotFound(project_id.to_string()))?;
        let profile = pack.inference.code_embeddings.clone();
        let base = json!({
            "project_id": project_id,
            "enabled": profile.is_enabled(),
            "protocol": profile.protocol.as_str(),
            "preset": profile.preset,
            "model": profile.model,
            "base_url": profile.base_url,
            "declared_dimensions": profile.dimensions,
            "model_fingerprint": profile.model_fingerprint(),
        });
        if !profile.is_enabled() {
            return Ok(merge(
                base,
                json!({ "ok": false, "error": "moteur d'embeddings désactivé (protocol: off)" }),
            ));
        }
        let client = match EmbeddingClient::from_profile(profile) {
            Ok(c) => c,
            Err(err) => {
                return Ok(merge(
                    base,
                    json!({ "ok": false, "error": err.to_string() }),
                ))
            }
        };
        let started = Instant::now();
        let outcome = client
            .embed_batch(&["trimtab: essai du moteur d'embeddings".to_string()])
            .await;
        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(match outcome {
            Ok(vectors) => {
                let dims = vectors.first().map_or(0, Vec::len);
                merge(
                    base,
                    json!({ "ok": dims > 0, "latency_ms": latency_ms, "dimensions": dims }),
                )
            }
            Err(err) => merge(
                base,
                json!({ "ok": false, "latency_ms": latency_ms, "error": err.to_string() }),
            ),
        })
    }

    /// Métriques Prometheus de la réindexation (format texte 0.0.4).
    pub fn write_prometheus(&self, out: &mut String, projects: &[String]) {
        let active: Vec<ReindexJobSnapshot> = self
            .inner
            .active
            .lock()
            .map(|a| a.values().map(|j| j.snapshot()).collect())
            .unwrap_or_default();
        let running = active
            .iter()
            .filter(|j| j.status == JobStatus::Running)
            .count();
        let _ = writeln!(
            out,
            "# HELP trimtab_reindex_running Jobs de réindexation en cours d'exécution."
        );
        let _ = writeln!(out, "# TYPE trimtab_reindex_running gauge");
        let _ = writeln!(out, "trimtab_reindex_running {running}");
        for project in projects {
            let is_running = active
                .iter()
                .any(|j| &j.project_id == project && j.status.is_active());
            let _ = writeln!(
                out,
                "trimtab_reindex_running{{project=\"{}\"}} {}",
                esc(project),
                u8::from(is_running)
            );
        }

        let _ = writeln!(out, "# HELP trimtab_reindex_progress_ratio Avancement (0 à 1) de chaque dépôt d'un job actif, par phase.");
        let _ = writeln!(out, "# TYPE trimtab_reindex_progress_ratio gauge");
        for job in &active {
            for r in &job.repos {
                let _ = writeln!(
                    out,
                    "trimtab_reindex_progress_ratio{{project=\"{}\",repo=\"{}\",phase=\"{}\"}} {}",
                    esc(&job.project_id),
                    esc(&r.repo_id),
                    r.phase.as_str(),
                    r.ratio
                );
            }
        }
        let _ = writeln!(
            out,
            "# HELP trimtab_reindex_files_done Fichiers analysés par dépôt d'un job actif."
        );
        let _ = writeln!(out, "# TYPE trimtab_reindex_files_done gauge");
        for job in &active {
            for r in &job.repos {
                let _ = writeln!(
                    out,
                    "trimtab_reindex_files_done{{project=\"{}\",repo=\"{}\"}} {}",
                    esc(&job.project_id),
                    esc(&r.repo_id),
                    r.files_done
                );
            }
        }
        let _ = writeln!(
            out,
            "# HELP trimtab_reindex_files_total Fichiers à analyser par dépôt d'un job actif."
        );
        let _ = writeln!(out, "# TYPE trimtab_reindex_files_total gauge");
        for job in &active {
            for r in &job.repos {
                let _ = writeln!(
                    out,
                    "trimtab_reindex_files_total{{project=\"{}\",repo=\"{}\"}} {}",
                    esc(&job.project_id),
                    esc(&r.repo_id),
                    r.files_total
                );
            }
        }

        let Ok(m) = self.inner.metrics.lock() else {
            return;
        };
        let _ = writeln!(out, "# HELP trimtab_reindex_last_success_timestamp Fin du dernier job réussi (secondes Unix).");
        let _ = writeln!(out, "# TYPE trimtab_reindex_last_success_timestamp gauge");
        for (project, ts) in &m.last_success_unix {
            let _ = writeln!(
                out,
                "trimtab_reindex_last_success_timestamp{{project=\"{}\"}} {ts:.3}",
                esc(project)
            );
        }
        let _ = writeln!(
            out,
            "# HELP trimtab_reindex_duration_seconds Durée du dernier job terminé."
        );
        let _ = writeln!(out, "# TYPE trimtab_reindex_duration_seconds gauge");
        for (project, secs) in &m.last_duration_seconds {
            let _ = writeln!(
                out,
                "trimtab_reindex_duration_seconds{{project=\"{}\"}} {secs:.3}",
                esc(project)
            );
        }
        let _ = writeln!(
            out,
            "# HELP trimtab_reindex_errors_total Erreurs de dépôt cumulées depuis le démarrage."
        );
        let _ = writeln!(out, "# TYPE trimtab_reindex_errors_total counter");
        for project in projects {
            let n = m.errors_total.get(project).copied().unwrap_or(0);
            let _ = writeln!(
                out,
                "trimtab_reindex_errors_total{{project=\"{}\"}} {n}",
                esc(project)
            );
        }
        if !m.repo_last_success_unix.is_empty() {
            let _ = writeln!(
                out,
                "# HELP trimtab_reindex_repo_last_success_timestamp Fin de la dernière réindexation réussie par dépôt (secondes Unix)."
            );
            let _ = writeln!(
                out,
                "# TYPE trimtab_reindex_repo_last_success_timestamp gauge"
            );
            for ((project, repo), ts) in &m.repo_last_success_unix {
                let _ = writeln!(
                    out,
                    "trimtab_reindex_repo_last_success_timestamp{{project=\"{}\",repo=\"{}\"}} {ts:.3}",
                    esc(project),
                    esc(repo)
                );
            }
        }
        if !m.repo_errors_total.is_empty() {
            let _ = writeln!(
                out,
                "# HELP trimtab_reindex_repo_errors_total Erreurs de réindexation cumulées par dépôt."
            );
            let _ = writeln!(out, "# TYPE trimtab_reindex_repo_errors_total counter");
            for ((project, repo), n) in &m.repo_errors_total {
                let _ = writeln!(
                    out,
                    "trimtab_reindex_repo_errors_total{{project=\"{}\",repo=\"{}\"}} {n}",
                    esc(project),
                    esc(repo)
                );
            }
        }
    }

    fn persist_created(&self, job: &JobShared) -> Result<(), StorageError> {
        let snap = job.snapshot();
        let repo_ids = serde_json::to_string(&snap.repo_ids).unwrap_or_else(|_| "[]".into());
        let summary = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".into());
        self.inner.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO reindex_jobs (id, project_id, scope, repo_ids_json, trigger, actor, status, created_at, summary_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'queued', ?7, ?8)",
                params![
                    job.id,
                    job.project_id,
                    job.scope,
                    repo_ids,
                    job.trigger.as_str(),
                    job.actor,
                    snap.created_at,
                    summary
                ],
            )?;
            conn.execute(
                "DELETE FROM reindex_jobs WHERE project_id = ?1 AND id NOT IN (
                    SELECT id FROM reindex_jobs WHERE project_id = ?1
                    ORDER BY created_at DESC LIMIT ?2)",
                params![job.project_id, HISTORY_PER_PROJECT],
            )?;
            Ok(())
        })
    }

    fn persist_started(&self, job: &JobShared) -> Result<(), StorageError> {
        let snap = job.snapshot();
        self.inner.db.with_conn(|conn| {
            conn.execute(
                "UPDATE reindex_jobs SET status = ?2, started_at = ?3 WHERE id = ?1",
                params![job.id, snap.status.as_str(), snap.started_at],
            )?;
            Ok(())
        })
    }

    fn persist_finished(&self, snap: &ReindexJobSnapshot) -> Result<(), StorageError> {
        let summary = serde_json::to_string(snap).unwrap_or_else(|_| "{}".into());
        let duration = snap.duration_ms.and_then(|d| i64::try_from(d).ok());
        let files_done = i64::try_from(snap.files_done).unwrap_or(0);
        let files_total = i64::try_from(snap.files_total).unwrap_or(0);
        let errors = i64::try_from(snap.errors.len()).unwrap_or(0);
        self.inner.db.with_conn(|conn| {
            conn.execute(
                "UPDATE reindex_jobs SET status = ?2, started_at = ?3, finished_at = ?4,
                    duration_ms = ?5, files_done = ?6, files_total = ?7, errors_count = ?8,
                    summary_json = ?9
                 WHERE id = ?1",
                params![
                    snap.job_id,
                    snap.status.as_str(),
                    snap.started_at,
                    snap.finished_at,
                    duration,
                    files_done,
                    files_total,
                    errors,
                    summary
                ],
            )?;
            Ok(())
        })
    }
}

fn merge(mut base: Value, extra: Value) -> Value {
    if let (Some(b), Value::Object(e)) = (base.as_object_mut(), extra) {
        for (k, v) in e {
            b.insert(k, v);
        }
    }
    base
}

fn esc(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn span_ms(a: jiff::Timestamp, b: jiff::Timestamp) -> u64 {
    u64::try_from(b.as_millisecond().saturating_sub(a.as_millisecond())).unwrap_or(0)
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

// Conversions numériques bornées pour l'affichage (pertes de précision sans incidence).
#[allow(clippy::cast_precision_loss)]
fn to_f64(v: usize) -> f64 {
    v as f64
}

#[allow(clippy::cast_precision_loss)]
fn to_f64_u64(v: u64) -> f64 {
    v as f64
}

#[allow(clippy::cast_precision_loss)]
fn to_f64_i64(v: i64) -> f64 {
    v as f64
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn f64_to_u64(v: f64) -> u64 {
    if v.is_finite() && v > 0.0 {
        v.min(1e12) as u64
    } else {
        0
    }
}
