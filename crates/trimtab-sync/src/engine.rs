use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::config::{
    default_history_path, load_or_create_config, save_config_atomic, ConfigError, RemoteServer,
    SyncConfig, SyncTarget, TargetKind,
};
use crate::fleet::{inspect_remote_fleet, FleetAlertLevel, RemoteFleetStatus};
use crate::git::{inspect_git_status, run_sync_cycle, GitSnapshot, SyncHealth};
use crate::oidc::OidcTokenCache;

pub const MAX_HISTORY_ITEMS: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetRuntime {
    pub target_id: String,
    pub health: SyncHealth,
    pub snapshot: Option<GitSnapshot>,
    pub last_sync_at: Option<String>,
    pub next_sync_at: Option<String>,
    pub last_message: String,
    pub last_stderr: Option<String>,
    pub last_duration_ms: Option<u64>,
    pub remote_refresh_status: Option<String>,
    pub watcher_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub timestamp: String,
    pub target_id: String,
    pub target_name: String,
    pub trigger: String,
    pub health: SyncHealth,
    pub committed: bool,
    pub pushed: bool,
    pub pulled: bool,
    pub duration_ms: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncEvent {
    pub kind: String,
    pub target_id: Option<String>,
    pub timestamp: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullStateResponse {
    pub version: String,
    pub platform_windows: bool,
    pub config_path: String,
    pub global_paused: bool,
    pub summary: StateSummary,
    pub remotes: Vec<RemoteServer>,
    pub targets: Vec<TargetWithRuntime>,
    pub fleet: Vec<RemoteFleetStatus>,
    pub history: Vec<HistoryEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateSummary {
    pub total: usize,
    pub synced: usize,
    pub syncing: usize,
    pub dirty: usize,
    pub alerts: usize,
    pub paused: usize,
    pub fleet_alerts: usize,
    pub fleet_alert_level: FleetAlertLevel,
    pub fleet_alert_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetWithRuntime {
    #[serde(flatten)]
    pub config: SyncTarget,
    pub runtime: TargetRuntime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteDiscoveryProject {
    pub project_id: String,
    pub name: String,
    pub is_default: bool,
}

type TargetLock = Arc<tokio::sync::Mutex<()>>;
type TargetLockMap = Arc<Mutex<HashMap<String, TargetLock>>>;

#[derive(Clone)]
pub struct SyncEngine {
    config_path: PathBuf,
    history_path: PathBuf,
    config: Arc<RwLock<SyncConfig>>,
    runtimes: Arc<RwLock<HashMap<String, TargetRuntime>>>,
    fleet_statuses: Arc<RwLock<HashMap<String, RemoteFleetStatus>>>,
    next_due: Arc<Mutex<HashMap<String, Instant>>>,
    pending_watch: Arc<Mutex<HashMap<String, Instant>>>,
    history: Arc<Mutex<VecDeque<HistoryEntry>>>,
    target_locks: TargetLockMap,
    watcher_reload_tx: broadcast::Sender<()>,
    events_tx: broadcast::Sender<SyncEvent>,
    http: reqwest::Client,
    oidc_cache: OidcTokenCache,
}

impl SyncEngine {
    pub fn open(config_path: PathBuf) -> Result<Self, ConfigError> {
        let cfg = load_or_create_config(&config_path)?;
        let history_path = default_history_path(&config_path);
        let history = load_history_ring(&history_path);

        let mut runtimes = HashMap::new();
        let mut next_due = HashMap::new();
        let now = Instant::now();
        for t in &cfg.targets {
            runtimes.insert(t.id.clone(), initial_runtime(t));
            next_due.insert(t.id.clone(), now + Duration::from_secs(t.interval_secs));
        }

        let (events_tx, _) = broadcast::channel(128);
        let (watcher_reload_tx, _) = broadcast::channel(16);
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(12))
            .user_agent(concat!("trimtab-sync/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Ok(Self {
            config_path,
            history_path,
            config: Arc::new(RwLock::new(cfg)),
            runtimes: Arc::new(RwLock::new(runtimes)),
            fleet_statuses: Arc::new(RwLock::new(HashMap::new())),
            next_due: Arc::new(Mutex::new(next_due)),
            pending_watch: Arc::new(Mutex::new(HashMap::new())),
            history: Arc::new(Mutex::new(history)),
            target_locks: Arc::new(Mutex::new(HashMap::new())),
            watcher_reload_tx,
            events_tx,
            http,
            oidc_cache: OidcTokenCache::new(),
        })
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn config_snapshot(&self) -> SyncConfig {
        match self.config.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<SyncEvent> {
        self.events_tx.subscribe()
    }

    pub fn overall_tray_level(&self) -> TrayLevel {
        let snap = self.full_state();
        if snap.summary.alerts > 0 || snap.summary.fleet_alert_level == FleetAlertLevel::Critical {
            TrayLevel::Alert
        } else if snap.summary.syncing > 0 {
            TrayLevel::Syncing
        } else if snap.global_paused {
            TrayLevel::Paused
        } else {
            TrayLevel::Ok
        }
    }

    pub fn fleet_statuses(&self) -> Vec<RemoteFleetStatus> {
        let cfg = self.config_snapshot();
        let map = match self.fleet_statuses.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        };
        cfg.remotes
            .iter()
            .filter_map(|r| map.get(&r.id).cloned())
            .collect()
    }

    /// Rafraîchit l'état Trimtab Bridge, licence et mise à jour de tous les serveurs configurés
    /// (ou d'un serveur ciblé par `remote_id`).
    pub async fn refresh_fleet_statuses(&self, remote_id: Option<&str>) -> Vec<RemoteFleetStatus> {
        let cfg = self.config_snapshot();
        let selected: Vec<RemoteServer> = cfg
            .remotes
            .into_iter()
            .filter(|r| remote_id.is_none_or(|id| r.id == id))
            .collect();
        let mut results = Vec::with_capacity(selected.len());
        for remote in &selected {
            let st = inspect_remote_fleet(&self.http, &self.oidc_cache, remote).await;
            if let Ok(mut guard) = self.fleet_statuses.write() {
                guard.insert(remote.id.clone(), st.clone());
            }
            results.push(st);
        }
        self.emit(
            "fleet_updated",
            None,
            format!(
                "Conformité Trimtab Bridge actualisée ({} serveur(s))",
                results.len()
            ),
        );
        results
    }

    pub fn full_state(&self) -> FullStateResponse {
        let cfg = self.config_snapshot();
        let rt_map = match self.runtimes.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        };
        let fleet_map = match self.fleet_statuses.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        };
        let mut fleet = Vec::with_capacity(cfg.remotes.len());
        let mut fleet_alerts = 0usize;
        let mut fleet_alert_level = FleetAlertLevel::None;
        let mut fleet_alert_summary: Option<String> = None;
        for r in &cfg.remotes {
            if let Some(st) = fleet_map.get(&r.id) {
                if st.alert_level != FleetAlertLevel::None {
                    fleet_alerts += 1;
                    if st.alert_level == FleetAlertLevel::Critical
                        || fleet_alert_level == FleetAlertLevel::None
                    {
                        fleet_alert_level = st.alert_level;
                        fleet_alert_summary = st.alert_summary.clone();
                    }
                }
                fleet.push(st.clone());
            }
        }
        let mut summary = StateSummary {
            total: cfg.targets.len(),
            synced: 0,
            syncing: 0,
            dirty: 0,
            alerts: 0,
            paused: 0,
            fleet_alerts,
            fleet_alert_level,
            fleet_alert_summary,
        };
        let mut targets = Vec::with_capacity(cfg.targets.len());
        for t in cfg.targets {
            let mut rt = rt_map
                .get(&t.id)
                .cloned()
                .unwrap_or_else(|| initial_runtime(&t));
            if cfg.global_paused || t.paused {
                rt.health = SyncHealth::Paused;
            }
            match rt.health {
                SyncHealth::Synced | SyncHealth::Idle => summary.synced += 1,
                SyncHealth::Syncing => summary.syncing += 1,
                SyncHealth::Dirty => summary.dirty += 1,
                SyncHealth::Diverged | SyncHealth::Error | SyncHealth::Missing => {
                    summary.alerts += 1;
                }
                SyncHealth::Paused => summary.paused += 1,
            }
            targets.push(TargetWithRuntime {
                config: t,
                runtime: rt,
            });
        }
        let history = match self.history.lock() {
            Ok(g) => g.iter().cloned().collect(),
            Err(p) => p.into_inner().iter().cloned().collect(),
        };
        FullStateResponse {
            version: env!("CARGO_PKG_VERSION").to_string(),
            platform_windows: crate::windows::is_windows_platform(),
            config_path: self.config_path.display().to_string(),
            global_paused: cfg.global_paused,
            summary,
            remotes: cfg.remotes,
            targets,
            fleet,
            history,
        }
    }

    pub fn emit(&self, kind: &str, target_id: Option<String>, summary: impl Into<String>) {
        let _ = self.events_tx.send(SyncEvent {
            kind: kind.to_string(),
            target_id,
            timestamp: jiff::Timestamp::now().to_string(),
            summary: summary.into(),
        });
    }

    fn target_lock(&self, target_id: &str) -> TargetLock {
        match self.target_locks.lock() {
            Ok(mut guard) => {
                let entry = guard
                    .entry(target_id.to_string())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())));
                Arc::clone(entry)
            }
            Err(_) => Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Inspecte l'état Git initial de toutes les cibles (sans écriture) au démarrage.
    pub async fn inspect_all_targets(&self) {
        let cfg = self.config_snapshot();
        for target in cfg.targets {
            let lock = self.target_lock(&target.id);
            let Ok(_guard) = lock.try_lock() else {
                continue;
            };
            if let Ok(snap) = inspect_git_status(&target).await {
                let health = if cfg.global_paused || target.paused {
                    SyncHealth::Paused
                } else if !snap.work_tree_exists || !snap.git_initialized {
                    SyncHealth::Missing
                } else if snap.diverged {
                    SyncHealth::Diverged
                } else if snap.dirty_count > 0 || snap.ahead > 0 || snap.behind > 0 {
                    SyncHealth::Dirty
                } else {
                    SyncHealth::Synced
                };
                self.update_runtime(&target.id, |rt| {
                    rt.health = health;
                    rt.snapshot = Some(snap);
                    rt.last_message = "état initial vérifié".to_string();
                });
            }
        }
        self.emit("state_changed", None, "Inspection initiale terminée");
    }

    /// Lance immédiatement une passe de synchronisation pour une cible donnée.
    pub async fn sync_target_now(
        &self,
        target_id: &str,
        trigger: &str,
    ) -> Result<TargetRuntime, String> {
        let lock = self.target_lock(target_id);
        let _guard = if matches!(trigger, "watcher" | "interval") {
            match lock.try_lock() {
                Ok(g) => g,
                Err(_) => {
                    return self
                        .runtimes
                        .read()
                        .ok()
                        .and_then(|m| m.get(target_id).cloned())
                        .ok_or_else(|| {
                            format!("synchronisation déjà en cours pour '{target_id}'")
                        });
                }
            }
        } else {
            lock.lock().await
        };

        // Re-lecture de la config APRÈS acquisition du verrou (évite les états obsolètes)
        let cfg = self.config_snapshot();
        let target = cfg
            .targets
            .iter()
            .find(|t| t.id == target_id)
            .cloned()
            .ok_or_else(|| format!("cible introuvable : '{target_id}'"))?;
        if matches!(trigger, "watcher" | "interval") && (cfg.global_paused || target.paused) {
            return self
                .runtimes
                .read()
                .ok()
                .and_then(|m| m.get(target_id).cloned())
                .ok_or_else(|| format!("cible en pause : '{target_id}'"));
        }

        self.update_runtime(target_id, |rt| {
            rt.health = SyncHealth::Syncing;
            rt.last_message = format!("synchronisation en cours ({trigger})…");
        });
        self.emit(
            "sync_started",
            Some(target.id.clone()),
            format!("Synchronisation de « {} » ({trigger})", target.name),
        );

        let started = Instant::now();
        let outcome = run_sync_cycle(&target).await;
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        let mut remote_refresh_status = None;
        if outcome.pushed
            && target.kind == TargetKind::Vault
            && target.notify_remote_refresh
            && target.project_id.is_some()
        {
            if let Some(remote) = resolve_remote_for_target(&cfg, &target) {
                let res = self
                    .notify_remote_vault_refresh(
                        remote,
                        target.project_id.as_deref().unwrap_or(""),
                        target.vault_id.as_deref(),
                    )
                    .await;
                remote_refresh_status = Some(match res {
                    Ok(msg) => msg,
                    Err(err) => format!("alerte refresh distant : {err}"),
                });
            }
        }

        let now_iso = jiff::Timestamp::now().to_string();
        let next_ts = jiff::Timestamp::now()
            .checked_add(
                jiff::Span::new().seconds(i64::try_from(target.interval_secs).unwrap_or(600)),
            )
            .ok()
            .map(|t| t.to_string());

        if let Ok(mut due) = self.next_due.lock() {
            due.insert(
                target.id.clone(),
                Instant::now() + Duration::from_secs(target.interval_secs),
            );
        }

        let mut final_rt = initial_runtime(&target);
        self.update_runtime(&target.id, |rt| {
            rt.health = if target.paused || cfg.global_paused {
                SyncHealth::Paused
            } else {
                outcome.health
            };
            rt.snapshot = Some(outcome.snapshot.clone());
            rt.last_sync_at = Some(now_iso.clone());
            rt.next_sync_at = next_ts.clone();
            rt.last_message = outcome.message.clone();
            rt.last_stderr = outcome.stderr_tail.clone();
            rt.last_duration_ms = Some(elapsed_ms);
            if remote_refresh_status.is_some() {
                rt.remote_refresh_status = remote_refresh_status.clone();
            }
            final_rt = rt.clone();
        });

        self.append_history(HistoryEntry {
            timestamp: now_iso,
            target_id: target.id.clone(),
            target_name: target.name.clone(),
            trigger: trigger.to_string(),
            health: outcome.health,
            committed: outcome.committed,
            pushed: outcome.pushed,
            pulled: outcome.pulled,
            duration_ms: elapsed_ms,
            message: outcome.message.clone(),
        });

        self.emit(
            "sync_finished",
            Some(target.id.clone()),
            format!("{} : {}", target.name, outcome.message),
        );
        Ok(final_rt)
    }

    pub async fn sync_all_now(&self, trigger: &str) -> Vec<TargetRuntime> {
        let cfg = self.config_snapshot();
        let mut results = Vec::new();
        for t in cfg.targets {
            if t.paused && trigger != "manual_force" {
                continue;
            }
            if let Ok(rt) = self.sync_target_now(&t.id, trigger).await {
                results.push(rt);
            }
        }
        results
    }

    fn mutate_config(
        &self,
        mutator: impl FnOnce(&mut SyncConfig) -> Result<(), ConfigError>,
    ) -> Result<SyncConfig, ConfigError> {
        let mut guard = match self.config.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut next = guard.clone();
        mutator(&mut next)?;
        save_config_atomic(&self.config_path, &next)?;
        *guard = next.clone();
        Ok(next)
    }

    pub fn upsert_target(&self, target: SyncTarget) -> Result<SyncConfig, ConfigError> {
        let cfg = self.mutate_config(|cfg| {
            if let Some(slot) = cfg.targets.iter_mut().find(|t| t.id == target.id) {
                *slot = target.clone();
            } else {
                cfg.targets.push(target.clone());
            }
            Ok(())
        })?;
        if let Ok(mut rts) = self.runtimes.write() {
            rts.entry(target.id.clone())
                .or_insert_with(|| initial_runtime(&target));
        }
        if let Ok(mut due) = self.next_due.lock() {
            due.insert(
                target.id.clone(),
                Instant::now() + Duration::from_secs(target.interval_secs),
            );
        }
        let _ = self.watcher_reload_tx.send(());
        self.emit(
            "config_updated",
            Some(target.id.clone()),
            format!("Cible « {} » enregistrée", target.name),
        );
        Ok(cfg)
    }

    pub fn delete_target(&self, target_id: &str) -> Result<SyncConfig, ConfigError> {
        let cfg = self.mutate_config(|cfg| {
            let before = cfg.targets.len();
            cfg.targets.retain(|t| t.id != target_id);
            if cfg.targets.len() == before {
                return Err(ConfigError::Validation(format!(
                    "cible introuvable : '{target_id}'"
                )));
            }
            Ok(())
        })?;
        if let Ok(mut rts) = self.runtimes.write() {
            rts.remove(target_id);
        }
        if let Ok(mut due) = self.next_due.lock() {
            due.remove(target_id);
        }
        if let Ok(mut pending) = self.pending_watch.lock() {
            pending.remove(target_id);
        }
        if let Ok(mut locks) = self.target_locks.lock() {
            locks.remove(target_id);
        }
        let _ = self.watcher_reload_tx.send(());
        self.emit(
            "config_updated",
            Some(target_id.to_string()),
            format!("Cible '{target_id}' retirée de la surveillance"),
        );
        Ok(cfg)
    }

    pub fn set_target_paused(
        &self,
        target_id: &str,
        paused: bool,
    ) -> Result<SyncConfig, ConfigError> {
        let mut target_name = target_id.to_string();
        let cfg = self.mutate_config(|cfg| {
            let target = cfg
                .targets
                .iter_mut()
                .find(|t| t.id == target_id)
                .ok_or_else(|| {
                    ConfigError::Validation(format!("cible introuvable : '{target_id}'"))
                })?;
            target.paused = paused;
            target_name = target.name.clone();
            Ok(())
        })?;
        self.update_runtime(target_id, |rt| {
            rt.health = if paused {
                SyncHealth::Paused
            } else {
                SyncHealth::Idle
            };
        });
        let _ = self.watcher_reload_tx.send(());
        self.emit(
            "config_updated",
            Some(target_id.to_string()),
            if paused {
                format!("« {target_name} » mis en pause")
            } else {
                format!("« {target_name} » repris")
            },
        );
        Ok(cfg)
    }

    pub fn set_global_paused(&self, paused: bool) -> Result<SyncConfig, ConfigError> {
        let cfg = self.mutate_config(|cfg| {
            cfg.global_paused = paused;
            Ok(())
        })?;
        self.emit(
            "config_updated",
            None,
            if paused {
                "Synchronisation globale en pause"
            } else {
                "Synchronisation globale reprise"
            },
        );
        Ok(cfg)
    }

    pub fn upsert_remote(&self, remote: RemoteServer) -> Result<SyncConfig, ConfigError> {
        let remote_id = remote.id.clone();
        let cfg = self.mutate_config(|cfg| {
            if let Some(slot) = cfg.remotes.iter_mut().find(|r| r.id == remote.id) {
                *slot = remote.clone();
            } else {
                cfg.remotes.push(remote.clone());
            }
            Ok(())
        })?;
        self.oidc_cache.invalidate(&remote_id);
        self.emit(
            "config_updated",
            None,
            format!("Serveur Trimtab « {} » enregistré", remote.name),
        );
        Ok(cfg)
    }

    pub fn delete_remote(&self, remote_id: &str) -> Result<SyncConfig, ConfigError> {
        let cfg = self.mutate_config(|cfg| {
            let before = cfg.remotes.len();
            cfg.remotes.retain(|r| r.id != remote_id);
            if cfg.remotes.len() == before {
                return Err(ConfigError::Validation(format!(
                    "serveur distant introuvable : '{remote_id}'"
                )));
            }
            for t in &mut cfg.targets {
                if t.remote_server_id.as_deref() == Some(remote_id) {
                    t.remote_server_id = None;
                }
            }
            Ok(())
        })?;
        self.oidc_cache.invalidate(remote_id);
        if let Ok(mut guard) = self.fleet_statuses.write() {
            guard.remove(remote_id);
        }
        self.emit(
            "config_updated",
            None,
            format!("Serveur Trimtab '{remote_id}' supprimé"),
        );
        Ok(cfg)
    }

    /// Teste la connexion vers un serveur Trimtab déporté et découvre ses projets.
    pub async fn discover_remote_projects(
        &self,
        remote: &RemoteServer,
    ) -> Result<Vec<RemoteDiscoveryProject>, String> {
        let base = remote.url.trim().trim_end_matches('/');
        let url = format!("{base}/v1/projects");
        let resp = self
            .get_remote_with_oidc_retry(remote, &url, false)
            .await
            .map_err(|e| format!("serveur Trimtab injoignable ({base}) : {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "serveur Trimtab a répondu HTTP {}",
                resp.status().as_u16()
            ));
        }
        let raw: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("réponse /v1/projects invalide : {e}"))?;
        let arr = raw
            .as_array()
            .ok_or_else(|| "réponse /v1/projects attendue en tableau JSON".to_string())?;
        let mut projects = Vec::new();
        for item in arr {
            let pid = item
                .get("project_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .trim();
            if pid.is_empty() {
                continue;
            }
            let name = item
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(pid)
                .trim();
            let is_default = item
                .get("is_default")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            projects.push(RemoteDiscoveryProject {
                project_id: pid.to_string(),
                name: name.to_string(),
                is_default,
            });
        }
        Ok(projects)
    }

    /// Déclenche le rafraîchissement du cache Vault Git sur le serveur Trimtab déporté (`?refresh=true`).
    pub async fn notify_remote_vault_refresh(
        &self,
        remote: &RemoteServer,
        project_id: &str,
        vault_id: Option<&str>,
    ) -> Result<String, String> {
        crate::config::validate_slug(project_id, "project_id").map_err(|e| e.to_string())?;
        if let Some(vid) = vault_id.map(str::trim).filter(|s| !s.is_empty()) {
            crate::config::validate_slug(vid, "vault_id").map_err(|e| e.to_string())?;
        }
        let base = remote.url.trim().trim_end_matches('/');
        let mut url = format!("{base}/v1/projects/{project_id}/vault/list?refresh=true&limit=1");
        if let Some(vid) = vault_id.map(str::trim).filter(|s| !s.is_empty()) {
            url.push_str("&vault_id=");
            url.push_str(vid);
        }
        let resp = self
            .get_remote_with_oidc_retry(remote, &url, true)
            .await
            .map_err(|e| format!("impossible de notifier {base} : {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status().as_u16()));
        }
        Ok(format!("cache serveur rafraîchi ({})", remote.name))
    }

    async fn get_remote_with_oidc_retry(
        &self,
        remote: &RemoteServer,
        url: &str,
        include_agent_role: bool,
    ) -> Result<reqwest::Response, String> {
        let bearer = self.oidc_cache.resolve_bearer(&self.http, remote).await?;
        let mut req = self.http.get(url).header("X-Trimtab-Actor", "trimtab-sync");
        if include_agent_role {
            req = req.header("X-Trimtab-Role", "agent");
        }
        if let Some(ref b) = bearer {
            req = req.bearer_auth(&b.token);
        }
        let resp = req.send().await.map_err(|e| e.to_string())?;
        if resp.status() == reqwest::StatusCode::UNAUTHORIZED
            && bearer.as_ref().is_some_and(|b| b.from_oidc_cache)
        {
            self.oidc_cache.invalidate(&remote.id);
            let refreshed = self.oidc_cache.resolve_bearer(&self.http, remote).await?;
            let mut retry_req = self.http.get(url).header("X-Trimtab-Actor", "trimtab-sync");
            if include_agent_role {
                retry_req = retry_req.header("X-Trimtab-Role", "agent");
            }
            if let Some(ref b) = refreshed {
                retry_req = retry_req.bearer_auth(&b.token);
            }
            return retry_req.send().await.map_err(|e| e.to_string());
        }
        Ok(resp)
    }

    /// Démarre en arrière-plan le planificateur périodique + le *file watcher* debouncé.
    pub fn spawn_background_loops(&self) {
        let engine_sched = self.clone();
        tokio::spawn(async move {
            engine_sched.inspect_all_targets().await;
            let mut tick = tokio::time::interval(Duration::from_secs(2));
            loop {
                tick.tick().await;
                let cfg = engine_sched.config_snapshot();
                if cfg.global_paused {
                    continue;
                }
                let now = Instant::now();

                // 1. Cibles déclenchées par le file watcher (debounce expiré)
                let mut due_watch = Vec::new();
                if let Ok(mut pending) = engine_sched.pending_watch.lock() {
                    let ready: Vec<String> = pending
                        .iter()
                        .filter(|(_, ready_at)| **ready_at <= now)
                        .map(|(id, _)| id.clone())
                        .collect();
                    for id in ready {
                        pending.remove(&id);
                        due_watch.push(id);
                    }
                }
                for id in due_watch {
                    if cfg.targets.iter().any(|t| t.id == id && !t.paused) {
                        let eng = engine_sched.clone();
                        tokio::spawn(async move {
                            let _ = eng.sync_target_now(&id, "watcher").await;
                        });
                    }
                }

                // 2. Cibles arrivées à échéance périodique
                let mut due_periodic = Vec::new();
                if let Ok(mut due_map) = engine_sched.next_due.lock() {
                    for t in &cfg.targets {
                        if t.paused {
                            continue;
                        }
                        let due_at = due_map
                            .entry(t.id.clone())
                            .or_insert_with(|| now + Duration::from_secs(t.interval_secs));
                        if *due_at <= now {
                            *due_at = now + Duration::from_secs(t.interval_secs);
                            due_periodic.push(t.id.clone());
                        }
                    }
                }
                for id in due_periodic {
                    let eng = engine_sched.clone();
                    tokio::spawn(async move {
                        let _ = eng.sync_target_now(&id, "interval").await;
                    });
                }
            }
        });

        let engine_watch = self.clone();
        tokio::spawn(async move {
            engine_watch.run_watcher_supervisor().await;
        });

        let engine_fleet = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                if !engine_fleet.config_snapshot().remotes.is_empty() {
                    let _ = engine_fleet.refresh_fleet_statuses(None).await;
                }
            }
        });
    }

    async fn run_watcher_supervisor(&self) {
        let mut reload_rx = self.watcher_reload_tx.subscribe();
        loop {
            let watcher_handle = self.build_watchers();
            match reload_rx.recv().await {
                Err(broadcast::error::RecvError::Closed) => {
                    drop(watcher_handle);
                    break;
                }
                _ => drop(watcher_handle),
            }
        }
    }

    fn build_watchers(&self) -> Vec<RecommendedWatcher> {
        let cfg = self.config_snapshot();
        let mut watchers = Vec::new();
        for target in cfg.targets {
            if !target.watch_fs || target.paused {
                self.update_runtime(&target.id, |rt| rt.watcher_active = false);
                continue;
            }
            let wt_path = PathBuf::from(target.work_tree.trim());
            if !wt_path.is_dir() {
                self.update_runtime(&target.id, |rt| rt.watcher_active = false);
                continue;
            }
            let target_id = target.id.clone();
            let debounce = Duration::from_secs(target.debounce_secs);
            let pending_watch = Arc::clone(&self.pending_watch);

            let watcher_res =
                notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
                    let Ok(event) = res else {
                        return;
                    };
                    if event.paths.iter().all(|p| is_ignored_watch_path(p)) {
                        return;
                    }
                    if let Ok(mut map) = pending_watch.lock() {
                        map.insert(target_id.clone(), Instant::now() + debounce);
                    }
                });

            match watcher_res {
                Ok(mut w) => {
                    if w.watch(&wt_path, RecursiveMode::Recursive).is_ok() {
                        self.update_runtime(&target.id, |rt| rt.watcher_active = true);
                        watchers.push(w);
                    } else {
                        self.update_runtime(&target.id, |rt| rt.watcher_active = false);
                    }
                }
                Err(_) => {
                    self.update_runtime(&target.id, |rt| rt.watcher_active = false);
                }
            }
        }
        watchers
    }

    fn update_runtime(&self, target_id: &str, f: impl FnOnce(&mut TargetRuntime)) {
        if let Ok(mut guard) = self.runtimes.write() {
            if let Some(rt) = guard.get_mut(target_id) {
                f(rt);
            }
        }
    }

    fn append_history(&self, entry: HistoryEntry) {
        let Ok(mut hist) = self.history.lock() else {
            return;
        };
        hist.push_front(entry.clone());
        while hist.len() > MAX_HISTORY_ITEMS {
            hist.pop_back();
        }
        if let Some(parent) = self.history_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        // Compaction bornée si le fichier dépasse 256 Ko afin d'éviter une croissance disque infinie
        let needs_compact = fs::metadata(&self.history_path)
            .map(|m| m.len() > 262_144)
            .unwrap_or(false);
        if needs_compact {
            let mut buf = String::new();
            for item in hist.iter().rev() {
                if let Ok(line) = serde_json::to_string(item) {
                    buf.push_str(&line);
                    buf.push('\n');
                }
            }
            let tmp_path = self.history_path.with_extension("jsonl.tmp");
            if fs::write(&tmp_path, buf).is_ok() {
                let _ = fs::rename(&tmp_path, &self.history_path);
            }
        } else if let Ok(line) = serde_json::to_string(&entry) {
            if let Ok(mut file) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.history_path)
            {
                let _ = writeln!(file, "{line}");
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayLevel {
    Ok,
    Syncing,
    Paused,
    Alert,
}

fn initial_runtime(target: &SyncTarget) -> TargetRuntime {
    TargetRuntime {
        target_id: target.id.clone(),
        health: if target.paused {
            SyncHealth::Paused
        } else {
            SyncHealth::Idle
        },
        snapshot: None,
        last_sync_at: None,
        next_sync_at: None,
        last_message: "prêt".to_string(),
        last_stderr: None,
        last_duration_ms: None,
        remote_refresh_status: None,
        watcher_active: false,
    }
}

fn resolve_remote_for_target<'a>(
    cfg: &'a SyncConfig,
    target: &SyncTarget,
) -> Option<&'a RemoteServer> {
    if let Some(ref rid) = target.remote_server_id {
        if let Some(hit) = cfg.remotes.iter().find(|r| &r.id == rid) {
            return Some(hit);
        }
    }
    cfg.remotes.first()
}

pub fn is_ignored_watch_path(path: &Path) -> bool {
    let normalized = path.to_string_lossy().replace('\\', "/");
    for seg in [
        "/.git/",
        "/node_modules/",
        "/target/",
        "/.obsidian/workspace",
        "/.trash/",
        "/.idea/",
        "/.vscode/",
    ] {
        if normalized.contains(seg) {
            return true;
        }
    }
    normalized.ends_with(".tmp")
        || normalized.ends_with(".swp")
        || normalized.ends_with('~')
        || normalized.ends_with("/.git")
}

fn load_history_ring(path: &Path) -> VecDeque<HistoryEntry> {
    let Ok(raw) = fs::read_to_string(path) else {
        return VecDeque::new();
    };
    let mut ring = VecDeque::new();
    for line in raw.lines() {
        if let Ok(entry) = serde_json::from_str::<HistoryEntry>(line) {
            ring.push_front(entry);
            if ring.len() > MAX_HISTORY_ITEMS {
                ring.pop_back();
            }
        }
    }
    ring
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_noisy_editor_and_build_paths() {
        assert!(is_ignored_watch_path(Path::new(
            "/vault/.obsidian/workspace.json"
        )));
        assert!(is_ignored_watch_path(Path::new("/repo/.git/index.lock")));
        assert!(is_ignored_watch_path(Path::new("/repo/target/debug/app")));
        assert!(is_ignored_watch_path(Path::new("/vault/note.md.tmp")));
        assert!(!is_ignored_watch_path(Path::new(
            "/vault/04-Decisions/Registre.md"
        )));
    }
}
