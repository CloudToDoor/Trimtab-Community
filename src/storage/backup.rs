//! Sauvegarde atomique à chaud SQLite WAL (`VACUUM INTO`), export/import JSON portable
//! et sauvegarde/restauration complète des packs `/data/packs`.
//!
//! L'export JSON porte l'état de pilotage des projets et, depuis la V1.8.1, l'état propre à
//! l'instance ([`InstanceState`] : conditions acceptées, surcharges de feature flags, rapports
//! automatiques). Cette section est facultative : absente d'un export plus ancien ou destiné à
//! un non-administrateur, elle laisse l'état d'instance intact à la restauration.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::storage::{Database, StorageError};

pub const BACKUP_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupCounts {
    pub projects: usize,
    pub tasks: usize,
    pub task_evidences: usize,
    pub user_waits: usize,
    pub inbox_items: usize,
    pub audit_events: usize,
    pub radar_findings: usize,
    #[serde(default)]
    pub exec_runs: usize,
    #[serde(default)]
    pub instance_settings: usize,
    #[serde(default)]
    pub feature_flag_overrides: usize,
    #[serde(default)]
    pub trimtab_reports: usize,
    pub data_pack_files: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectRow {
    pub id: String,
    pub name: String,
    pub pack_id: String,
    pub pack_sha256: String,
    pub qdrant_prefix: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskRow {
    pub id: String,
    pub project_id: String,
    pub title: String,
    pub description: String,
    pub profile: String,
    pub state: String,
    pub previous_state: Option<String>,
    pub parent_task_id: Option<String>,
    pub owner_session: Option<String>,
    pub version: i64,
    pub domains_json: String,
    pub git_branch: Option<String>,
    pub base_commit: Option<String>,
    pub next_action: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub closed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_of: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskEvidenceRow {
    pub id: i64,
    pub project_id: String,
    pub task_id: String,
    pub gate_id: String,
    pub kind: String,
    pub status: String,
    pub summary: String,
    pub payload_json: String,
    pub source: String,
    pub verified_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserWaitRow {
    pub id: String,
    pub project_id: String,
    pub task_id: Option<String>,
    pub kind: String,
    pub blocking: i64,
    pub prompt: String,
    pub options_json: Option<String>,
    pub status: String,
    pub resolved_by_actor: Option<String>,
    pub resolved_by_role: Option<String>,
    pub resolution_note: Option<String>,
    pub created_at: String,
    pub resolved_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InboxItemRow {
    pub id: String,
    pub project_id: String,
    pub title: String,
    pub body: String,
    pub source: String,
    pub status: String,
    pub promoted_task_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEventRow {
    pub id: i64,
    pub project_id: String,
    pub entity_type: String,
    pub entity_id: String,
    pub action: String,
    pub actor: String,
    pub actor_role: String,
    pub pack_sha256: Option<String>,
    pub details_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RadarFindingRow {
    pub id: String,
    pub project_id: String,
    pub kind: String,
    pub source_provider: String,
    pub external_id: String,
    pub resource_id: Option<String>,
    pub title: String,
    pub url: String,
    pub category: String,
    pub tags_json: String,
    pub stars: Option<i64>,
    pub latest_release: Option<String>,
    pub published_at: Option<String>,
    pub summary: String,
    pub advisor_synthesis: String,
    pub advisory_only: i64,
    pub status: String,
    pub promoted_task_id: Option<String>,
    pub promoted_resource_id: Option<String>,
    pub exported_note_path: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecRunRow {
    pub id: String,
    pub project_id: String,
    pub task_id: String,
    pub wait_id: Option<String>,
    pub target_id: String,
    pub cwd: Option<String>,
    pub command: String,
    pub command_sha256: String,
    pub become_root: i64,
    pub classification: String,
    pub reason: String,
    pub timeout_secs: i64,
    pub status: String,
    pub requested_by: String,
    pub requested_by_role: String,
    pub approved_by: Option<String>,
    pub approved_by_role: Option<String>,
    pub rejection_reason: Option<String>,
    pub exit_code: Option<i64>,
    pub stdout_redacted: String,
    pub stderr_redacted: String,
    pub duration_ms: Option<i64>,
    pub created_at: String,
    pub approved_at: Option<String>,
    pub consumed_at: Option<String>,
    pub finished_at: Option<String>,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstanceSettingRow {
    pub key: String,
    pub value: String,
    pub updated_by: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeatureFlagOverrideRow {
    pub flag_key: String,
    pub enabled: i64,
    pub updated_by: String,
    pub updated_by_role: String,
    pub reason: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrimtabReportRow {
    pub id: String,
    pub kind: String,
    pub status: String,
    pub fingerprint: String,
    pub title: String,
    pub component: String,
    pub severity: String,
    pub trimtab_version: String,
    pub edition: String,
    pub body_markdown: String,
    pub redactions: i64,
    pub audit_json: String,
    pub project_id: Option<String>,
    pub task_id: Option<String>,
    pub duplicate_of: Option<String>,
    pub created_by: String,
    pub created_by_role: String,
    pub published_url: Option<String>,
    pub published_by: Option<String>,
    pub published_at: Option<String>,
    #[serde(default)]
    pub resolved_by: Option<String>,
    #[serde(default)]
    pub resolved_at: Option<String>,
    #[serde(default)]
    pub resolution_note: Option<String>,
    pub created_at: String,
}

/// État propre à l'instance, hors projets (V1.8.1) : conditions d'usage acceptées, surcharges
/// de feature flags et rapports automatiques. Il contient le texte des signalements de
/// sécurité : son export et sa restauration sont réservés à un administrateur d'instance.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstanceState {
    #[serde(default)]
    pub settings: Vec<InstanceSettingRow>,
    #[serde(default)]
    pub feature_flag_overrides: Vec<FeatureFlagOverrideRow>,
    #[serde(default)]
    pub reports: Vec<TrimtabReportRow>,
}

/// Instantané JSON portable et vérifiable de l'intégralité de l'état de pilotage Trimtab + `/data/packs`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupSnapshot {
    pub schema_version: u32,
    pub trimtab_version: String,
    pub exported_at_epoch_secs: u64,
    pub migrations: Vec<String>,
    pub counts: BackupCounts,
    pub projects: Vec<ProjectRow>,
    pub tasks: Vec<TaskRow>,
    pub task_evidences: Vec<TaskEvidenceRow>,
    pub user_waits: Vec<UserWaitRow>,
    pub inbox_items: Vec<InboxItemRow>,
    pub audit_events: Vec<AuditEventRow>,
    #[serde(default)]
    pub radar_findings: Vec<RadarFindingRow>,
    #[serde(default)]
    pub exec_runs: Vec<ExecRunRow>,
    #[serde(default)]
    pub data_packs: BTreeMap<String, String>,
    /// État d'instance (V1.8.1). `None` : la restauration n'y touche pas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<InstanceState>,
    pub payload_sha256: String,
}

impl BackupSnapshot {
    /// Même instantané sans l'état d'instance, empreinte recalculée : forme remise à un
    /// appelant qui n'est pas administrateur d'instance.
    pub fn without_instance_state(mut self) -> Result<Self, StorageError> {
        self.instance = None;
        self.counts.instance_settings = 0;
        self.counts.feature_flag_overrides = 0;
        self.counts.trimtab_reports = 0;
        self.payload_sha256 = compute_snapshot_checksum(&self)?;
        Ok(self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqliteBackupReport {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub integrity_ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreSummary {
    pub counts: BackupCounts,
    pub integrity_ok: bool,
    pub foreign_keys_ok: bool,
    pub data_packs_restored: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleBackupManifest {
    pub schema_version: u32,
    pub trimtab_version: String,
    pub created_at_epoch_secs: u64,
    pub output_dir: String,
    pub sqlite_file: String,
    pub sqlite_size_bytes: u64,
    pub sqlite_sha256: String,
    pub snapshot_file: String,
    pub snapshot_sha256: String,
    pub data_packs_dir: String,
    pub data_packs_files: Vec<String>,
    pub counts: BackupCounts,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleRestoreReport {
    pub bundle_dir: String,
    pub target_db_path: String,
    pub sqlite_sha256: String,
    pub integrity_ok: bool,
    pub data_packs_restored: usize,
    pub table_counts: BTreeMap<String, i64>,
}

impl Database {
    /// Exécute une sauvegarde atomique à chaud SQLite WAL via `VACUUM INTO`,
    /// vérifie `PRAGMA integrity_check`, calcule le SHA-256 et renomme atomiquement vers `dest`.
    pub fn backup_sqlite_to(&self, dest: &Path) -> Result<SqliteBackupReport, StorageError> {
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let tmp_path = sibling_temp_path(dest, "backup.tmp");
        if tmp_path.exists() {
            let _ = fs::remove_file(&tmp_path);
        }

        let tmp_str = tmp_path.to_str().ok_or_else(|| {
            StorageError::Backup("chemin de destination SQLite non UTF-8".to_string())
        })?;

        {
            let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
            conn.execute("VACUUM INTO ?1", [tmp_str])?;
        }

        let integrity_ok = match verify_sqlite_integrity(&tmp_path) {
            Ok(ok) => ok,
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
        };
        if !integrity_ok {
            let _ = fs::remove_file(&tmp_path);
            return Err(StorageError::Backup(
                "PRAGMA integrity_check a échoué sur le fichier de sauvegarde SQLite".to_string(),
            ));
        }

        let sha256 = sha256_file(&tmp_path)?;
        let size_bytes = fs::metadata(&tmp_path)?.len();
        atomic_replace_file(&tmp_path, dest)?;

        Ok(SqliteBackupReport {
            path: dest.display().to_string(),
            size_bytes,
            sha256,
            integrity_ok: true,
        })
    }

    /// Exporte un instantané JSON complet (tâches, preuves, attentes, inbox, audit, radar, exec,
    /// état d'instance + `/data/packs`).
    pub fn export_json_snapshot(
        &self,
        data_packs_dir: Option<&Path>,
    ) -> Result<BackupSnapshot, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;

        let migrations = {
            let mut stmt =
                conn.prepare("SELECT version FROM schema_migrations ORDER BY version")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            collect_rows(rows)?
        };

        let projects = {
            let mut stmt = conn.prepare(
                "SELECT id, name, pack_id, pack_sha256, qdrant_prefix, created_at, updated_at
                 FROM projects ORDER BY id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(ProjectRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    pack_id: r.get(2)?,
                    pack_sha256: r.get(3)?,
                    qdrant_prefix: r.get(4)?,
                    created_at: r.get(5)?,
                    updated_at: r.get(6)?,
                })
            })?;
            collect_rows(rows)?
        };

        let tasks = {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, title, description, profile, state, previous_state,
                        parent_task_id, owner_session, version, domains_json, git_branch,
                        base_commit, next_action, created_at, updated_at, closed_at,
                        close_reason, duplicate_of
                 FROM tasks ORDER BY project_id, id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(TaskRow {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    title: r.get(2)?,
                    description: r.get(3)?,
                    profile: r.get(4)?,
                    state: r.get(5)?,
                    previous_state: r.get(6)?,
                    parent_task_id: r.get(7)?,
                    owner_session: r.get(8)?,
                    version: r.get(9)?,
                    domains_json: r.get(10)?,
                    git_branch: r.get(11)?,
                    base_commit: r.get(12)?,
                    next_action: r.get(13)?,
                    created_at: r.get(14)?,
                    updated_at: r.get(15)?,
                    closed_at: r.get(16)?,
                    close_reason: r.get(17)?,
                    duplicate_of: r.get(18)?,
                })
            })?;
            collect_rows(rows)?
        };

        let task_evidences = {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, task_id, gate_id, kind, status, summary,
                        payload_json, source, verified_at
                 FROM task_evidences ORDER BY id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(TaskEvidenceRow {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    task_id: r.get(2)?,
                    gate_id: r.get(3)?,
                    kind: r.get(4)?,
                    status: r.get(5)?,
                    summary: r.get(6)?,
                    payload_json: r.get(7)?,
                    source: r.get(8)?,
                    verified_at: r.get(9)?,
                })
            })?;
            collect_rows(rows)?
        };

        let user_waits = {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, task_id, kind, blocking, prompt, options_json,
                        status, resolved_by_actor, resolved_by_role, resolution_note,
                        created_at, resolved_at
                 FROM user_waits ORDER BY project_id, id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(UserWaitRow {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    task_id: r.get(2)?,
                    kind: r.get(3)?,
                    blocking: r.get(4)?,
                    prompt: r.get(5)?,
                    options_json: r.get(6)?,
                    status: r.get(7)?,
                    resolved_by_actor: r.get(8)?,
                    resolved_by_role: r.get(9)?,
                    resolution_note: r.get(10)?,
                    created_at: r.get(11)?,
                    resolved_at: r.get(12)?,
                })
            })?;
            collect_rows(rows)?
        };

        let inbox_items = {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, title, body, source, status, promoted_task_id,
                        created_at, updated_at
                 FROM inbox_items ORDER BY project_id, id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(InboxItemRow {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    title: r.get(2)?,
                    body: r.get(3)?,
                    source: r.get(4)?,
                    status: r.get(5)?,
                    promoted_task_id: r.get(6)?,
                    created_at: r.get(7)?,
                    updated_at: r.get(8)?,
                })
            })?;
            collect_rows(rows)?
        };

        let audit_events = {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, entity_type, entity_id, action, actor,
                        actor_role, pack_sha256, details_json, created_at
                 FROM audit_events ORDER BY id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(AuditEventRow {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    entity_type: r.get(2)?,
                    entity_id: r.get(3)?,
                    action: r.get(4)?,
                    actor: r.get(5)?,
                    actor_role: r.get(6)?,
                    pack_sha256: r.get(7)?,
                    details_json: r.get(8)?,
                    created_at: r.get(9)?,
                })
            })?;
            collect_rows(rows)?
        };

        let radar_findings = {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, kind, source_provider, external_id, resource_id,
                        title, url, category, tags_json, stars, latest_release, published_at,
                        summary, advisor_synthesis, advisory_only, status, promoted_task_id,
                        promoted_resource_id, exported_note_path, created_at, updated_at
                 FROM radar_findings ORDER BY project_id, id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(RadarFindingRow {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    kind: r.get(2)?,
                    source_provider: r.get(3)?,
                    external_id: r.get(4)?,
                    resource_id: r.get(5)?,
                    title: r.get(6)?,
                    url: r.get(7)?,
                    category: r.get(8)?,
                    tags_json: r.get(9)?,
                    stars: r.get(10)?,
                    latest_release: r.get(11)?,
                    published_at: r.get(12)?,
                    summary: r.get(13)?,
                    advisor_synthesis: r.get(14)?,
                    advisory_only: r.get(15)?,
                    status: r.get(16)?,
                    promoted_task_id: r.get(17)?,
                    promoted_resource_id: r.get(18)?,
                    exported_note_path: r.get(19)?,
                    created_at: r.get(20)?,
                    updated_at: r.get(21)?,
                })
            })?;
            collect_rows(rows)?
        };

        let exec_runs = {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, task_id, wait_id, target_id, cwd, command, command_sha256,
                        become, classification, reason, timeout_secs, status, requested_by,
                        requested_by_role, approved_by, approved_by_role, rejection_reason,
                        exit_code, stdout_redacted, stderr_redacted, duration_ms, created_at,
                        approved_at, consumed_at, finished_at, expires_at
                 FROM exec_runs ORDER BY project_id, id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(ExecRunRow {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    task_id: r.get(2)?,
                    wait_id: r.get(3)?,
                    target_id: r.get(4)?,
                    cwd: r.get(5)?,
                    command: r.get(6)?,
                    command_sha256: r.get(7)?,
                    become_root: r.get(8)?,
                    classification: r.get(9)?,
                    reason: r.get(10)?,
                    timeout_secs: r.get(11)?,
                    status: r.get(12)?,
                    requested_by: r.get(13)?,
                    requested_by_role: r.get(14)?,
                    approved_by: r.get(15)?,
                    approved_by_role: r.get(16)?,
                    rejection_reason: r.get(17)?,
                    exit_code: r.get(18)?,
                    stdout_redacted: r.get(19)?,
                    stderr_redacted: r.get(20)?,
                    duration_ms: r.get(21)?,
                    created_at: r.get(22)?,
                    approved_at: r.get(23)?,
                    consumed_at: r.get(24)?,
                    finished_at: r.get(25)?,
                    expires_at: r.get(26)?,
                })
            })?;
            collect_rows(rows)?
        };

        let instance = read_instance_state(&conn)?;
        drop(conn);

        let data_packs = match data_packs_dir {
            Some(dir) => read_data_packs_tree(dir)?,
            None => BTreeMap::new(),
        };

        let counts = BackupCounts {
            projects: projects.len(),
            tasks: tasks.len(),
            task_evidences: task_evidences.len(),
            user_waits: user_waits.len(),
            inbox_items: inbox_items.len(),
            audit_events: audit_events.len(),
            radar_findings: radar_findings.len(),
            exec_runs: exec_runs.len(),
            instance_settings: instance.settings.len(),
            feature_flag_overrides: instance.feature_flag_overrides.len(),
            trimtab_reports: instance.reports.len(),
            data_pack_files: data_packs.len(),
        };

        let mut snapshot = BackupSnapshot {
            schema_version: BACKUP_SCHEMA_VERSION,
            trimtab_version: env!("CARGO_PKG_VERSION").to_string(),
            exported_at_epoch_secs: now_epoch_secs(),
            migrations,
            counts,
            projects,
            tasks,
            task_evidences,
            user_waits,
            inbox_items,
            audit_events,
            radar_findings,
            exec_runs,
            data_packs,
            instance: Some(instance),
            payload_sha256: String::new(),
        };
        snapshot.payload_sha256 = compute_snapshot_checksum(&snapshot)?;
        Ok(snapshot)
    }

    /// Importe atomiquement un `BackupSnapshot` dans SQLite (transaction unique + contrôle FK + `sqlite_sequence`)
    /// et restaure optionnellement les fichiers `/data/packs`.
    pub fn import_json_snapshot(
        &self,
        snapshot: &BackupSnapshot,
        data_packs_dir: Option<&Path>,
        replace: bool,
    ) -> Result<RestoreSummary, StorageError> {
        if snapshot.schema_version != BACKUP_SCHEMA_VERSION {
            return Err(StorageError::Backup(format!(
                "version de schéma backup non supportée : {} (attendu : {})",
                snapshot.schema_version, BACKUP_SCHEMA_VERSION
            )));
        }
        if snapshot.payload_sha256.trim().is_empty() || !snapshot_checksum_matches(snapshot)? {
            return Err(StorageError::Backup(
                "checksum SHA-256 du snapshot JSON manquant ou invalide (archive corrompue ou altérée)"
                    .to_string(),
            ));
        }

        // Validation stricte des chemins de packs avant toute écriture disque (anti-path-traversal).
        for rel in snapshot.data_packs.keys() {
            validate_pack_relative_path(rel)?;
        }

        let mut conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        // SQLite exige que PRAGMA foreign_keys soit désactivé HORS transaction pour importer
        // librement des références parent/enfant, puis vérifié par PRAGMA foreign_key_check avant commit.
        conn.pragma_update(None, "foreign_keys", "OFF")?;

        let tx_res = (|| -> Result<(), StorageError> {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if replace {
                tx.execute("DELETE FROM task_symbol_links", [])?;
                tx.execute("DELETE FROM code_cross_edges", [])?;
                tx.execute("DELETE FROM vault_chunks", [])?;
                tx.execute("DELETE FROM vault_notes_cache", [])?;
                tx.execute("DELETE FROM vault_sync_state", [])?;
                tx.execute("DELETE FROM exec_runs", [])?;
                tx.execute("DELETE FROM radar_findings", [])?;
                tx.execute("DELETE FROM audit_events", [])?;
                tx.execute("DELETE FROM inbox_items", [])?;
                tx.execute("DELETE FROM user_waits", [])?;
                tx.execute("DELETE FROM task_evidences", [])?;
                tx.execute("DELETE FROM tasks", [])?;
                tx.execute("DELETE FROM projects", [])?;
                let _ = tx.execute(
                    "DELETE FROM sqlite_sequence WHERE name IN ('task_evidences', 'audit_events')",
                    [],
                );
            }

            for p in &snapshot.projects {
                tx.execute(
                    "INSERT OR REPLACE INTO projects
                        (id, name, pack_id, pack_sha256, qdrant_prefix, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        p.id,
                        p.name,
                        p.pack_id,
                        p.pack_sha256,
                        p.qdrant_prefix,
                        p.created_at,
                        p.updated_at,
                    ],
                )?;
            }

            for t in &snapshot.tasks {
                tx.execute(
                    "INSERT OR REPLACE INTO tasks
                        (id, project_id, title, description, profile, state, previous_state,
                         parent_task_id, owner_session, version, domains_json, git_branch,
                         base_commit, next_action, created_at, updated_at, closed_at,
                         close_reason, duplicate_of)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
                    params![
                        t.id,
                        t.project_id,
                        t.title,
                        t.description,
                        t.profile,
                        t.state,
                        t.previous_state,
                        t.parent_task_id,
                        t.owner_session,
                        t.version,
                        t.domains_json,
                        t.git_branch,
                        t.base_commit,
                        t.next_action,
                        t.created_at,
                        t.updated_at,
                        t.closed_at,
                        t.close_reason,
                        t.duplicate_of,
                    ],
                )?;
            }

            for ev in &snapshot.task_evidences {
                tx.execute(
                    "INSERT OR REPLACE INTO task_evidences
                        (id, project_id, task_id, gate_id, kind, status, summary,
                         payload_json, source, verified_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        ev.id,
                        ev.project_id,
                        ev.task_id,
                        ev.gate_id,
                        ev.kind,
                        ev.status,
                        ev.summary,
                        ev.payload_json,
                        ev.source,
                        ev.verified_at,
                    ],
                )?;
            }

            for w in &snapshot.user_waits {
                tx.execute(
                    "INSERT OR REPLACE INTO user_waits
                        (id, project_id, task_id, kind, blocking, prompt, options_json,
                         status, resolved_by_actor, resolved_by_role, resolution_note,
                         created_at, resolved_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    params![
                        w.id,
                        w.project_id,
                        w.task_id,
                        w.kind,
                        w.blocking,
                        w.prompt,
                        w.options_json,
                        w.status,
                        w.resolved_by_actor,
                        w.resolved_by_role,
                        w.resolution_note,
                        w.created_at,
                        w.resolved_at,
                    ],
                )?;
            }

            for item in &snapshot.inbox_items {
                tx.execute(
                    "INSERT OR REPLACE INTO inbox_items
                        (id, project_id, title, body, source, status, promoted_task_id,
                         created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        item.id,
                        item.project_id,
                        item.title,
                        item.body,
                        item.source,
                        item.status,
                        item.promoted_task_id,
                        item.created_at,
                        item.updated_at,
                    ],
                )?;
            }

            for a in &snapshot.audit_events {
                tx.execute(
                    "INSERT OR REPLACE INTO audit_events
                        (id, project_id, entity_type, entity_id, action, actor,
                         actor_role, pack_sha256, details_json, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        a.id,
                        a.project_id,
                        a.entity_type,
                        a.entity_id,
                        a.action,
                        a.actor,
                        a.actor_role,
                        a.pack_sha256,
                        a.details_json,
                        a.created_at,
                    ],
                )?;
            }

            for rf in &snapshot.radar_findings {
                tx.execute(
                    "INSERT OR REPLACE INTO radar_findings
                        (id, project_id, kind, source_provider, external_id, resource_id,
                         title, url, category, tags_json, stars, latest_release, published_at,
                         summary, advisor_synthesis, advisory_only, status, promoted_task_id,
                         promoted_resource_id, exported_note_path, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
                    params![
                        rf.id,
                        rf.project_id,
                        rf.kind,
                        rf.source_provider,
                        rf.external_id,
                        rf.resource_id,
                        rf.title,
                        rf.url,
                        rf.category,
                        rf.tags_json,
                        rf.stars,
                        rf.latest_release,
                        rf.published_at,
                        rf.summary,
                        rf.advisor_synthesis,
                        rf.advisory_only,
                        rf.status,
                        rf.promoted_task_id,
                        rf.promoted_resource_id,
                        rf.exported_note_path,
                        rf.created_at,
                        rf.updated_at,
                    ],
                )?;
            }

            for er in &snapshot.exec_runs {
                tx.execute(
                    "INSERT OR REPLACE INTO exec_runs
                        (id, project_id, task_id, wait_id, target_id, cwd, command, command_sha256,
                         become, classification, reason, timeout_secs, status, requested_by,
                         requested_by_role, approved_by, approved_by_role, rejection_reason,
                         exit_code, stdout_redacted, stderr_redacted, duration_ms, created_at,
                         approved_at, consumed_at, finished_at, expires_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27)",
                    params![
                        er.id,
                        er.project_id,
                        er.task_id,
                        er.wait_id,
                        er.target_id,
                        er.cwd,
                        er.command,
                        er.command_sha256,
                        er.become_root,
                        er.classification,
                        er.reason,
                        er.timeout_secs,
                        er.status,
                        er.requested_by,
                        er.requested_by_role,
                        er.approved_by,
                        er.approved_by_role,
                        er.rejection_reason,
                        er.exit_code,
                        er.stdout_redacted,
                        er.stderr_redacted,
                        er.duration_ms,
                        er.created_at,
                        er.approved_at,
                        er.consumed_at,
                        er.finished_at,
                        er.expires_at,
                    ],
                )?;
            }

            if let Some(instance) = &snapshot.instance {
                import_instance_state(&tx, instance, replace)?;
            }

            sync_autoincrement_sequence(&tx, "task_evidences")?;
            sync_autoincrement_sequence(&tx, "audit_events")?;

            let fk_violations: i64 = {
                let mut stmt = tx.prepare("PRAGMA foreign_key_check;")?;
                let rows = stmt.query_map([], |_r| Ok(1_i64))?;
                let mut count = 0_i64;
                for r in rows {
                    count += r?;
                }
                count
            };
            if fk_violations > 0 {
                return Err(StorageError::Backup(format!(
                    "échec d'intégrité référentielle lors de la restauration ({fk_violations} violation(s) FK)"
                )));
            }

            tx.commit()?;
            Ok(())
        })();

        // Réactivation inconditionnelle des clés étrangères.
        let _ = conn.pragma_update(None, "foreign_keys", "ON");
        tx_res?;

        let integrity: String = conn.query_row("PRAGMA integrity_check;", [], |r| r.get(0))?;
        if integrity != "ok" {
            return Err(StorageError::Backup(format!(
                "PRAGMA integrity_check post-restauration non conforme : {integrity}"
            )));
        }
        drop(conn);

        let data_packs_restored = match data_packs_dir {
            Some(dir) if !snapshot.data_packs.is_empty() => {
                write_data_packs_tree(dir, &snapshot.data_packs)?
            }
            _ => 0,
        };

        Ok(RestoreSummary {
            counts: BackupCounts {
                projects: snapshot.projects.len(),
                tasks: snapshot.tasks.len(),
                task_evidences: snapshot.task_evidences.len(),
                user_waits: snapshot.user_waits.len(),
                inbox_items: snapshot.inbox_items.len(),
                audit_events: snapshot.audit_events.len(),
                radar_findings: snapshot.radar_findings.len(),
                exec_runs: snapshot.exec_runs.len(),
                instance_settings: instance_count(snapshot, |i| i.settings.len()),
                feature_flag_overrides: instance_count(snapshot, |i| {
                    i.feature_flag_overrides.len()
                }),
                trimtab_reports: instance_count(snapshot, |i| i.reports.len()),
                data_pack_files: data_packs_restored,
            },
            integrity_ok: true,
            foreign_keys_ok: true,
            data_packs_restored,
        })
    }
}

/// Crée un dossier de sauvegarde complet et vérifié :
/// - `trimtab.db` (sauvegarde atomique à chaud `VACUUM INTO`)
/// - `snapshot.json` (export JSON portable avec checksum)
/// - `data_packs/` (copie des packs modifiables `/data/packs`)
/// - `manifest.json` (empreintes SHA-256 et compteurs)
pub fn create_backup_bundle(
    db: &Database,
    data_packs_dir: Option<&Path>,
    output_dir: &Path,
) -> Result<BundleBackupManifest, StorageError> {
    fs::create_dir_all(output_dir)?;

    let sqlite_dest = output_dir.join("trimtab.db");
    let sqlite_report = db.backup_sqlite_to(&sqlite_dest)?;

    let snapshot = db.export_json_snapshot(data_packs_dir)?;
    let snapshot_dest = output_dir.join("snapshot.json");
    let snapshot_json = serde_json::to_string_pretty(&snapshot)
        .map_err(|e| StorageError::Backup(format!("sérialisation snapshot JSON : {e}")))?;
    write_file_atomic(&snapshot_dest, snapshot_json.as_bytes())?;
    let snapshot_sha256 = sha256_file(&snapshot_dest)?;

    let packs_dest = output_dir.join("data_packs");
    let data_packs_files = if !snapshot.data_packs.is_empty() {
        write_data_packs_tree(&packs_dest, &snapshot.data_packs)?;
        snapshot.data_packs.keys().cloned().collect()
    } else {
        Vec::new()
    };

    let manifest = BundleBackupManifest {
        schema_version: BACKUP_SCHEMA_VERSION,
        trimtab_version: env!("CARGO_PKG_VERSION").to_string(),
        created_at_epoch_secs: now_epoch_secs(),
        output_dir: output_dir.display().to_string(),
        sqlite_file: "trimtab.db".to_string(),
        sqlite_size_bytes: sqlite_report.size_bytes,
        sqlite_sha256: sqlite_report.sha256,
        snapshot_file: "snapshot.json".to_string(),
        snapshot_sha256,
        data_packs_dir: "data_packs".to_string(),
        data_packs_files,
        counts: snapshot.counts,
    };

    let manifest_json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| StorageError::Backup(format!("sérialisation manifest.json : {e}")))?;
    write_file_atomic(&output_dir.join("manifest.json"), manifest_json.as_bytes())?;

    Ok(manifest)
}

/// Restaure atomiquement un fichier SQLite `.db` vérifié vers `target_db_path`,
/// nettoie les journaux `-wal`/`-shm` obsolètes et vérifie l'intégrité à la réouverture.
pub fn restore_sqlite_file(
    backup_path: &Path,
    target_db_path: &Path,
) -> Result<SqliteBackupReport, StorageError> {
    if !backup_path.is_file() {
        return Err(StorageError::Backup(format!(
            "fichier de sauvegarde SQLite introuvable : {}",
            backup_path.display()
        )));
    }
    if !verify_sqlite_integrity(backup_path)? {
        return Err(StorageError::Backup(format!(
            "PRAGMA integrity_check a échoué sur {}",
            backup_path.display()
        )));
    }
    verify_trimtab_schema(backup_path)?;

    let sha256 = sha256_file(backup_path)?;
    let size_bytes = fs::metadata(backup_path)?.len();

    if let Some(parent) = target_db_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let tmp_target = sibling_temp_path(target_db_path, "restore.tmp");
    fs::copy(backup_path, &tmp_target)?;
    if let Ok(f) = File::open(&tmp_target) {
        let _ = f.sync_all();
    }

    remove_wal_sidecars(target_db_path);
    atomic_replace_file(&tmp_target, target_db_path)?;

    let reopened = Database::open(target_db_path)?;
    reopened.health_check()?;

    Ok(SqliteBackupReport {
        path: target_db_path.display().to_string(),
        size_bytes,
        sha256,
        integrity_ok: true,
    })
}

/// Restaure un bundle complet (`manifest.json` + `trimtab.db` + `data_packs/`),
/// en vérifiant l'empreinte SHA-256 avant toute écriture.
pub fn restore_backup_bundle(
    bundle_dir: &Path,
    target_db_path: &Path,
    target_data_packs_dir: Option<&Path>,
) -> Result<BundleRestoreReport, StorageError> {
    let manifest_path = bundle_dir.join("manifest.json");
    let raw_manifest = fs::read_to_string(&manifest_path).map_err(|e| {
        StorageError::Backup(format!(
            "manifest.json illisible dans {} : {e}",
            bundle_dir.display()
        ))
    })?;
    let manifest: BundleBackupManifest = serde_json::from_str(&raw_manifest)
        .map_err(|e| StorageError::Backup(format!("manifest.json invalide : {e}")))?;

    validate_bundle_rel_entry(&manifest.sqlite_file, "sqlite_file")?;
    validate_bundle_rel_entry(&manifest.data_packs_dir, "data_packs_dir")?;

    let sqlite_src = bundle_dir.join(&manifest.sqlite_file);
    let actual_sha = sha256_file(&sqlite_src)?;
    if actual_sha != manifest.sqlite_sha256 {
        return Err(StorageError::Backup(format!(
            "empreinte SHA-256 divergente pour {} (attendu {}, obtenu {})",
            manifest.sqlite_file, manifest.sqlite_sha256, actual_sha
        )));
    }

    let report = restore_sqlite_file(&sqlite_src, target_db_path)?;

    let bundle_packs_dir = bundle_dir.join(&manifest.data_packs_dir);
    let data_packs_restored = match target_data_packs_dir {
        Some(dest) if bundle_packs_dir.is_dir() => {
            let tree = read_data_packs_tree(&bundle_packs_dir)?;
            write_data_packs_tree(dest, &tree)?
        }
        _ => 0,
    };

    let reopened = Database::open(target_db_path)?;
    let stats = reopened.storage_stats(target_db_path)?;

    Ok(BundleRestoreReport {
        bundle_dir: bundle_dir.display().to_string(),
        target_db_path: target_db_path.display().to_string(),
        sqlite_sha256: report.sha256,
        integrity_ok: report.integrity_ok,
        data_packs_restored,
        table_counts: stats.table_counts,
    })
}

fn collect_rows<T>(
    rows: rusqlite::MappedRows<'_, impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>>,
) -> Result<Vec<T>, StorageError> {
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn sync_autoincrement_sequence(
    tx: &rusqlite::Transaction<'_>,
    table: &str,
) -> Result<(), StorageError> {
    let max_sql = format!("SELECT COALESCE(MAX(id), 0) FROM {table}");
    let max_id: i64 = tx.query_row(&max_sql, [], |r| r.get(0))?;
    if max_id > 0 {
        let updated = tx.execute(
            "UPDATE sqlite_sequence SET seq = ?1 WHERE name = ?2",
            params![max_id, table],
        )?;
        if updated == 0 {
            tx.execute(
                "INSERT INTO sqlite_sequence (name, seq) VALUES (?1, ?2)",
                params![table, max_id],
            )?;
        }
    }
    Ok(())
}

fn instance_count(snapshot: &BackupSnapshot, count: impl Fn(&InstanceState) -> usize) -> usize {
    snapshot.instance.as_ref().map_or(0, count)
}

/// Lit l'état d'instance. Les trois tables sont bornées par construction : une ligne par
/// réglage, une par flag du catalogue, et des rapports soumis à quota et purgés.
fn read_instance_state(conn: &Connection) -> Result<InstanceState, StorageError> {
    let settings = {
        let mut stmt = conn.prepare(
            "SELECT key, value, updated_by, updated_at FROM instance_settings ORDER BY key",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(InstanceSettingRow {
                key: r.get(0)?,
                value: r.get(1)?,
                updated_by: r.get(2)?,
                updated_at: r.get(3)?,
            })
        })?;
        collect_rows(rows)?
    };
    let feature_flag_overrides = {
        let mut stmt = conn.prepare(
            "SELECT flag_key, enabled, updated_by, updated_by_role, reason, updated_at
             FROM feature_flag_overrides ORDER BY flag_key",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(FeatureFlagOverrideRow {
                flag_key: r.get(0)?,
                enabled: r.get(1)?,
                updated_by: r.get(2)?,
                updated_by_role: r.get(3)?,
                reason: r.get(4)?,
                updated_at: r.get(5)?,
            })
        })?;
        collect_rows(rows)?
    };
    let reports = {
        let mut stmt = conn.prepare(
            "SELECT id, kind, status, fingerprint, title, component, severity, trimtab_version,
                    edition, body_markdown, redactions, audit_json, project_id, task_id,
                    duplicate_of, created_by, created_by_role, published_url, published_by,
                    published_at, resolved_by, resolved_at, resolution_note, created_at
             FROM trimtab_reports ORDER BY id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(TrimtabReportRow {
                id: r.get(0)?,
                kind: r.get(1)?,
                status: r.get(2)?,
                fingerprint: r.get(3)?,
                title: r.get(4)?,
                component: r.get(5)?,
                severity: r.get(6)?,
                trimtab_version: r.get(7)?,
                edition: r.get(8)?,
                body_markdown: r.get(9)?,
                redactions: r.get(10)?,
                audit_json: r.get(11)?,
                project_id: r.get(12)?,
                task_id: r.get(13)?,
                duplicate_of: r.get(14)?,
                created_by: r.get(15)?,
                created_by_role: r.get(16)?,
                published_url: r.get(17)?,
                published_by: r.get(18)?,
                published_at: r.get(19)?,
                resolved_by: r.get(20)?,
                resolved_at: r.get(21)?,
                resolution_note: r.get(22)?,
                created_at: r.get(23)?,
            })
        })?;
        collect_rows(rows)?
    };
    Ok(InstanceState {
        settings,
        feature_flag_overrides,
        reports,
    })
}

/// Restaure l'état d'instance dans la transaction d'import. Les contraintes `CHECK` du schéma
/// refusent toute valeur hors domaine (type, statut, sévérité, booléen), ce qui annule l'import.
fn import_instance_state(
    tx: &rusqlite::Transaction<'_>,
    instance: &InstanceState,
    replace: bool,
) -> Result<(), StorageError> {
    if replace {
        tx.execute("DELETE FROM trimtab_reports", [])?;
        tx.execute("DELETE FROM feature_flag_overrides", [])?;
        tx.execute("DELETE FROM instance_settings", [])?;
    }
    for setting in &instance.settings {
        tx.execute(
            "INSERT OR REPLACE INTO instance_settings (key, value, updated_by, updated_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                setting.key,
                setting.value,
                setting.updated_by,
                setting.updated_at
            ],
        )?;
    }
    for flag in &instance.feature_flag_overrides {
        tx.execute(
            "INSERT OR REPLACE INTO feature_flag_overrides
                (flag_key, enabled, updated_by, updated_by_role, reason, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                flag.flag_key,
                flag.enabled,
                flag.updated_by,
                flag.updated_by_role,
                flag.reason,
                flag.updated_at,
            ],
        )?;
    }
    for report in &instance.reports {
        tx.execute(
            "INSERT OR REPLACE INTO trimtab_reports
                (id, kind, status, fingerprint, title, component, severity, trimtab_version,
                 edition, body_markdown, redactions, audit_json, project_id, task_id,
                 duplicate_of, created_by, created_by_role, published_url, published_by,
                 published_at, resolved_by, resolved_at, resolution_note, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                     ?18, ?19, ?20, ?21, ?22, ?23, ?24)",
            params![
                report.id,
                report.kind,
                report.status,
                report.fingerprint,
                report.title,
                report.component,
                report.severity,
                report.trimtab_version,
                report.edition,
                report.body_markdown,
                report.redactions,
                report.audit_json,
                report.project_id,
                report.task_id,
                report.duplicate_of,
                report.created_by,
                report.created_by_role,
                report.published_url,
                report.published_by,
                report.published_at,
                report.resolved_by,
                report.resolved_at,
                report.resolution_note,
                report.created_at,
            ],
        )?;
    }
    Ok(())
}

/// Empreinte du contenu d'un instantané. L'état d'instance n'y entre que s'il est présent :
/// un export antérieur à la V1.8.1 garde donc la même empreinte.
fn compute_snapshot_checksum(snapshot: &BackupSnapshot) -> Result<String, StorageError> {
    checksum_of(snapshot, true)
}

/// Vérifie l'empreinte portée par l'instantané, en acceptant aussi la forme des exports
/// antérieurs à la V1.7.0, calculée sans `exec_runs`.
fn snapshot_checksum_matches(snapshot: &BackupSnapshot) -> Result<bool, StorageError> {
    if checksum_of(snapshot, true)? == snapshot.payload_sha256 {
        return Ok(true);
    }
    let legacy_shape = snapshot.exec_runs.is_empty() && snapshot.instance.is_none();
    Ok(legacy_shape && checksum_of(snapshot, false)? == snapshot.payload_sha256)
}

fn checksum_of(snapshot: &BackupSnapshot, with_exec_runs: bool) -> Result<String, StorageError> {
    // Ordre d'insertion identique à celui des versions précédentes : l'empreinte ne dépend pas
    // de la façon dont serde_json ordonne les clés.
    let mut canonical = serde_json::Map::new();
    let mut put = |name: &str, value: serde_json::Result<serde_json::Value>| {
        let value = value.map_err(|e| {
            StorageError::Backup(format!("calcul checksum snapshot ({name}) : {e}"))
        })?;
        canonical.insert(name.to_string(), value);
        Ok::<(), StorageError>(())
    };
    put(
        "schema_version",
        serde_json::to_value(snapshot.schema_version),
    )?;
    put("projects", serde_json::to_value(&snapshot.projects))?;
    put("tasks", serde_json::to_value(&snapshot.tasks))?;
    put(
        "task_evidences",
        serde_json::to_value(&snapshot.task_evidences),
    )?;
    put("user_waits", serde_json::to_value(&snapshot.user_waits))?;
    put("inbox_items", serde_json::to_value(&snapshot.inbox_items))?;
    put("audit_events", serde_json::to_value(&snapshot.audit_events))?;
    put(
        "radar_findings",
        serde_json::to_value(&snapshot.radar_findings),
    )?;
    if with_exec_runs {
        put("exec_runs", serde_json::to_value(&snapshot.exec_runs))?;
    }
    put("data_packs", serde_json::to_value(&snapshot.data_packs))?;
    if let Some(instance) = &snapshot.instance {
        put("instance", serde_json::to_value(instance))?;
    }
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|e| StorageError::Backup(format!("calcul checksum snapshot : {e}")))?;
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Ok(hex::encode(hasher.finalize()))
}

fn verify_sqlite_integrity(path: &Path) -> Result<bool, StorageError> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let res: String = conn.query_row("PRAGMA integrity_check;", [], |r| r.get(0))?;
    Ok(res == "ok")
}

fn verify_trimtab_schema(path: &Path) -> Result<(), StorageError> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    const REQUIRED: &[&str] = &[
        "schema_migrations",
        "projects",
        "tasks",
        "task_evidences",
        "user_waits",
        "inbox_items",
        "audit_events",
    ];
    for table in REQUIRED {
        let exists: i64 = conn.query_row(
            "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [table],
            |r| r.get(0),
        )?;
        if exists == 0 {
            return Err(StorageError::Backup(format!(
                "base SQLite invalide : table Trimtab manquante '{table}'"
            )));
        }
    }
    Ok(())
}

fn read_data_packs_tree(root: &Path) -> Result<BTreeMap<String, String>, StorageError> {
    let mut out = BTreeMap::new();
    if !root.is_dir() {
        return Ok(out);
    }
    collect_yaml_files(root, root, &mut out)?;
    Ok(out)
}

fn collect_yaml_files(
    root: &Path,
    current: &Path,
    out: &mut BTreeMap<String, String>,
) -> Result<(), StorageError> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            collect_yaml_files(root, &path, out)?;
        } else if file_type.is_file() {
            let is_yaml = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml")
                });
            if !is_yaml {
                continue;
            }
            let rel = path
                .strip_prefix(root)
                .map_err(|e| StorageError::Backup(format!("chemin relatif pack invalide : {e}")))?;
            let rel_posix = rel
                .components()
                .filter_map(|c| match c {
                    Component::Normal(os) => os.to_str(),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/");
            validate_pack_relative_path(&rel_posix)?;
            let content = fs::read_to_string(&path)?;
            out.insert(rel_posix, content);
        }
    }
    Ok(())
}

fn write_data_packs_tree(
    dest_root: &Path,
    files: &BTreeMap<String, String>,
) -> Result<usize, StorageError> {
    fs::create_dir_all(dest_root)?;
    let mut count = 0;
    for (rel, content) in files {
        validate_pack_relative_path(rel)?;
        let mut cursor = dest_root.to_path_buf();
        for comp in Path::new(rel).components() {
            if let Component::Normal(seg) = comp {
                cursor.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&cursor) {
                    if meta.file_type().is_symlink() {
                        return Err(StorageError::Backup(format!(
                            "lien symbolique interdit dans data_packs lors de la restauration : '{rel}'"
                        )));
                    }
                }
            }
        }
        let target = dest_root.join(rel);
        write_file_atomic(&target, content.as_bytes())?;
        count += 1;
    }
    Ok(count)
}

fn validate_bundle_rel_entry(raw: &str, field: &str) -> Result<(), StorageError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.contains(':')
    {
        return Err(StorageError::Backup(format!(
            "champ manifest '{field}' refusé (sécurité) : '{raw}'"
        )));
    }
    let path = Path::new(trimmed);
    let mut normals = 0usize;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => normals += 1,
            _ => {
                return Err(StorageError::Backup(format!(
                    "traversal interdit dans manifest '{field}' : '{raw}'"
                )));
            }
        }
    }
    if normals == 0 {
        return Err(StorageError::Backup(format!(
            "champ manifest '{field}' vide"
        )));
    }
    Ok(())
}

fn validate_pack_relative_path(rel: &str) -> Result<(), StorageError> {
    if rel.trim().is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.contains('\0')
        || rel.contains(':')
    {
        return Err(StorageError::Backup(format!(
            "chemin de pack refusé (sécurité) : '{rel}'"
        )));
    }
    let path = Path::new(rel);
    let mut normal_segments = 0usize;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => normal_segments += 1,
            _ => {
                return Err(StorageError::Backup(format!(
                    "traversal interdit dans chemin de pack : '{rel}'"
                )));
            }
        }
    }
    if normal_segments == 0 {
        return Err(StorageError::Backup(format!(
            "chemin de pack vide : '{rel}'"
        )));
    }
    let is_yaml = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"));
    if !is_yaml {
        return Err(StorageError::Backup(format!(
            "extension de pack non autorisée (attendu .yaml/.yml) : '{rel}'"
        )));
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<String, StorageError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 16_384];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

fn sibling_temp_path(target: &Path, suffix: &str) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".");
    os.push(suffix);
    PathBuf::from(os)
}

fn write_file_atomic(dest: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = sibling_temp_path(dest, "tmp");
    fs::write(&tmp, bytes)?;
    if let Ok(f) = File::open(&tmp) {
        let _ = f.sync_all();
    }
    atomic_replace_file(&tmp, dest)
}

fn atomic_replace_file(src_tmp: &Path, dest: &Path) -> Result<(), StorageError> {
    match fs::rename(src_tmp, dest) {
        Ok(()) => Ok(()),
        Err(err) => {
            // Sous Windows, `rename` échoue si `dest` existe déjà.
            if dest.exists() {
                fs::remove_file(dest)?;
                fs::rename(src_tmp, dest)?;
                Ok(())
            } else {
                Err(StorageError::Io(err))
            }
        }
    }
}

fn remove_wal_sidecars(db_path: &Path) {
    for ext in ["-wal", "-shm"] {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(ext);
        let sidecar = PathBuf::from(os);
        if sidecar.exists() {
            let _ = fs::remove_file(sidecar);
        }
    }
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
