pub mod backup;
pub mod protocol;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection};
use serde::Serialize;
use thiserror::Error;

use crate::pack::{LoadedPack, PackRegistry};

const MIGRATION_0001: &str = include_str!("../../migrations/0001_init.sql");
const MIGRATION_0002: &str = include_str!("../../migrations/0002_radar.sql");
const MIGRATION_0003: &str = include_str!("../../migrations/0003_visualizer_v14.sql");
const MIGRATION_0004: &str = include_str!("../../migrations/0004_exec_runs.sql");
const MIGRATION_0005: &str = include_str!("../../migrations/0005_licensing_reports.sql");
const MIGRATION_0006: &str = include_str!("../../migrations/0006_reindex_jobs.sql");
const MIGRATION_0007: &str = include_str!("../../migrations/0007_v1_10_lifecycle.sql");
const MIGRATION_0008: &str = include_str!("../../migrations/0008_v1_12_vault_git_cache.sql");
const MIGRATION_0009: &str = include_str!("../../migrations/0009_v1_19_hybrid_fts5.sql");
const MIGRATION_0010: &str =
    include_str!("../../migrations/0010_v1_20_graph_precision_and_timeline.sql");
const MIGRATION_0011: &str = include_str!("../../migrations/0011_v1_20_1_report_resolution.sql");

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("erreur SQLite : {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("erreur d'entrée/sortie sur le répertoire de base : {0}")]
    Io(#[from] std::io::Error),
    #[error("verrou interne SQLite empoisonné")]
    LockPoisoned,
    #[error("erreur sauvegarde/restauration : {0}")]
    Backup(String),
    #[error("base occupée par une écriture en cours")]
    Busy,
}

/// Métriques consolidées SQLite WAL pour la page d'administration (D015).
#[derive(Debug, Clone, Serialize)]
pub struct StorageStats {
    pub sqlite_version: String,
    pub journal_mode: String,
    pub foreign_keys: bool,
    pub db_size_bytes: u64,
    pub wal_size_bytes: u64,
    pub migrations: Vec<String>,
    pub table_counts: BTreeMap<String, i64>,
}

/// Compteurs détaillés d'un projet pour le tableau de bord et la page Admin.
#[derive(Debug, Clone, Serialize)]
pub struct ProjectMetrics {
    pub tasks_total: i64,
    pub tasks_active: i64,
    pub tasks_suspended: i64,
    pub tasks_closed: i64,
    pub waits_open: i64,
    pub waits_blocking_open: i64,
    pub inbox_open: i64,
    pub code_files: i64,
    pub code_symbols: i64,
    pub code_edges: i64,
    pub audit_events: i64,
}

/// Résultat d'un `PRAGMA wal_checkpoint(TRUNCATE)`.
#[derive(Debug, Clone, Serialize)]
pub struct WalCheckpointReport {
    pub busy: i64,
    pub log_frames: i64,
    pub checkpointed_frames: i64,
    pub db_size_bytes: u64,
    pub wal_size_bytes: u64,
}

/// Instantané agrégé des compteurs SQLite pour l'endpoint `/metrics` Prometheus (D015).
#[derive(Debug, Clone, Default)]
pub struct PrometheusSnapshot {
    pub tasks_by_project_state: Vec<(String, String, i64)>,
    pub waits_open_by_project_blocking: BTreeMap<(String, bool), i64>,
    pub inbox_open_by_project: BTreeMap<String, i64>,
    pub code_files_by_project: BTreeMap<String, i64>,
    pub code_symbols_by_project: BTreeMap<String, i64>,
    pub code_edges_by_project: BTreeMap<String, i64>,
    pub replication_jobs_by_project_status: Vec<(String, String, i64)>,
    pub repo_sync_states: Vec<(String, String, String)>,
    pub exec_runs_by_labels: Vec<(String, String, String, bool, String, i64)>,
    pub exec_pending_approvals_by_project: BTreeMap<String, i64>,
    pub exec_duration_by_project_target: Vec<(String, String, i64, f64)>,
    pub db_size_bytes: u64,
    pub wal_size_bytes: u64,
}
/// Accès SQLite partagé.
///
/// Toutes les écritures passent par une connexion unique protégée par un verrou. La sonde de
/// santé utilise sa propre connexion en lecture seule (V1.9.0) : un traitement long qui garde le
/// verrou principal (réindexation, sauvegarde) ne rend jamais `/healthz` muet.
#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
    probe: Option<Arc<Mutex<Connection>>>,
    journal_mode: Arc<str>,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let conn = Connection::open(path)?;
        configure_connection(&conn)?;
        run_migrations(&conn)?;
        let journal_mode = read_journal_mode(&conn)?;
        let probe = open_probe_connection(path)
            .ok()
            .map(|c| Arc::new(Mutex::new(c)));

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            probe,
            journal_mode: journal_mode.into(),
        })
    }

    /// Ouvre une base temporaire en mémoire (utile pour les tests unitaires).
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        configure_connection(&conn)?;
        run_migrations(&conn)?;
        let journal_mode = read_journal_mode(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            probe: None,
            journal_mode: journal_mode.into(),
        })
    }

    /// Synchronise les projets déclarés par les packs chargés dans la table `projects` (D011).
    pub fn sync_projects(&self, registry: &PackRegistry) -> Result<usize, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.unchecked_transaction()?;
        for pack in registry.projects.values() {
            upsert_project_tx(&tx, pack)?;
        }
        tx.commit()?;
        Ok(registry.len())
    }

    pub fn list_project_ids(&self) -> Result<Vec<String>, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut stmt = conn.prepare("SELECT id FROM projects ORDER BY id")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        Ok(ids)
    }

    /// Mode de journal relevé à l'ouverture (WAL est persistant dans le fichier) : aucune
    /// attente sur le verrou principal.
    pub fn journal_mode(&self) -> Result<String, StorageError> {
        Ok(self.journal_mode.to_string())
    }

    pub fn foreign_keys_enabled(&self) -> Result<bool, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let enabled: i64 = conn.query_row("PRAGMA foreign_keys;", [], |row| row.get(0))?;
        Ok(enabled == 1)
    }

    pub fn list_tables(&self) -> Result<Vec<String>, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut tables = Vec::new();
        for row in rows {
            tables.push(row?);
        }
        Ok(tables)
    }

    pub fn table_columns(&self, table: &str) -> Result<Vec<String>, StorageError> {
        if table.is_empty() || !table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(StorageError::Sqlite(rusqlite::Error::InvalidParameterName(
                table.to_string(),
            )));
        }
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let pragma = format!("PRAGMA table_info({table});");
        let mut stmt = conn.prepare(&pragma)?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
        let mut cols = Vec::new();
        for row in rows {
            cols.push(row?);
        }
        Ok(cols)
    }

    /// Collecte les statistiques SQLite WAL (tailles disque + compteurs par table).
    pub fn storage_stats(&self, db_path: &Path) -> Result<StorageStats, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let sqlite_version: String =
            conn.query_row("SELECT sqlite_version();", [], |row| row.get(0))?;
        let journal_mode: String = conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
        let fk: i64 = conn.query_row("PRAGMA foreign_keys;", [], |row| row.get(0))?;

        let mut stmt = conn.prepare("SELECT version FROM schema_migrations ORDER BY version")?;
        let mig_rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut migrations = Vec::new();
        for row in mig_rows {
            migrations.push(row?);
        }

        const KNOWN_TABLES: &[&str] = &[
            "projects",
            "tasks",
            "task_evidences",
            "user_waits",
            "inbox_items",
            "audit_events",
            "code_files",
            "code_symbols",
            "code_edges",
            "index_cursors",
            "repo_sync_state",
            "replication_jobs",
            "radar_findings",
            "vector_manifold_cache",
            "graph_analytics_cache",
            "community_labels_cache",
            "exec_runs",
            "instance_settings",
            "feature_flag_overrides",
            "trimtab_reports",
            "reindex_jobs",
            "reindex_settings",
            "vault_sync_state",
            "vault_notes_cache",
            "vault_chunks",
            "code_cross_edges",
            "task_symbol_links",
        ];
        let mut table_counts = BTreeMap::new();
        for tbl in KNOWN_TABLES {
            let sql = format!("SELECT COUNT(1) FROM {tbl}");
            let count: i64 = conn.query_row(&sql, [], |row| row.get(0)).unwrap_or(0);
            table_counts.insert((*tbl).to_string(), count);
        }

        let (db_size_bytes, wal_size_bytes) = file_and_wal_sizes(db_path);
        Ok(StorageStats {
            sqlite_version,
            journal_mode,
            foreign_keys: fk == 1,
            db_size_bytes,
            wal_size_bytes,
            migrations,
            table_counts,
        })
    }

    /// Collecte les compteurs opérationnels d'un projet donné (requêtes indexées).
    pub fn project_metrics(&self, project_id: &str) -> Result<ProjectMetrics, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let count_q = |sql: &str| -> Result<i64, StorageError> {
            Ok(conn.query_row(sql, [project_id], |r| r.get(0))?)
        };
        Ok(ProjectMetrics {
            tasks_total: count_q("SELECT COUNT(1) FROM tasks WHERE project_id = ?1")?,
            tasks_active: count_q(
                "SELECT COUNT(1) FROM tasks WHERE project_id = ?1 AND state NOT IN ('suspendue', 'clos', 'annulee')",
            )?,
            tasks_suspended: count_q(
                "SELECT COUNT(1) FROM tasks WHERE project_id = ?1 AND state = 'suspendue'",
            )?,
            tasks_closed: count_q(
                "SELECT COUNT(1) FROM tasks WHERE project_id = ?1 AND state = 'clos'",
            )?,
            waits_open: count_q(
                "SELECT COUNT(1) FROM user_waits WHERE project_id = ?1 AND status = 'open'",
            )?,
            waits_blocking_open: count_q(
                "SELECT COUNT(1) FROM user_waits WHERE project_id = ?1 AND status = 'open' AND blocking = 1",
            )?,
            inbox_open: count_q(
                "SELECT COUNT(1) FROM inbox_items WHERE project_id = ?1 AND status IN ('new', 'triaged')",
            )?,
            code_files: count_q("SELECT COUNT(1) FROM code_files WHERE project_id = ?1")?,
            code_symbols: count_q("SELECT COUNT(1) FROM code_symbols WHERE project_id = ?1")?,
            code_edges: count_q("SELECT COUNT(1) FROM code_edges WHERE project_id = ?1")?,
            audit_events: count_q("SELECT COUNT(1) FROM audit_events WHERE project_id = ?1")?,
        })
    }

    /// Collecte en une passe les compteurs agrégés pour `/metrics` Prometheus (requêtes indexées, D015).
    pub fn prometheus_snapshot(&self, db_path: &Path) -> Result<PrometheusSnapshot, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut snap = PrometheusSnapshot::default();

        {
            let mut stmt = conn.prepare_cached(
                "SELECT project_id, state, COUNT(1)
                 FROM tasks
                 GROUP BY project_id, state
                 ORDER BY project_id, state",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })?;
            for row in rows {
                snap.tasks_by_project_state.push(row?);
            }
        }

        {
            let mut stmt = conn.prepare_cached(
                "SELECT project_id, blocking, COUNT(1)
                 FROM user_waits
                 WHERE status = 'open'
                 GROUP BY project_id, blocking",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? != 0,
                    r.get::<_, i64>(2)?,
                ))
            })?;
            for row in rows {
                let (proj, blocking, cnt) = row?;
                snap.waits_open_by_project_blocking
                    .insert((proj, blocking), cnt);
            }
        }

        fill_project_counts(
            &conn,
            "SELECT project_id, COUNT(1) FROM inbox_items WHERE status IN ('new', 'triaged') GROUP BY project_id",
            &mut snap.inbox_open_by_project,
        )?;
        fill_project_counts(
            &conn,
            "SELECT project_id, COUNT(1) FROM code_files GROUP BY project_id",
            &mut snap.code_files_by_project,
        )?;
        fill_project_counts(
            &conn,
            "SELECT project_id, COUNT(1) FROM code_symbols GROUP BY project_id",
            &mut snap.code_symbols_by_project,
        )?;
        fill_project_counts(
            &conn,
            "SELECT project_id, COUNT(1) FROM code_edges GROUP BY project_id",
            &mut snap.code_edges_by_project,
        )?;

        {
            let mut stmt = conn.prepare_cached(
                "SELECT project_id, status, COUNT(1)
                 FROM replication_jobs
                 GROUP BY project_id, status
                 ORDER BY project_id, status",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })?;
            for row in rows {
                snap.replication_jobs_by_project_status.push(row?);
            }
        }

        {
            let mut stmt = conn.prepare_cached(
                "SELECT project_id, repo_id, sync_status
                 FROM repo_sync_state
                 ORDER BY project_id, repo_id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for row in rows {
                snap.repo_sync_states.push(row?);
            }
        }

        {
            let mut stmt = conn.prepare_cached(
                "SELECT project_id, target_id, classification, become, status, COUNT(1)
                 FROM exec_runs
                 GROUP BY project_id, target_id, classification, become, status
                 ORDER BY project_id, target_id, classification, become, status",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)? != 0,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            })?;
            for row in rows {
                snap.exec_runs_by_labels.push(row?);
            }
        }

        fill_project_counts(
            &conn,
            "SELECT project_id, COUNT(1) FROM exec_runs WHERE status = 'pending_approval' GROUP BY project_id",
            &mut snap.exec_pending_approvals_by_project,
        )?;

        {
            let mut stmt = conn.prepare_cached(
                "SELECT project_id, target_id, COUNT(1), COALESCE(SUM(duration_ms), 0)
                 FROM exec_runs
                 WHERE duration_ms IS NOT NULL
                 GROUP BY project_id, target_id
                 ORDER BY project_id, target_id",
            )?;
            let rows = stmt.query_map([], |r| {
                let total_ms: i64 = r.get(3)?;
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    (total_ms as f64) / 1000.0,
                ))
            })?;
            for row in rows {
                snap.exec_duration_by_project_target.push(row?);
            }
        }

        drop(conn);
        let (db_size_bytes, wal_size_bytes) = file_and_wal_sizes(db_path);
        snap.db_size_bytes = db_size_bytes;
        snap.wal_size_bytes = wal_size_bytes;
        Ok(snap)
    }

    /// Force un checkpoint SQLite WAL (`TRUNCATE`) pour compacter le journal sur disque.
    pub fn wal_checkpoint_truncate(
        &self,
        db_path: &Path,
    ) -> Result<WalCheckpointReport, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let (busy, log_frames, checkpointed_frames): (i64, i64, i64) =
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
        drop(conn);
        let (db_size_bytes, wal_size_bytes) = file_and_wal_sizes(db_path);
        Ok(WalCheckpointReport {
            busy,
            log_frames,
            checkpointed_frames,
            db_size_bytes,
            wal_size_bytes,
        })
    }

    pub fn applied_migrations(&self) -> Result<Vec<String>, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut stmt = conn.prepare("SELECT version FROM schema_migrations ORDER BY version")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut versions = Vec::new();
        for row in rows {
            versions.push(row?);
        }
        Ok(versions)
    }

    /// Sonde de santé indépendante du verrou d'écriture : connexion dédiée en lecture seule sur
    /// le fichier, ou, pour une base en mémoire, essai du verrou sans attente (un verrou tenu
    /// prouve que le moteur travaille).
    pub fn health_check(&self) -> Result<(), StorageError> {
        let probe: i64 = if let Some(probe_conn) = &self.probe {
            let conn = probe_conn.lock().map_err(|_| StorageError::LockPoisoned)?;
            conn.query_row("SELECT COUNT(1) FROM schema_migrations;", [], |row| {
                row.get::<_, i64>(0)
            })
            .map(|n| i64::from(n > 0))?
        } else {
            match self.conn.try_lock() {
                Ok(conn) => conn.query_row("SELECT 1;", [], |row| row.get(0))?,
                Err(std::sync::TryLockError::WouldBlock) => 1,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(StorageError::LockPoisoned)
                }
            }
        };
        if probe == 1 {
            Ok(())
        } else {
            Err(StorageError::Sqlite(rusqlite::Error::InvalidQuery))
        }
    }

    /// Lecture courte qui n'attend jamais le verrou d'écriture : connexion de sonde si la base
    /// est un fichier, sinon essai du verrou principal (`StorageError::Busy` s'il est tenu).
    pub(crate) fn read_without_waiting<T>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T, rusqlite::Error>,
    ) -> Result<T, StorageError> {
        if let Some(probe_conn) = &self.probe {
            let conn = probe_conn.lock().map_err(|_| StorageError::LockPoisoned)?;
            return f(&conn).map_err(StorageError::from);
        }
        match self.conn.try_lock() {
            Ok(conn) => f(&conn).map_err(StorageError::from),
            Err(std::sync::TryLockError::WouldBlock) => Err(StorageError::Busy),
            Err(std::sync::TryLockError::Poisoned(_)) => Err(StorageError::LockPoisoned),
        }
    }

    /// Lit un réglage global d'instance sans jamais attendre le verrou d'écriture SQLite
    /// (connexion de sonde lecture seule, pour `/healthz` — V1.9.0).
    pub fn get_instance_setting_nonblocking(
        &self,
        key: &str,
    ) -> Result<Option<String>, StorageError> {
        self.read_without_waiting(|conn| {
            let mut stmt =
                conn.prepare_cached("SELECT value FROM instance_settings WHERE key = ?1")?;
            let mut rows = stmt.query([key])?;
            if let Some(row) = rows.next()? {
                Ok(Some(row.get(0)?))
            } else {
                Ok(None)
            }
        })
    }

    /// Lit un réglage global d'instance dans `instance_settings`.
    pub fn get_instance_setting(&self, key: &str) -> Result<Option<String>, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut stmt = conn.prepare_cached("SELECT value FROM instance_settings WHERE key = ?1")?;
        let mut rows = stmt.query([key])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row.get(0)?))
        } else {
            Ok(None)
        }
    }

    /// Enregistre ou met à jour un réglage global d'instance dans `instance_settings`.
    pub fn set_instance_setting(
        &self,
        key: &str,
        value: &str,
        updated_by: &str,
    ) -> Result<(), StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO instance_settings (key, value, updated_by, updated_at)
             VALUES (?1, ?2, ?3, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
             ON CONFLICT(key) DO UPDATE SET
                value = excluded.value,
                updated_by = excluded.updated_by,
                updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
            params![key, value, updated_by],
        )?;
        Ok(())
    }

    /// Supprime un réglage global d'instance de `instance_settings`.
    pub fn delete_instance_setting(&self, key: &str) -> Result<(), StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        conn.execute("DELETE FROM instance_settings WHERE key = ?1", [key])?;
        Ok(())
    }

    pub(crate) fn with_conn<T, E>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<StorageError>,
    {
        let mut conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        f(&mut conn)
    }
}

fn fill_project_counts(
    conn: &Connection,
    sql: &str,
    dest: &mut BTreeMap<String, i64>,
) -> Result<(), StorageError> {
    let mut stmt = conn.prepare_cached(sql)?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    for row in rows {
        let (proj, cnt) = row?;
        dest.insert(proj, cnt);
    }
    Ok(())
}

fn file_and_wal_sizes(db_path: &Path) -> (u64, u64) {
    let db_size = std::fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_size = std::fs::metadata(Path::new(&wal_os))
        .map(|m| m.len())
        .unwrap_or(0);
    (db_size, wal_size)
}

fn upsert_project_tx(
    tx: &rusqlite::Transaction<'_>,
    pack: &LoadedPack,
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO projects (id, name, pack_id, pack_sha256, qdrant_prefix)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            pack_id = excluded.pack_id,
            pack_sha256 = excluded.pack_sha256,
            qdrant_prefix = excluded.qdrant_prefix,
            updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
        params![
            pack.project_id,
            pack.manifest.name,
            pack.manifest.id,
            pack.sha256,
            pack.qdrant_prefix
        ],
    )?;
    Ok(())
}

fn read_journal_mode(conn: &Connection) -> Result<String, StorageError> {
    let mode: String = conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
    Ok(mode)
}

/// Connexion de sonde en lecture seule : elle lit l'instantané WAL validé sans jamais attendre
/// l'écrivain.
fn open_probe_connection(path: &Path) -> Result<Connection, StorageError> {
    let conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.pragma_update(None, "busy_timeout", 150)?;
    Ok(conn)
}

fn configure_connection(conn: &Connection) -> Result<(), StorageError> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000)?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    Ok(())
}

fn run_migrations(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        );",
    )?;

    let migrations: &[(&str, &str, bool)] = &[
        ("0001_init", MIGRATION_0001, false),
        ("0002_radar", MIGRATION_0002, false),
        ("0003_visualizer_v14", MIGRATION_0003, false),
        ("0004_exec_runs", MIGRATION_0004, false),
        ("0005_licensing_reports", MIGRATION_0005, false),
        ("0006_reindex_jobs", MIGRATION_0006, false),
        ("0007_v1_10_lifecycle", MIGRATION_0007, true),
        ("0008_v1_12_vault_git_cache", MIGRATION_0008, false),
        ("0009_v1_19_hybrid_fts5", MIGRATION_0009, false),
        (
            "0010_v1_20_graph_precision_and_timeline",
            MIGRATION_0010,
            false,
        ),
        ("0011_v1_20_1_report_resolution", MIGRATION_0011, true),
    ];
    for &(version, sql, needs_fk_off) in migrations {
        let exists: i64 = conn.query_row(
            "SELECT COUNT(1) FROM schema_migrations WHERE version = ?1",
            [version],
            |row| row.get(0),
        )?;
        if exists == 0 {
            if needs_fk_off {
                conn.pragma_update(None, "foreign_keys", "OFF")?;
            }
            let result = (|| -> Result<(), StorageError> {
                let tx = conn.unchecked_transaction()?;
                tx.execute_batch(sql)?;
                tx.execute(
                    "INSERT INTO schema_migrations (version) VALUES (?1)",
                    [version],
                )?;
                tx.commit()?;
                Ok(())
            })();
            if needs_fk_off {
                conn.pragma_update(None, "foreign_keys", "ON")?;
            }
            result?;
            if needs_fk_off {
                let violations: i64 =
                    conn.query_row("SELECT COUNT(1) FROM pragma_foreign_key_check", [], |row| {
                        row.get(0)
                    })?;
                if violations > 0 {
                    return Err(StorageError::Backup(format!(
                        "violation d'intégrité référentielle après migration {version} ({violations} ligne(s))"
                    )));
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Database, StorageError};

    /// V1.9.0 : un écrivain qui garde le verrou principal ne rend pas la sonde de santé muette.
    #[test]
    fn health_check_does_not_wait_for_the_write_lock() {
        let dir = tempdir().expect("tempdir");
        let db = Database::open(&dir.path().join("trimtab.db")).expect("open db");
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let holder = db.clone();
        let worker = std::thread::spawn(move || {
            holder
                .with_conn::<(), StorageError>(|_conn| {
                    let _ = locked_tx.send(());
                    std::thread::sleep(std::time::Duration::from_millis(1_500));
                    Ok(())
                })
                .expect("hold");
        });
        locked_rx.recv().expect("locked");
        let started = std::time::Instant::now();
        db.health_check().expect("health");
        assert_eq!(db.journal_mode().expect("mode").to_lowercase(), "wal");
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(200),
            "la sonde a attendu le verrou d'écriture : {elapsed:?}"
        );
        worker.join().expect("join");

        // Base en mémoire : verrou tenu = moteur occupé mais vivant.
        let mem = Database::open_in_memory().expect("mem");
        let holder = mem.clone();
        let (tx2, rx2) = std::sync::mpsc::channel();
        let w2 = std::thread::spawn(move || {
            holder
                .with_conn::<(), StorageError>(|_c| {
                    let _ = tx2.send(());
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    Ok(())
                })
                .expect("hold mem");
        });
        rx2.recv().expect("locked mem");
        let t = std::time::Instant::now();
        mem.health_check().expect("health mem");
        assert!(t.elapsed() < std::time::Duration::from_millis(200));
        assert!(matches!(
            mem.read_without_waiting(|c| c.query_row("SELECT 1", [], |r| r.get::<_, i64>(0))),
            Err(StorageError::Busy)
        ));
        w2.join().expect("join mem");
    }
    use rusqlite::params;
    use tempfile::tempdir;

    #[test]
    fn initializes_wal_multi_project_tables_and_columns() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("trimtab.db");
        let db = Database::open(&db_path).expect("open db");

        assert_eq!(
            db.journal_mode().expect("journal_mode").to_lowercase(),
            "wal"
        );
        assert!(db.foreign_keys_enabled().expect("fk"));
        db.health_check().expect("health");

        let tables = db.list_tables().expect("tables");
        let project_scoped_tables = [
            "audit_events",
            "code_edges",
            "code_files",
            "code_symbols",
            "community_labels_cache",
            "exec_runs",
            "graph_analytics_cache",
            "inbox_items",
            "index_cursors",
            "radar_findings",
            "replication_jobs",
            "repo_sync_state",
            "task_evidences",
            "tasks",
            "user_waits",
            "vector_manifold_cache",
        ];

        assert!(tables.iter().any(|t| t == "projects"));
        for table in project_scoped_tables {
            assert!(
                tables.iter().any(|t| t == table),
                "table manquante : {table}"
            );
            let cols = db.table_columns(table).expect("table_columns");
            assert!(
                cols.iter().any(|c| c == "project_id"),
                "colonne project_id manquante sur {table}"
            );
        }

        // Vérifie les colonnes D013 sur tasks (`owner_session` + `version`).
        let task_cols = db.table_columns("tasks").expect("tasks cols");
        assert!(task_cols.iter().any(|c| c == "owner_session"));
        assert!(task_cols.iter().any(|c| c == "version"));

        // Vérifie la contrainte SQLite D010 : un agent ne peut pas résoudre une user_wait bloquante.
        {
            let conn = db.conn.lock().expect("lock");
            conn.execute(
                "INSERT INTO projects (id, name, pack_id, pack_sha256, qdrant_prefix)
                 VALUES ('p1', 'Projet 1', 'pack-1', 'sha', 'trimtab_p1')",
                [],
            )
            .expect("insert project");
            let err = conn.execute(
                "INSERT INTO user_waits (id, project_id, kind, blocking, prompt, status, resolved_by_role)
                 VALUES ('W-1', 'p1', 'validation', 1, 'Confirmer ?', 'resolved', 'agent')",
                params![],
            );
            assert!(
                err.is_err(),
                "SQLite doit rejeter la résolution d'une user_wait bloquante par un agent"
            );
        }

        // Réouverture idempotente.
        let db2 = Database::open(&db_path).expect("reopen db");
        assert_eq!(
            db2.applied_migrations().expect("migrations"),
            vec![
                "0001_init".to_string(),
                "0002_radar".to_string(),
                "0003_visualizer_v14".to_string(),
                "0004_exec_runs".to_string(),
                "0005_licensing_reports".to_string(),
                "0006_reindex_jobs".to_string(),
                "0007_v1_10_lifecycle".to_string(),
                "0008_v1_12_vault_git_cache".to_string(),
                "0009_v1_19_hybrid_fts5".to_string(),
                "0010_v1_20_graph_precision_and_timeline".to_string(),
                "0011_v1_20_1_report_resolution".to_string(),
            ]
        );
    }
}
