use rusqlite::{params, OptionalExtension, Row, Transaction};

use crate::domain::{
    ActorContext, AuditEvent, CloseReason, EvidenceKind, EvidenceSource, EvidenceStatus, InboxItem,
    InboxStatus, RigourProfile, Task, TaskEvidence, TaskState, TaskSummary, UserWait, WaitKind,
    WaitStatus,
};
use crate::security::ActorRole;
use crate::storage::StorageError;

pub const MAX_LIST_LIMIT: usize = 200;

/// Entrée structurée pour consigner un événement immuable dans `audit_events`.
pub struct AuditEntry<'a> {
    pub project_id: &'a str,
    pub entity_type: &'a str,
    pub entity_id: &'a str,
    pub action: &'a str,
    pub actor: &'a ActorContext,
    pub pack_sha256: Option<&'a str>,
    pub details_json: &'a str,
}

pub fn clamp_limit(limit: usize) -> i64 {
    let bounded = limit.clamp(1, MAX_LIST_LIMIT);
    i64::try_from(bounded).unwrap_or(200)
}

pub fn next_scoped_id(
    tx: &Transaction<'_>,
    table: &str,
    project_id: &str,
    prefix: &str,
) -> Result<String, StorageError> {
    let sql = format!("SELECT COUNT(1) FROM {table} WHERE project_id = ?1");
    let count: i64 = tx.query_row(&sql, [project_id], |row| row.get(0))?;
    let mut seq = count.saturating_add(1);
    loop {
        let candidate = format!("{project_id}-{prefix}-{seq:04}");
        let exists_sql = format!("SELECT COUNT(1) FROM {table} WHERE id = ?1");
        let exists: i64 = tx.query_row(&exists_sql, [&candidate], |row| row.get(0))?;
        if exists == 0 {
            return Ok(candidate);
        }
        seq = seq.saturating_add(1);
    }
}

pub fn insert_audit(tx: &Transaction<'_>, entry: &AuditEntry<'_>) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO audit_events
            (project_id, entity_type, entity_id, action, actor, actor_role, pack_sha256, details_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            entry.project_id,
            entry.entity_type,
            entry.entity_id,
            entry.action,
            entry.actor.actor,
            entry.actor.role.as_str(),
            entry.pack_sha256,
            entry.details_json,
        ],
    )?;
    Ok(())
}

pub fn fetch_task(
    tx: &Transaction<'_>,
    project_id: &str,
    task_id: &str,
) -> Result<Option<Task>, StorageError> {
    let mut stmt = tx.prepare_cached(
        "SELECT id, project_id, title, description, profile, state, previous_state,
                parent_task_id, owner_session, version, domains_json, git_branch,
                base_commit, next_action, created_at, updated_at, closed_at,
                close_reason, duplicate_of
         FROM tasks
         WHERE project_id = ?1 AND id = ?2
         LIMIT 1",
    )?;
    stmt.query_row(params![project_id, task_id], map_task_row)
        .optional()
        .map_err(StorageError::from)
}

pub fn fetch_wait(
    tx: &Transaction<'_>,
    project_id: &str,
    wait_id: &str,
) -> Result<Option<UserWait>, StorageError> {
    let mut stmt = tx.prepare_cached(
        "SELECT id, project_id, task_id, kind, blocking, prompt, options_json,
                status, resolved_by_actor, resolved_by_role, resolution_note,
                created_at, resolved_at
         FROM user_waits
         WHERE project_id = ?1 AND id = ?2
         LIMIT 1",
    )?;
    stmt.query_row(params![project_id, wait_id], map_wait_row)
        .optional()
        .map_err(StorageError::from)
}

pub fn open_blocking_wait_ids(
    tx: &Transaction<'_>,
    project_id: &str,
    task_id: &str,
) -> Result<Vec<String>, StorageError> {
    let mut stmt = tx.prepare_cached(
        "SELECT id FROM user_waits
         WHERE project_id = ?1 AND task_id = ?2 AND blocking = 1 AND status = 'open'
         ORDER BY created_at ASC
         LIMIT 100",
    )?;
    let rows = stmt.query_map(params![project_id, task_id], |row| row.get::<_, String>(0))?;
    let mut ids = Vec::new();
    for row in rows {
        ids.push(row?);
    }
    Ok(ids)
}

pub fn latest_gate_status(
    tx: &Transaction<'_>,
    project_id: &str,
    task_id: &str,
    gate_id: &str,
) -> Result<EvidenceStatus, StorageError> {
    let mut stmt = tx.prepare_cached(
        "SELECT status FROM task_evidences
         WHERE project_id = ?1 AND task_id = ?2 AND gate_id = ?3
         ORDER BY id DESC
         LIMIT 1",
    )?;
    let raw: Option<String> = stmt
        .query_row(params![project_id, task_id, gate_id], |row| row.get(0))
        .optional()?;
    Ok(raw
        .as_deref()
        .and_then(EvidenceStatus::from_str_slug)
        .unwrap_or(EvidenceStatus::Pending))
}

pub fn map_task_row(row: &Row<'_>) -> rusqlite::Result<Task> {
    let profile_raw: String = row.get(4)?;
    let state_raw: String = row.get(5)?;
    let prev_raw: Option<String> = row.get(6)?;
    let domains_raw: String = row.get(10)?;

    let profile = RigourProfile::from_str_slug(&profile_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            format!("profil inconnu : {profile_raw}").into(),
        )
    })?;
    let state = TaskState::from_str_slug(&state_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            5,
            rusqlite::types::Type::Text,
            format!("état inconnu : {state_raw}").into(),
        )
    })?;
    let previous_state = match prev_raw {
        Some(raw) => Some(TaskState::from_str_slug(&raw).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                6,
                rusqlite::types::Type::Text,
                format!("état précédent inconnu : {raw}").into(),
            )
        })?),
        None => None,
    };
    let domains: Vec<String> = serde_json::from_str(&domains_raw).unwrap_or_default();

    let close_reason_raw: Option<String> = row.get(17)?;
    let close_reason = close_reason_raw
        .as_deref()
        .and_then(CloseReason::from_str_slug);

    Ok(Task {
        id: row.get(0)?,
        project_id: row.get(1)?,
        title: row.get(2)?,
        description: row.get(3)?,
        profile,
        state,
        previous_state,
        parent_task_id: row.get(7)?,
        owner_session: row.get(8)?,
        version: row.get(9)?,
        domains,
        git_branch: row.get(11)?,
        base_commit: row.get(12)?,
        next_action: row.get(13)?,
        created_at: row.get(14)?,
        updated_at: row.get(15)?,
        closed_at: row.get(16)?,
        close_reason,
        duplicate_of: row.get(18)?,
    })
}

pub fn map_task_summary_row(row: &Row<'_>) -> rusqlite::Result<TaskSummary> {
    let profile_raw: String = row.get(3)?;
    let state_raw: String = row.get(4)?;
    let prev_raw: Option<String> = row.get(5)?;
    let domains_raw: String = row.get(8)?;
    let close_reason_raw: Option<String> = row.get(12)?;

    let profile = RigourProfile::from_str_slug(&profile_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            format!("profil inconnu : {profile_raw}").into(),
        )
    })?;
    let state = TaskState::from_str_slug(&state_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            format!("état inconnu : {state_raw}").into(),
        )
    })?;
    let previous_state = match prev_raw {
        Some(raw) => Some(TaskState::from_str_slug(&raw).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                5,
                rusqlite::types::Type::Text,
                format!("état précédent inconnu : {raw}").into(),
            )
        })?),
        None => None,
    };
    let domains: Vec<String> = serde_json::from_str(&domains_raw).unwrap_or_default();
    let close_reason = close_reason_raw
        .as_deref()
        .and_then(CloseReason::from_str_slug);

    Ok(TaskSummary {
        id: row.get(0)?,
        project_id: row.get(1)?,
        title: row.get(2)?,
        profile,
        state,
        previous_state,
        owner_session: row.get(6)?,
        version: row.get(7)?,
        domains,
        next_action: row.get(9)?,
        updated_at: row.get(10)?,
        open_waits_count: row.get(11)?,
        close_reason,
        duplicate_of: row.get(13)?,
    })
}

pub fn map_evidence_row(row: &Row<'_>) -> rusqlite::Result<TaskEvidence> {
    let kind_raw: String = row.get(4)?;
    let status_raw: String = row.get(5)?;
    let source_raw: String = row.get(8)?;

    let kind = EvidenceKind::from_str_slug(&kind_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            format!("type de preuve inconnu : {kind_raw}").into(),
        )
    })?;
    let status = EvidenceStatus::from_str_slug(&status_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            5,
            rusqlite::types::Type::Text,
            format!("statut de preuve inconnu : {status_raw}").into(),
        )
    })?;
    let source = EvidenceSource::from_str_slug(&source_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            8,
            rusqlite::types::Type::Text,
            format!("source de preuve inconnue : {source_raw}").into(),
        )
    })?;

    Ok(TaskEvidence {
        id: row.get(0)?,
        project_id: row.get(1)?,
        task_id: row.get(2)?,
        gate_id: row.get(3)?,
        kind,
        status,
        summary: row.get(6)?,
        payload_json: row.get(7)?,
        source,
        verified_at: row.get(9)?,
    })
}

pub fn map_wait_row(row: &Row<'_>) -> rusqlite::Result<UserWait> {
    let kind_raw: String = row.get(3)?;
    let blocking_raw: i64 = row.get(4)?;
    let status_raw: String = row.get(7)?;
    let role_raw: Option<String> = row.get(9)?;

    let kind = WaitKind::from_str_slug(&kind_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            format!("type d'attente inconnu : {kind_raw}").into(),
        )
    })?;
    let status = WaitStatus::from_str_slug(&status_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            7,
            rusqlite::types::Type::Text,
            format!("statut d'attente inconnu : {status_raw}").into(),
        )
    })?;
    let resolved_by_role = role_raw.as_deref().and_then(ActorRole::from_str_slug);

    Ok(UserWait {
        id: row.get(0)?,
        project_id: row.get(1)?,
        task_id: row.get(2)?,
        kind,
        blocking: blocking_raw == 1,
        prompt: row.get(5)?,
        options_json: row.get(6)?,
        status,
        resolved_by_actor: row.get(8)?,
        resolved_by_role,
        resolution_note: row.get(10)?,
        created_at: row.get(11)?,
        resolved_at: row.get(12)?,
    })
}

pub fn map_audit_row(row: &Row<'_>) -> rusqlite::Result<AuditEvent> {
    Ok(AuditEvent {
        id: row.get(0)?,
        project_id: row.get(1)?,
        entity_type: row.get(2)?,
        entity_id: row.get(3)?,
        action: row.get(4)?,
        actor: row.get(5)?,
        actor_role: row.get(6)?,
        pack_sha256: row.get(7)?,
        details_json: row.get(8)?,
        created_at: row.get(9)?,
    })
}

pub fn fetch_inbox_item(
    tx: &Transaction<'_>,
    project_id: &str,
    item_id: &str,
) -> Result<Option<InboxItem>, StorageError> {
    let mut stmt = tx.prepare_cached(
        "SELECT id, project_id, title, body, source, status, promoted_task_id, created_at, updated_at
         FROM inbox_items
         WHERE project_id = ?1 AND id = ?2
         LIMIT 1",
    )?;
    stmt.query_row(params![project_id, item_id], map_inbox_row)
        .optional()
        .map_err(StorageError::from)
}

pub fn map_inbox_row(row: &Row<'_>) -> rusqlite::Result<InboxItem> {
    let status_raw: String = row.get(5)?;
    let status = InboxStatus::from_str_slug(&status_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            5,
            rusqlite::types::Type::Text,
            format!("statut Inbox inconnu : {status_raw}").into(),
        )
    })?;
    Ok(InboxItem {
        id: row.get(0)?,
        project_id: row.get(1)?,
        title: row.get(2)?,
        body: row.get(3)?,
        source: row.get(4)?,
        status,
        promoted_task_id: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    })
}
