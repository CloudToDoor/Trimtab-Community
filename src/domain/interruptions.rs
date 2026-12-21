use rusqlite::{params, TransactionBehavior};
use serde_json::json;

use crate::domain::engine::{
    check_owner, check_version, ensure_can_write, normalize_session_opt, require_task_tx,
    validate_profile_for_pack, ProtocolEngine,
};
use crate::domain::{
    ActorContext, AmendTaskCmd, CaptureInboxCmd, DomainError, InboxItem, InboxStatus, JitRule,
    JitTaskSummary, PromoteInboxCmd, PushUrgentCmd, Task, TaskContextPacket, TaskState,
};
use crate::storage::protocol::{
    clamp_limit, fetch_inbox_item, insert_audit, map_inbox_row, next_scoped_id, AuditEntry,
};
use crate::storage::StorageError;

impl ProtocolEngine {
    /// Amendement propre d'une tâche active (verrou optimiste + session propriétaire).
    pub fn amend_task(&self, actor: &ActorContext, cmd: AmendTaskCmd) -> Result<Task, DomainError> {
        ensure_can_write(actor, "amend_task")?;
        let pack = self.require_pack(&cmd.project_id)?;

        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            let task = require_task_tx(&tx, &cmd.project_id, &cmd.task_id)?;
            check_version(&task, cmd.expected_version)?;
            check_owner(&task, actor)?;

            if task.state.is_terminal() {
                return Err(DomainError::InvalidInput(
                    "impossible d'amender une tâche déjà close ou annulée".to_string(),
                ));
            }

            let new_title = cmd
                .title
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or(task.title);

            let new_description = match cmd.description_append {
                Some(extra) if !extra.trim().is_empty() => {
                    if task.description.is_empty() {
                        extra
                    } else {
                        format!("{}\n\n[Amendement] {}", task.description, extra)
                    }
                }
                _ => task.description,
            };

            let domains_json = match cmd.domains {
                Some(ref domains) => serde_json::to_string(domains)
                    .map_err(|e| DomainError::InvalidInput(e.to_string()))?,
                None => serde_json::to_string(&task.domains)
                    .map_err(|e| DomainError::InvalidInput(e.to_string()))?,
            };

            let updated = tx
                .execute(
                    "UPDATE tasks
                     SET title = ?1,
                         description = ?2,
                         domains_json = ?3,
                         git_branch = COALESCE(?4, git_branch),
                         base_commit = COALESCE(?5, base_commit),
                         next_action = COALESCE(?6, next_action),
                         version = version + 1,
                         updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                     WHERE project_id = ?7 AND id = ?8 AND version = ?9",
                    params![
                        new_title,
                        new_description,
                        domains_json,
                        cmd.git_branch,
                        cmd.base_commit,
                        cmd.next_action,
                        cmd.project_id,
                        cmd.task_id,
                        cmd.expected_version,
                    ],
                )
                .map_err(StorageError::from)?;
            if updated == 0 {
                return Err(DomainError::OptimisticLockConflict {
                    task_id: cmd.task_id,
                    expected_version: cmd.expected_version,
                    actual_version: task.version,
                });
            }

            let details = json!({ "title": new_title, "version": task.version + 1 }).to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id: &cmd.project_id,
                    entity_type: "task",
                    entity_id: &cmd.task_id,
                    action: "task_amended",
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: &details,
                },
            )?;

            let refreshed = require_task_tx(&tx, &cmd.project_id, &cmd.task_id)?;
            tx.commit().map_err(StorageError::from)?;
            Ok(refreshed)
        })
    }

    /// Urgence Push : suspend atomiquement la tâche parent (avec instantané de reprise)
    /// et crée une tâche urgente liée (`parent_task_id`). La clôture de l'urgence remontera
    /// automatiquement la tâche parent (Pop).
    pub fn push_urgent_task(
        &self,
        actor: &ActorContext,
        cmd: PushUrgentCmd,
    ) -> Result<(Task, Task), DomainError> {
        ensure_can_write(actor, "push_urgent_task")?;
        if cmd.urgent_title.trim().is_empty() {
            return Err(DomainError::InvalidInput(
                "le titre de la tâche urgente ne peut pas être vide".to_string(),
            ));
        }
        let pack = self.require_pack(&cmd.project_id)?;
        validate_profile_for_pack(&pack, &cmd.urgent_profile)?;
        let domains_json = serde_json::to_string(&cmd.urgent_domains)
            .map_err(|e| DomainError::InvalidInput(e.to_string()))?;
        let owner_session = normalize_session_opt(actor.session_id.as_deref());

        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;

            let parent = require_task_tx(&tx, &cmd.project_id, &cmd.parent_task_id)?;
            check_version(&parent, cmd.parent_expected_version)?;
            check_owner(&parent, actor)?;
            if !parent.state.is_active() {
                return Err(DomainError::InvalidTransition {
                    from: parent.state,
                    to: TaskState::Suspendue,
                });
            }

            tx.execute(
                "UPDATE tasks
                 SET previous_state = state,
                     state = 'suspendue',
                     git_branch = COALESCE(?1, git_branch),
                     base_commit = COALESCE(?2, base_commit),
                     next_action = COALESCE(?3, next_action),
                     version = version + 1,
                     updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE project_id = ?4 AND id = ?5 AND version = ?6",
                params![
                    cmd.parent_git_branch,
                    cmd.parent_base_commit,
                    cmd.parent_next_action,
                    cmd.project_id,
                    cmd.parent_task_id,
                    cmd.parent_expected_version,
                ],
            )
            .map_err(StorageError::from)?;

            let urgent_id = next_scoped_id(&tx, "tasks", &cmd.project_id, "T")?;
            tx.execute(
                "INSERT INTO tasks (
                    id, project_id, title, description, profile, state,
                    parent_task_id, owner_session, version, domains_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 'triage', ?6, ?7, 1, ?8)",
                params![
                    urgent_id,
                    cmd.project_id,
                    cmd.urgent_title,
                    cmd.urgent_description,
                    cmd.urgent_profile.as_str(),
                    cmd.parent_task_id,
                    owner_session,
                    domains_json,
                ],
            )
            .map_err(StorageError::from)?;

            let suspend_details = json!({
                "urgent_task_id": urgent_id,
                "saved_state": parent.state.as_str(),
            })
            .to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id: &cmd.project_id,
                    entity_type: "task",
                    entity_id: &cmd.parent_task_id,
                    action: "task_suspended_for_urgent",
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: &suspend_details,
                },
            )?;

            let urgent_details = json!({
                "parent_task_id": cmd.parent_task_id,
                "profile": cmd.urgent_profile.as_str(),
            })
            .to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id: &cmd.project_id,
                    entity_type: "task",
                    entity_id: &urgent_id,
                    action: "task_created",
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: &urgent_details,
                },
            )?;

            let suspended_parent = require_task_tx(&tx, &cmd.project_id, &cmd.parent_task_id)?;
            let urgent_task = require_task_tx(&tx, &cmd.project_id, &urgent_id)?;
            tx.commit().map_err(StorageError::from)?;
            Ok((suspended_parent, urgent_task))
        })
    }

    /// Capture rapide dans l'Inbox d'un projet sans perturber la tâche active.
    pub fn capture_inbox(
        &self,
        actor: &ActorContext,
        cmd: CaptureInboxCmd,
    ) -> Result<InboxItem, DomainError> {
        ensure_can_write(actor, "capture_inbox")?;
        if cmd.title.trim().is_empty() {
            return Err(DomainError::InvalidInput(
                "le titre Inbox ne peut pas être vide".to_string(),
            ));
        }
        let pack = self.require_pack(&cmd.project_id)?;
        let source = if cmd.source.trim().is_empty() {
            actor.actor.clone()
        } else {
            cmd.source
        };

        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            let item_id = next_scoped_id(&tx, "inbox_items", &cmd.project_id, "I")?;
            tx.execute(
                "INSERT INTO inbox_items (id, project_id, title, body, source, status)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'new')",
                params![item_id, cmd.project_id, cmd.title, cmd.body, source],
            )
            .map_err(StorageError::from)?;

            let details = json!({ "title": cmd.title }).to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id: &cmd.project_id,
                    entity_type: "inbox",
                    entity_id: &item_id,
                    action: "inbox_captured",
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: &details,
                },
            )?;

            let item = fetch_inbox_item(&tx, &cmd.project_id, &item_id)?.ok_or_else(|| {
                DomainError::InboxItemNotFound {
                    project_id: cmd.project_id.clone(),
                    item_id: item_id.clone(),
                }
            })?;
            tx.commit().map_err(StorageError::from)?;
            Ok(item)
        })
    }

    pub fn list_inbox(
        &self,
        project_id: &str,
        status: Option<InboxStatus>,
        limit: usize,
    ) -> Result<Vec<InboxItem>, DomainError> {
        let _ = self.require_pack(project_id)?;
        let max_rows = clamp_limit(limit);
        self.db.with_conn(|conn| {
            let mut items = Vec::new();
            match status {
                Some(filter) => {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT id, project_id, title, body, source, status, promoted_task_id,
                                    created_at, updated_at
                             FROM inbox_items
                             WHERE project_id = ?1 AND status = ?2
                             ORDER BY created_at DESC
                             LIMIT ?3",
                        )
                        .map_err(StorageError::from)?;
                    let rows = stmt
                        .query_map(
                            params![project_id, filter.as_str(), max_rows],
                            map_inbox_row,
                        )
                        .map_err(StorageError::from)?;
                    for row in rows {
                        items.push(row.map_err(StorageError::from)?);
                    }
                }
                None => {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT id, project_id, title, body, source, status, promoted_task_id,
                                    created_at, updated_at
                             FROM inbox_items
                             WHERE project_id = ?1
                             ORDER BY created_at DESC
                             LIMIT ?2",
                        )
                        .map_err(StorageError::from)?;
                    let rows = stmt
                        .query_map(params![project_id, max_rows], map_inbox_row)
                        .map_err(StorageError::from)?;
                    for row in rows {
                        items.push(row.map_err(StorageError::from)?);
                    }
                }
            }
            Ok(items)
        })
    }

    /// Promeut un élément Inbox en nouvelle tâche `triage` dans une transaction atomique.
    pub fn promote_inbox(
        &self,
        actor: &ActorContext,
        cmd: PromoteInboxCmd,
    ) -> Result<(InboxItem, Task), DomainError> {
        ensure_can_write(actor, "promote_inbox")?;
        let pack = self.require_pack(&cmd.project_id)?;
        validate_profile_for_pack(&pack, &cmd.profile)?;
        let domains_json = serde_json::to_string(&cmd.domains)
            .map_err(|e| DomainError::InvalidInput(e.to_string()))?;

        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            let item = fetch_inbox_item(&tx, &cmd.project_id, &cmd.item_id)?.ok_or_else(|| {
                DomainError::InboxItemNotFound {
                    project_id: cmd.project_id.clone(),
                    item_id: cmd.item_id.clone(),
                }
            })?;
            if matches!(item.status, InboxStatus::Promoted | InboxStatus::Dismissed) {
                return Err(DomainError::InboxItemAlreadyHandled {
                    item_id: item.id,
                    status: item.status.as_str().to_string(),
                });
            }

            let task_id = next_scoped_id(&tx, "tasks", &cmd.project_id, "T")?;
            tx.execute(
                "INSERT INTO tasks (
                    id, project_id, title, description, profile, state, version, domains_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 'triage', 1, ?6)",
                params![
                    task_id,
                    cmd.project_id,
                    item.title,
                    item.body,
                    cmd.profile.as_str(),
                    domains_json,
                ],
            )
            .map_err(StorageError::from)?;

            tx.execute(
                "UPDATE inbox_items
                 SET status = 'promoted',
                     promoted_task_id = ?1,
                     updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE project_id = ?2 AND id = ?3",
                params![task_id, cmd.project_id, cmd.item_id],
            )
            .map_err(StorageError::from)?;

            let details = json!({ "promoted_task_id": task_id }).to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id: &cmd.project_id,
                    entity_type: "inbox",
                    entity_id: &cmd.item_id,
                    action: "inbox_promoted",
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: &details,
                },
            )?;

            let updated_item =
                fetch_inbox_item(&tx, &cmd.project_id, &cmd.item_id)?.ok_or_else(|| {
                    DomainError::InboxItemNotFound {
                        project_id: cmd.project_id.clone(),
                        item_id: cmd.item_id.clone(),
                    }
                })?;
            let task = require_task_tx(&tx, &cmd.project_id, &task_id)?;
            tx.commit().map_err(StorageError::from)?;
            Ok((updated_item, task))
        })
    }

    pub fn dismiss_inbox(
        &self,
        actor: &ActorContext,
        project_id: &str,
        item_id: &str,
    ) -> Result<InboxItem, DomainError> {
        ensure_can_write(actor, "dismiss_inbox")?;
        let pack = self.require_pack(project_id)?;

        self.db.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StorageError::from)?;
            let item = fetch_inbox_item(&tx, project_id, item_id)?.ok_or_else(|| {
                DomainError::InboxItemNotFound {
                    project_id: project_id.to_string(),
                    item_id: item_id.to_string(),
                }
            })?;
            if matches!(item.status, InboxStatus::Promoted | InboxStatus::Dismissed) {
                return Err(DomainError::InboxItemAlreadyHandled {
                    item_id: item.id,
                    status: item.status.as_str().to_string(),
                });
            }

            tx.execute(
                "UPDATE inbox_items
                 SET status = 'dismissed',
                     updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE project_id = ?1 AND id = ?2",
                params![project_id, item_id],
            )
            .map_err(StorageError::from)?;

            insert_audit(
                &tx,
                &AuditEntry {
                    project_id,
                    entity_type: "inbox",
                    entity_id: item_id,
                    action: "inbox_dismissed",
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: "{}",
                },
            )?;

            let updated = fetch_inbox_item(&tx, project_id, item_id)?.ok_or_else(|| {
                DomainError::InboxItemNotFound {
                    project_id: project_id.to_string(),
                    item_id: item_id.to_string(),
                }
            })?;
            tx.commit().map_err(StorageError::from)?;
            Ok(updated)
        })
    }

    /// Assemble le paquet JSON *Just-In-Time* compact pour un agent sur une tâche donnée.
    pub fn build_task_context(
        &self,
        project_id: &str,
        task_id: &str,
    ) -> Result<TaskContextPacket, DomainError> {
        let task = self.get_task(project_id, task_id)?;
        let blocking_waits: Vec<_> = self
            .list_open_waits(project_id, Some(task_id), 50)?
            .into_iter()
            .filter(|w| w.blocking)
            .collect();
        let recent_wait_outcomes = self.list_recent_wait_outcomes(project_id, task_id, 5)?;

        let next_state = next_nominal_state(task.state, task.previous_state);
        let gates_next = match next_state {
            Some(target) => Some(self.evaluate_transition(project_id, task_id, target)?),
            None => None,
        };

        let rules = self
            .matching_rules_for_task(&task)?
            .into_iter()
            .map(|r| JitRule {
                id: r.id,
                level: r.level,
                instruction: r.instruction,
            })
            .collect();

        Ok(TaskContextPacket {
            schema_version: 1,
            project_id: project_id.to_string(),
            task: JitTaskSummary {
                id: task.id,
                title: task.title,
                profile: task.profile,
                state: task.state,
                previous_state: task.previous_state,
                version: task.version,
                owner_session: task.owner_session,
                domains: task.domains,
                git_branch: task.git_branch,
                base_commit: task.base_commit,
                next_action: task.next_action,
                parent_task_id: task.parent_task_id,
                close_reason: task.close_reason,
                duplicate_of: task.duplicate_of,
            },
            blocking_waits,
            recent_wait_outcomes,
            gates_next,
            rules,
            context_bundle: None,
            advisor: None,
        })
    }
}

fn next_nominal_state(state: TaskState, previous: Option<TaskState>) -> Option<TaskState> {
    match state {
        TaskState::Triage => Some(TaskState::Plan),
        TaskState::Plan => Some(TaskState::Execution),
        TaskState::Execution => Some(TaskState::Verification),
        TaskState::Verification => Some(TaskState::Clos),
        TaskState::Suspendue | TaskState::EnAttenteUtilisateur => previous,
        TaskState::Clos | TaskState::Annulee => None,
    }
}
