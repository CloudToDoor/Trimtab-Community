//! Endpoints REST Zero Trust pour l'exécution de commandes distantes (`/v1/projects/{id}/exec` & `/api/projects/{id}/exec`).

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::auth::{extract_actor, ApiErrorResponse};
use crate::api::AppState;
use crate::exec::{ExecError, ExecListFilter, ExecRunCmd, ExecRunOutcome, ExecRunStatus};

pub fn map_exec_error(err: ExecError) -> ApiErrorResponse {
    let (status, code) = match &err {
        ExecError::ProjectNotFound(_)
        | ExecError::TargetNotFound { .. }
        | ExecError::RunNotFound { .. } => (StatusCode::NOT_FOUND, "not_found"),
        ExecError::Disabled(_) => (StatusCode::SERVICE_UNAVAILABLE, "exec_disabled"),
        ExecError::ForbiddenRole { .. } | ExecError::CommandDenied(_) => {
            (StatusCode::FORBIDDEN, "forbidden")
        }
        ExecError::TaskNotEligible { .. }
        | ExecError::AlreadyConsumed { .. }
        | ExecError::IntegrityMismatch { .. } => (StatusCode::CONFLICT, "conflict"),
        ExecError::ApprovalExpired { .. } => (StatusCode::GONE, "exec_expired"),
        ExecError::InvalidInput(_) | ExecError::Configuration(_) => {
            (StatusCode::BAD_REQUEST, "bad_request")
        }
        ExecError::HostKeyMismatch { .. } | ExecError::Transport(_) => {
            (StatusCode::BAD_GATEWAY, "exec_transport_error")
        }
        ExecError::Domain(d) => {
            let status = match d {
                crate::domain::DomainError::ProjectNotFound(_)
                | crate::domain::DomainError::TaskNotFound { .. }
                | crate::domain::DomainError::WaitNotFound { .. }
                | crate::domain::DomainError::InboxItemNotFound { .. } => StatusCode::NOT_FOUND,
                crate::domain::DomainError::ForbiddenRole { .. } => StatusCode::FORBIDDEN,
                crate::domain::DomainError::OptimisticLockConflict { .. }
                | crate::domain::DomainError::TaskOwnedByAnotherSession { .. }
                | crate::domain::DomainError::BlockingWaitsOpen { .. }
                | crate::domain::DomainError::MissingGates { .. }
                | crate::domain::DomainError::InvalidTransition { .. }
                | crate::domain::DomainError::WaitAlreadyClosed { .. }
                | crate::domain::DomainError::InboxItemAlreadyHandled { .. } => {
                    StatusCode::CONFLICT
                }
                crate::domain::DomainError::ProtocolNotConfigured(_)
                | crate::domain::DomainError::GateNotDefined { .. }
                | crate::domain::DomainError::InvalidInput(_) => StatusCode::BAD_REQUEST,
                crate::domain::DomainError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (status, "domain_error")
        }
        ExecError::Io(_) | ExecError::Storage(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    };
    (
        status,
        Json(json!({
            "error": code,
            "message": err.to_string()
        })),
    )
}

#[derive(Debug, Default, Deserialize)]
pub struct ListExecQuery {
    pub task_id: Option<String>,
    pub status: Option<String>,
    #[serde(default = "default_exec_limit")]
    pub limit: usize,
}

const fn default_exec_limit() -> usize {
    50
}

#[derive(Debug, Deserialize)]
pub struct SubmitExecBody {
    pub task_id: String,
    pub target_id: String,
    pub command: String,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default, rename = "become")]
    pub become_root: bool,
    pub reason: String,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ApproveExecBody {
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct RejectExecBody {
    #[serde(default)]
    pub reason: Option<String>,
}

/// `GET /v1/projects/{project_id}/exec` et `GET /api/projects/{project_id}/exec`
pub async fn list_exec_runs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<ListExecQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let pack = state.packs.get(&project_id).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "not_found",
                "message": format!("projet introuvable : '{project_id}'")
            })),
        )
    })?;

    let status_filter = match q.status.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(ExecRunStatus::from_str_slug(raw).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "bad_request",
                    "message": format!("statut exec inconnu : '{raw}'")
                })),
            )
        })?),
        None => None,
    };

    let runs = state
        .exec
        .list_runs(
            &project_id,
            ExecListFilter {
                task_id: q.task_id,
                status: status_filter,
                limit: q.limit,
            },
        )
        .map_err(map_exec_error)?;

    let targets: Vec<Value> = pack
        .exec
        .targets
        .iter()
        .map(|t| {
            json!({
                "id": t.id,
                "transport": t.transport.as_str(),
                "host": t.host,
                "port": t.port,
                "user": t.user,
                "allow_become": t.allow_become,
                "max_timeout_secs": t.max_timeout_secs,
                "allowed_readonly_patterns_count": t.allowed_readonly_patterns.len()
            })
        })
        .collect();

    Ok(Json(json!({
        "project_id": project_id,
        "enabled": pack.exec.enabled,
        "default_timeout_secs": pack.exec.default_timeout_secs,
        "approval_ttl_secs": pack.exec.approval_ttl_secs,
        "targets": targets,
        "runs": runs
    })))
}

/// `POST /v1/projects/{project_id}/exec` et `POST /api/projects/{project_id}/exec`
pub async fn submit_exec_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Json(body): Json<SubmitExecBody>,
) -> Result<(StatusCode, Json<Value>), ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc)
        .await?
        .with_caller_session(body.session_id.as_deref());

    let outcome = state
        .exec
        .run_command(
            &actor,
            ExecRunCmd {
                project_id: project_id.clone(),
                task_id: body.task_id,
                target_id: body.target_id,
                command: body.command,
                cwd: body.cwd,
                become_root: body.become_root,
                reason: body.reason,
                timeout_secs: body.timeout_secs,
            },
        )
        .await
        .map_err(map_exec_error)?;

    match outcome {
        ExecRunOutcome::Executed(run) => {
            state.emit_event(
                project_id,
                "exec",
                "exec.finished",
                Some(&run.id),
                &actor.actor,
            );
            Ok((StatusCode::OK, Json(json!(run))))
        }
        ExecRunOutcome::PendingApproval(run) => {
            state.emit_event(
                project_id.clone(),
                "exec",
                "exec.pending",
                Some(&run.id),
                &actor.actor,
            );
            if let Some(ref wid) = run.wait_id {
                state.emit_event(project_id, "wait", "wait_opened", Some(wid), &actor.actor);
            }
            Ok((StatusCode::ACCEPTED, Json(json!(run))))
        }
    }
}

/// `GET /v1/projects/{project_id}/exec/{run_id}` et `GET /api/projects/{project_id}/exec/{run_id}`
pub async fn get_exec_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, run_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let run = state
        .exec
        .get_run(&project_id, &run_id)
        .map_err(map_exec_error)?;
    Ok(Json(json!(run)))
}

/// `POST /v1/projects/{project_id}/exec/{run_id}/approve` et `POST /api/projects/{project_id}/exec/{run_id}/approve`
/// Strictement réservé au rôle `human` (vérifié côté serveur).
pub async fn approve_exec_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, run_id)): Path<(String, String)>,
    body: Option<Json<ApproveExecBody>>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let note = body.and_then(|Json(b)| b.note);

    let run = state
        .exec
        .approve_run(&actor, &project_id, &run_id, note.as_deref(), false)
        .await
        .map_err(map_exec_error)?;

    state.emit_event(
        project_id.clone(),
        "exec",
        "exec.approved",
        Some(&run.id),
        &actor.actor,
    );
    state.emit_event(
        project_id.clone(),
        "exec",
        "exec.finished",
        Some(&run.id),
        &actor.actor,
    );
    if let Some(ref wid) = run.wait_id {
        state.emit_event(project_id, "wait", "wait_resolved", Some(wid), &actor.actor);
    }

    Ok(Json(json!(run)))
}

/// `POST /v1/projects/{project_id}/exec/{run_id}/reject` et `POST /api/projects/{project_id}/exec/{run_id}/reject`
/// Strictement réservé au rôle `human` (vérifié côté serveur).
pub async fn reject_exec_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, run_id)): Path<(String, String)>,
    body: Option<Json<RejectExecBody>>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let reason = body.and_then(|Json(b)| b.reason);

    let run = state
        .exec
        .reject_run(&actor, &project_id, &run_id, reason.as_deref())
        .map_err(map_exec_error)?;

    state.emit_event(
        project_id.clone(),
        "exec",
        "exec.rejected",
        Some(&run.id),
        &actor.actor,
    );
    if let Some(ref wid) = run.wait_id {
        state.emit_event(project_id, "wait", "wait_resolved", Some(wid), &actor.actor);
    }

    Ok(Json(json!(run)))
}
