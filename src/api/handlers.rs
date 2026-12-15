use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::auth::{extract_actor, ApiErrorResponse};
use crate::api::{AppState, ProjectSummary};
use crate::codegraph::ContextEnrichOptions;
use crate::domain::{
    AmendTaskCmd, CancelTaskCmd, CaptureInboxCmd, ClaimTaskCmd, CloseReason, CreateTaskCmd,
    DomainError, EvidenceKind, EvidenceSource, EvidenceStatus, InboxStatus, OpenWaitCmd,
    PromoteInboxCmd, PushUrgentCmd, RecordEvidenceCmd, RejectWaitCmd, ReleaseTaskCmd,
    ResolveWaitCmd, RigourProfile, TaskDetailLevel, TaskState, TransitionTaskCmd, WaitKind,
    WaitStatus,
};

pub fn map_domain_error(err: DomainError) -> ApiErrorResponse {
    let (status, code) = match &err {
        DomainError::ProjectNotFound(_)
        | DomainError::TaskNotFound { .. }
        | DomainError::WaitNotFound { .. }
        | DomainError::InboxItemNotFound { .. } => (StatusCode::NOT_FOUND, "not_found"),
        DomainError::ForbiddenRole { .. } => (StatusCode::FORBIDDEN, "forbidden"),
        DomainError::OptimisticLockConflict { .. }
        | DomainError::TaskOwnedByAnotherSession { .. }
        | DomainError::BlockingWaitsOpen { .. }
        | DomainError::MissingGates { .. }
        | DomainError::InvalidTransition { .. }
        | DomainError::WaitAlreadyClosed { .. }
        | DomainError::InboxItemAlreadyHandled { .. } => (StatusCode::CONFLICT, "conflict"),
        DomainError::ProtocolNotConfigured(_)
        | DomainError::GateNotDefined { .. }
        | DomainError::InvalidInput(_) => (StatusCode::BAD_REQUEST, "bad_request"),
        DomainError::Storage(_) => (StatusCode::INTERNAL_SERVER_ERROR, "storage_error"),
    };
    (
        status,
        Json(json!({
            "error": code,
            "message": err.to_string()
        })),
    )
}

#[derive(Debug, Deserialize)]
pub struct TaskContextQuery {
    #[serde(default)]
    pub include_advisor: bool,
    #[serde(default)]
    pub include_code: Option<bool>,
    #[serde(default)]
    pub include_vault: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct ListTasksQuery {
    pub state: Option<TaskState>,
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub include_description: bool,
}

#[derive(Debug, Deserialize)]
pub struct ListWaitsQuery {
    pub task_id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize)]
pub struct ListInboxQuery {
    pub status: Option<InboxStatus>,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize)]
pub struct ListAuditQuery {
    pub entity_id: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

const fn default_limit() -> usize {
    50
}

#[derive(Debug, Deserialize)]
pub struct CreateTaskBody {
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_profile")]
    pub profile: RigourProfile,
    #[serde(default)]
    pub domains: Vec<String>,
    pub parent_task_id: Option<String>,
    pub git_branch: Option<String>,
    pub base_commit: Option<String>,
    pub next_action: Option<String>,
}

const fn default_profile() -> RigourProfile {
    RigourProfile::Standard
}

#[derive(Debug, Deserialize)]
pub struct ClaimBody {
    pub expected_version: i64,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub takeover: bool,
    #[serde(default)]
    pub takeover_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CancelTaskBody {
    pub expected_version: i64,
    #[serde(default = "default_cancel_close_reason")]
    pub close_reason: CloseReason,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub duplicate_of: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
}

const fn default_cancel_close_reason() -> CloseReason {
    CloseReason::Cancelled
}

#[derive(Debug, Deserialize)]
pub struct ReleaseBody {
    pub expected_version: i64,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AmendBody {
    pub expected_version: i64,
    pub title: Option<String>,
    pub description_append: Option<String>,
    pub domains: Option<Vec<String>>,
    pub git_branch: Option<String>,
    pub base_commit: Option<String>,
    pub next_action: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PushUrgentBody {
    pub parent_expected_version: i64,
    pub parent_git_branch: Option<String>,
    pub parent_base_commit: Option<String>,
    pub parent_next_action: Option<String>,
    pub urgent_title: String,
    #[serde(default)]
    pub urgent_description: String,
    #[serde(default = "default_profile")]
    pub urgent_profile: RigourProfile,
    #[serde(default)]
    pub urgent_domains: Vec<String>,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TransitionBody {
    pub expected_version: i64,
    pub target_state: TaskState,
    pub next_action: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
}

fn with_optional_session(
    actor: crate::domain::ActorContext,
    session_id: Option<&str>,
) -> crate::domain::ActorContext {
    actor.with_caller_session(session_id)
}

#[derive(Debug, Deserialize)]
pub struct EvidenceBody {
    pub gate_id: String,
    pub kind: EvidenceKind,
    pub status: EvidenceStatus,
    #[serde(default)]
    pub summary: String,
    #[serde(default = "default_json_obj")]
    pub payload_json: String,
    #[serde(default = "default_evidence_source")]
    pub source: EvidenceSource,
}

fn default_json_obj() -> String {
    "{}".to_string()
}

const fn default_evidence_source() -> EvidenceSource {
    EvidenceSource::Api
}

#[derive(Debug, Deserialize)]
pub struct OpenWaitBody {
    pub task_id: Option<String>,
    pub kind: WaitKind,
    #[serde(default = "default_true")]
    pub blocking: bool,
    pub prompt: String,
    pub options_json: Option<String>,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct ResolveWaitBody {
    #[serde(default)]
    pub resolution_note: String,
    pub satisfies_gate_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RejectWaitBody {
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Deserialize)]
pub struct CaptureInboxBody {
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Deserialize)]
pub struct PromoteInboxBody {
    #[serde(default = "default_profile")]
    pub profile: RigourProfile,
    #[serde(default)]
    pub domains: Vec<String>,
}

pub async fn list_projects(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ProjectSummary>>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let registry = state.packs.snapshot();
    let default_project = crate::api::resolve_default_project_id(&state);
    let projects = registry
        .projects
        .values()
        .map(|p| ProjectSummary {
            project_id: p.project_id.clone(),
            name: p.manifest.name.clone(),
            pack_id: p.manifest.id.clone(),
            pack_sha256: p.sha256.clone(),
            qdrant_prefix: p.qdrant_prefix.clone(),
            is_default: default_project.as_deref() == Some(p.project_id.as_str()),
        })
        .collect();
    Ok(Json(projects))
}

pub async fn list_tasks(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<ListTasksQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let detail = TaskDetailLevel::from_options(q.detail.as_deref(), q.include_description);
    match detail {
        TaskDetailLevel::Summary => {
            let tasks = state
                .engine
                .list_tasks_summary(&project_id, q.state, q.limit)
                .map_err(map_domain_error)?;
            Ok(Json(json!({ "detail": detail.as_str(), "tasks": tasks })))
        }
        TaskDetailLevel::Full => {
            let tasks = state
                .engine
                .list_tasks(&project_id, q.state, q.limit)
                .map_err(map_domain_error)?;
            Ok(Json(json!({ "detail": detail.as_str(), "tasks": tasks })))
        }
    }
}

pub async fn create_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Json(body): Json<CreateTaskBody>,
) -> Result<(StatusCode, Json<Value>), ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    if let Err(denial) = state.fleet.check_task_profile(body.profile.as_str()) {
        return Err(crate::api::system_handlers::fleet_denial_response(denial));
    }
    let task = state
        .engine
        .create_task(
            &actor,
            CreateTaskCmd {
                project_id: project_id.clone(),
                title: body.title,
                description: body.description,
                profile: body.profile,
                domains: body.domains,
                parent_task_id: body.parent_task_id,
                git_branch: body.git_branch,
                base_commit: body.base_commit,
                next_action: body.next_action,
            },
        )
        .map_err(map_domain_error)?;
    state.emit_event(
        project_id,
        "task",
        "task_created",
        Some(&task.id),
        &actor.actor,
    );
    Ok((StatusCode::CREATED, Json(json!(task))))
}

pub async fn get_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, task_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let task = state
        .engine
        .get_task(&project_id, &task_id)
        .map_err(map_domain_error)?;
    Ok(Json(json!(task)))
}

pub async fn get_task_context(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, task_id)): Path<(String, String)>,
    Query(q): Query<TaskContextQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let mut packet = state
        .engine
        .build_task_context(&project_id, &task_id)
        .map_err(map_domain_error)?;
    state
        .memory
        .enrich_task_context_with(
            &mut packet,
            ContextEnrichOptions {
                include_code: q.include_code,
                include_vault: q.include_vault,
            },
        )
        .await;
    state.reporting.inject_obligations(&mut packet);
    state.fleet.inject_mandatory_rules(&mut packet);
    if q.include_advisor {
        let report = if packet.task.state == TaskState::Suspendue
            || packet.task.state == TaskState::EnAttenteUtilisateur
        {
            state.advisor.resume_brief(&project_id, &task_id).await.ok()
        } else {
            state
                .advisor
                .devils_advocate_review(&project_id, &task_id)
                .await
                .ok()
        };
        if let Some(rep) = report {
            packet.advisor = serde_json::to_value(rep).ok();
        }
    }
    Ok(Json(json!(packet)))
}

pub async fn claim_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, task_id)): Path<(String, String)>,
    Json(body): Json<ClaimBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let base_actor = extract_actor(&headers, &state.oidc).await?;
    let session_id = body
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| base_actor.session_id.clone())
        .ok_or_else(|| {
            map_domain_error(DomainError::InvalidInput(
                "session_id requis (dans le corps JSON ou l'en-tête X-Trimtab-Session)".to_string(),
            ))
        })?;
    let actor = with_optional_session(base_actor, Some(&session_id));
    let task = state
        .engine
        .claim_task(
            &actor,
            ClaimTaskCmd {
                project_id: project_id.clone(),
                task_id,
                expected_version: body.expected_version,
                session_id,
                takeover: body.takeover,
                takeover_reason: body.takeover_reason,
            },
        )
        .map_err(map_domain_error)?;
    state.emit_event(
        project_id,
        "task",
        if body.takeover {
            "task_taken_over"
        } else {
            "task_claimed"
        },
        Some(&task.id),
        &actor.actor,
    );
    Ok(Json(json!(task)))
}

pub async fn cancel_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, task_id)): Path<(String, String)>,
    Json(body): Json<CancelTaskBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = with_optional_session(
        extract_actor(&headers, &state.oidc).await?,
        body.session_id.as_deref(),
    );
    let task = state
        .engine
        .cancel_task(
            &actor,
            CancelTaskCmd {
                project_id: project_id.clone(),
                task_id,
                expected_version: body.expected_version,
                close_reason: body.close_reason,
                reason: body.reason,
                duplicate_of: body.duplicate_of,
            },
        )
        .map_err(map_domain_error)?;
    state.emit_event(
        project_id,
        "task",
        "task_cancelled",
        Some(&task.id),
        &actor.actor,
    );
    Ok(Json(json!(task)))
}

pub async fn release_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, task_id)): Path<(String, String)>,
    Json(body): Json<ReleaseBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = with_optional_session(
        extract_actor(&headers, &state.oidc).await?,
        body.session_id.as_deref(),
    );
    let task = state
        .engine
        .release_task(
            &actor,
            ReleaseTaskCmd {
                project_id: project_id.clone(),
                task_id,
                expected_version: body.expected_version,
            },
        )
        .map_err(map_domain_error)?;
    state.emit_event(
        project_id,
        "task",
        "task_released",
        Some(&task.id),
        &actor.actor,
    );
    Ok(Json(json!(task)))
}

pub async fn amend_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, task_id)): Path<(String, String)>,
    Json(body): Json<AmendBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = with_optional_session(
        extract_actor(&headers, &state.oidc).await?,
        body.session_id.as_deref(),
    );
    let task = state
        .engine
        .amend_task(
            &actor,
            AmendTaskCmd {
                project_id: project_id.clone(),
                task_id,
                expected_version: body.expected_version,
                title: body.title,
                description_append: body.description_append,
                domains: body.domains,
                git_branch: body.git_branch,
                base_commit: body.base_commit,
                next_action: body.next_action,
            },
        )
        .map_err(map_domain_error)?;
    state.emit_event(
        project_id,
        "task",
        "task_amended",
        Some(&task.id),
        &actor.actor,
    );
    Ok(Json(json!(task)))
}

pub async fn push_urgent_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, task_id)): Path<(String, String)>,
    Json(body): Json<PushUrgentBody>,
) -> Result<(StatusCode, Json<Value>), ApiErrorResponse> {
    let actor = with_optional_session(
        extract_actor(&headers, &state.oidc).await?,
        body.session_id.as_deref(),
    );
    let (suspended_parent, urgent_task) = state
        .engine
        .push_urgent_task(
            &actor,
            PushUrgentCmd {
                project_id: project_id.clone(),
                parent_task_id: task_id,
                parent_expected_version: body.parent_expected_version,
                parent_git_branch: body.parent_git_branch,
                parent_base_commit: body.parent_base_commit,
                parent_next_action: body.parent_next_action,
                urgent_title: body.urgent_title,
                urgent_description: body.urgent_description,
                urgent_profile: body.urgent_profile,
                urgent_domains: body.urgent_domains,
            },
        )
        .map_err(map_domain_error)?;
    state.emit_event(
        project_id,
        "task",
        "task_urgent_pushed",
        Some(&urgent_task.id),
        &actor.actor,
    );
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "suspended_parent": suspended_parent,
            "urgent_task": urgent_task
        })),
    ))
}

pub async fn transition_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, task_id)): Path<(String, String)>,
    Json(body): Json<TransitionBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = with_optional_session(
        extract_actor(&headers, &state.oidc).await?,
        body.session_id.as_deref(),
    );
    let task = state
        .engine
        .transition_task(
            &actor,
            TransitionTaskCmd {
                project_id: project_id.clone(),
                task_id,
                expected_version: body.expected_version,
                target_state: body.target_state,
                next_action: body.next_action,
            },
        )
        .map_err(map_domain_error)?;
    state.emit_event(
        project_id,
        "task",
        "task_transitioned",
        Some(&task.id),
        &actor.actor,
    );
    Ok(Json(json!(task)))
}

pub async fn record_evidence(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, task_id)): Path<(String, String)>,
    Json(body): Json<EvidenceBody>,
) -> Result<(StatusCode, Json<Value>), ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let ev = state
        .engine
        .record_evidence(
            &actor,
            RecordEvidenceCmd {
                project_id: project_id.clone(),
                task_id: task_id.clone(),
                gate_id: body.gate_id,
                kind: body.kind,
                status: body.status,
                summary: body.summary,
                payload_json: body.payload_json,
                source: body.source,
            },
        )
        .map_err(map_domain_error)?;
    state.emit_event(
        project_id,
        "evidence",
        "evidence_recorded",
        Some(&task_id),
        &actor.actor,
    );
    Ok((StatusCode::CREATED, Json(json!(ev))))
}

pub async fn list_waits(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<ListWaitsQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let status_filter = match q.status.as_deref().map(str::trim) {
        None | Some("") => Some(WaitStatus::Open),
        Some(raw) if raw.eq_ignore_ascii_case("all") => None,
        Some(raw) => Some(WaitStatus::from_str_slug(raw).ok_or_else(|| {
            map_domain_error(DomainError::InvalidInput(format!(
                "statut d'attente inconnu : '{raw}' (attendu : open, resolved, rejected, cancelled, all)"
            )))
        })?),
    };
    let waits = state
        .engine
        .list_waits(&project_id, q.task_id.as_deref(), status_filter, q.limit)
        .map_err(map_domain_error)?;
    Ok(Json(json!({ "waits": waits })))
}

pub async fn open_wait(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Json(body): Json<OpenWaitBody>,
) -> Result<(StatusCode, Json<Value>), ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let wait = state
        .engine
        .open_wait(
            &actor,
            OpenWaitCmd {
                project_id: project_id.clone(),
                task_id: body.task_id,
                kind: body.kind,
                blocking: body.blocking,
                prompt: body.prompt,
                options_json: body.options_json,
            },
        )
        .map_err(map_domain_error)?;
    state.emit_event(
        project_id,
        "wait",
        "wait_opened",
        Some(&wait.id),
        &actor.actor,
    );
    Ok((StatusCode::CREATED, Json(json!(wait))))
}

pub async fn resolve_wait(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, wait_id)): Path<(String, String)>,
    Json(body): Json<ResolveWaitBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let linked_exec = state
        .exec
        .find_pending_by_wait_id(&project_id, &wait_id)
        .map_err(crate::api::exec_handlers::map_exec_error)?;

    let wait = state
        .engine
        .resolve_wait(
            &actor,
            ResolveWaitCmd {
                project_id: project_id.clone(),
                wait_id: wait_id.clone(),
                resolution_note: body.resolution_note.clone(),
                satisfies_gate_id: body.satisfies_gate_id,
            },
        )
        .map_err(map_domain_error)?;
    state.emit_event(
        project_id.clone(),
        "wait",
        "wait_resolved",
        Some(&wait.id),
        &actor.actor,
    );

    if let Some(pending) = linked_exec {
        if let Err(err) = state
            .licensing
            .require_module(crate::licensing::flags::MODULE_EXEC)
        {
            return Err((
                StatusCode::PAYMENT_REQUIRED,
                Json(json!({
                    "error": "not_entitled",
                    "message": err.to_string()
                })),
            ));
        }
        let executed = state
            .exec
            .approve_run(
                &actor,
                &project_id,
                &pending.id,
                Some(&body.resolution_note),
                true,
            )
            .await
            .map_err(crate::api::exec_handlers::map_exec_error)?;
        state.emit_event(
            project_id.clone(),
            "exec",
            "exec.approved",
            Some(&executed.id),
            &actor.actor,
        );
        state.emit_event(
            project_id,
            "exec",
            "exec.finished",
            Some(&executed.id),
            &actor.actor,
        );
        let mut payload = json!(wait);
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("exec_run".to_string(), json!(executed));
        }
        return Ok(Json(payload));
    }

    Ok(Json(json!(wait)))
}

pub async fn reject_wait(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, wait_id)): Path<(String, String)>,
    Json(body): Json<RejectWaitBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let linked_exec = state
        .exec
        .find_pending_by_wait_id(&project_id, &wait_id)
        .map_err(crate::api::exec_handlers::map_exec_error)?;

    let wait = state
        .engine
        .reject_wait(
            &actor,
            RejectWaitCmd {
                project_id: project_id.clone(),
                wait_id: wait_id.clone(),
                reason: body.reason.clone(),
            },
        )
        .map_err(map_domain_error)?;
    state.emit_event(
        project_id.clone(),
        "wait",
        "wait_rejected",
        Some(&wait.id),
        &actor.actor,
    );

    if let Some(pending) = linked_exec {
        if let Ok(rejected_run) =
            state
                .exec
                .reject_run(&actor, &project_id, &pending.id, Some(&body.reason))
        {
            state.emit_event(
                project_id,
                "exec",
                "exec.rejected",
                Some(&rejected_run.id),
                &actor.actor,
            );
            let mut payload = json!(wait);
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("exec_run".to_string(), json!(rejected_run));
            }
            return Ok(Json(payload));
        }
    }

    Ok(Json(json!(wait)))
}

pub async fn list_inbox(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<ListInboxQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let items = state
        .engine
        .list_inbox(&project_id, q.status, q.limit)
        .map_err(map_domain_error)?;
    Ok(Json(json!({ "items": items })))
}

pub async fn capture_inbox(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Json(body): Json<CaptureInboxBody>,
) -> Result<(StatusCode, Json<Value>), ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let item = state
        .engine
        .capture_inbox(
            &actor,
            CaptureInboxCmd {
                project_id: project_id.clone(),
                title: body.title,
                body: body.body,
                source: body.source,
            },
        )
        .map_err(map_domain_error)?;
    state.emit_event(
        project_id,
        "inbox",
        "inbox_captured",
        Some(&item.id),
        &actor.actor,
    );
    Ok((StatusCode::CREATED, Json(json!(item))))
}

pub async fn promote_inbox(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, item_id)): Path<(String, String)>,
    Json(body): Json<PromoteInboxBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let (item, task) = state
        .engine
        .promote_inbox(
            &actor,
            PromoteInboxCmd {
                project_id: project_id.clone(),
                item_id,
                profile: body.profile,
                domains: body.domains,
            },
        )
        .map_err(map_domain_error)?;
    state.emit_event(
        project_id,
        "inbox",
        "inbox_promoted",
        Some(&task.id),
        &actor.actor,
    );
    Ok(Json(json!({ "item": item, "task": task })))
}

pub async fn dismiss_inbox(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, item_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let item = state
        .engine
        .dismiss_inbox(&actor, &project_id, &item_id)
        .map_err(map_domain_error)?;
    state.emit_event(
        project_id,
        "inbox",
        "inbox_dismissed",
        Some(&item.id),
        &actor.actor,
    );
    Ok(Json(json!(item)))
}

pub async fn list_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<ListAuditQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let events = state
        .engine
        .list_audit_events(&project_id, q.entity_id.as_deref(), q.limit)
        .map_err(map_domain_error)?;
    Ok(Json(json!({ "events": events })))
}
