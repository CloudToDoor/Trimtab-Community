//! Routes de suivi et d'administration de la réindexation (V1.9.0).
//!
//! - Lecture (tout appelant authentifié) : jobs actifs, historique, détail d'un job.
//! - Administration (administrateur d'instance, chaque action auditée) : lancer, mettre en
//!   pause, reprendre, annuler, relancer un dépôt, réglages, essai du moteur d'embeddings.

use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::broadcast;

use crate::api::auth::{extract_actor, ApiErrorResponse};
use crate::api::graph_handlers::map_codegraph_error;
use crate::api::AppState;
use crate::codegraph::reindex_jobs::{JobTrigger, ReindexJobSnapshot, StartJobRequest};
use crate::codegraph::ReindexSettings;
use crate::domain::ActorContext;
use crate::storage::protocol::{insert_audit, AuditEntry};
use crate::storage::StorageError;

/// Attente maximale d'un appel `wait: true`.
const MAX_WAIT_SECS: u64 = 3_600;

#[derive(Debug, Default, Deserialize)]
pub struct JobsQuery {
    #[serde(default)]
    pub limit: Option<usize>,
}

fn storage_error(err: StorageError) -> ApiErrorResponse {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": "storage_error", "message": err.to_string() })),
    )
}

fn not_found(message: String) -> ApiErrorResponse {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "not_found", "message": message })),
    )
}

fn require_project(state: &AppState, project_id: &str) -> Result<(), ApiErrorResponse> {
    if state.packs.get(project_id).is_some() {
        Ok(())
    } else {
        Err(not_found(format!("projet introuvable : '{project_id}'")))
    }
}

/// Administrateur d'instance : humain membre du groupe administrateur (OIDC), ou tout humain
/// en mode local.
fn require_admin(state: &AppState, actor: &ActorContext) -> Result<(), ApiErrorResponse> {
    if state.licensing.is_admin(actor) {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "forbidden",
                "message": format!(
                    "administration de la réindexation réservée au groupe administrateur '{}'",
                    state.licensing.admin_group()
                )
            })),
        ))
    }
}

/// Trace d'audit d'une action d'administration de la réindexation.
pub(crate) fn audit(
    state: &AppState,
    actor: &ActorContext,
    project_id: &str,
    entity_id: &str,
    action: &str,
    details: &Value,
) {
    let pack_sha = state.packs.get(project_id).map(|p| p.sha256.clone());
    let details_json = details.to_string();
    let written = state.db.with_conn::<(), StorageError>(|conn| {
        let tx = conn.transaction()?;
        insert_audit(
            &tx,
            &AuditEntry {
                project_id,
                entity_type: "codegraph",
                entity_id,
                action,
                actor,
                pack_sha256: pack_sha.as_deref(),
                details_json: &details_json,
            },
        )?;
        tx.commit()?;
        Ok(())
    });
    if let Err(err) = written {
        tracing::warn!(%project_id, %action, error = %err, "trace d'audit de réindexation non écrite");
    }
}

/// Lance un job et répond aussitôt (202), ou attend sa fin si `wait` est vrai (200).
pub(crate) async fn start_job_response(
    state: &AppState,
    actor: &ActorContext,
    req: StartJobRequest,
    wait: bool,
    wait_timeout_secs: Option<u64>,
) -> Result<Response, ApiErrorResponse> {
    // Abonnement avant le lancement : la fin du job ne peut pas passer inaperçue.
    let mut bus = state.events.subscribe();
    let outcome = state
        .reindex
        .start(actor, req)
        .map_err(map_codegraph_error)?;
    if !wait {
        return Ok((StatusCode::ACCEPTED, Json(json!(outcome))).into_response());
    }
    let job_id = outcome.job.job_id.clone();
    let timeout = Duration::from_secs(wait_timeout_secs.unwrap_or(600).clamp(1, MAX_WAIT_SECS));
    let finished = wait_for_job(state, &mut bus, &job_id, timeout).await;
    match finished {
        Some(job) => Ok((StatusCode::OK, Json(json!(job))).into_response()),
        None => {
            let current = state.reindex.get(&job_id).map_err(storage_error)?;
            Ok((
                StatusCode::ACCEPTED,
                Json(json!({ "already_running": outcome.already_running, "wait_timed_out": true, "job": current })),
            )
                .into_response())
        }
    }
}

/// Attend la fin d'un job sur le bus d'événements (aucun sondage).
async fn wait_for_job(
    state: &AppState,
    bus: &mut broadcast::Receiver<crate::api::events::LiveEvent>,
    job_id: &str,
    timeout: Duration,
) -> Option<ReindexJobSnapshot> {
    let finished_now = |state: &AppState| {
        state
            .reindex
            .get(job_id)
            .ok()
            .flatten()
            .filter(|j| !j.status.is_active())
    };
    if let Some(job) = finished_now(state) {
        return Some(job);
    }
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        match tokio::time::timeout_at(deadline, bus.recv()).await {
            Err(_) => return None,
            Ok(Ok(ev)) => {
                if ev.action == "codegraph_reindex_finished"
                    && ev.entity_id.as_deref() == Some(job_id)
                {
                    return finished_now(state);
                }
            }
            Ok(Err(broadcast::error::RecvError::Lagged(_))) => {
                if let Some(job) = finished_now(state) {
                    return Some(job);
                }
            }
            Ok(Err(broadcast::error::RecvError::Closed)) => return finished_now(state),
        }
    }
}

/// `GET /v1/projects/{project_id}/graph/reindex/jobs` : jobs actifs et historique.
pub async fn list_jobs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<JobsQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    require_project(&state, &project_id)?;
    let listing = state
        .reindex
        .list(&project_id, q.limit.unwrap_or(20))
        .map_err(storage_error)?;
    Ok(Json(listing))
}

/// `GET /v1/projects/{project_id}/graph/reindex/jobs/{job_id}` : détail d'un job.
pub async fn get_job(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, job_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let job = state
        .reindex
        .get(&job_id)
        .map_err(storage_error)?
        .filter(|j| j.project_id == project_id)
        .ok_or_else(|| not_found(format!("job de réindexation introuvable : '{job_id}'")))?;
    Ok(Json(json!(job)))
}

#[derive(Debug, Default, Deserialize)]
pub struct AdminStartBody {
    /// Un seul dépôt (relance ciblée) ; absent = tous les dépôts retenus.
    #[serde(default)]
    pub repo_id: Option<String>,
    /// Si `true`, contourne le court-circuit HEAD `git ls-remote` et force le recalcul complet.
    #[serde(default)]
    pub force: bool,
}

/// `POST /v1/admin/projects/{project_id}/reindex/jobs` : lance un job (administrateur).
pub async fn admin_start_job(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    body: Option<Json<AdminStartBody>>,
) -> Result<Response, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_admin(&state, &actor)?;
    require_project(&state, &project_id)?;
    let body = body.map(|Json(b)| b).unwrap_or_default();
    let repo_id = body.repo_id.filter(|r| !r.trim().is_empty());
    let response = start_job_response(
        &state,
        &actor,
        StartJobRequest {
            project_id: project_id.clone(),
            repo_id: repo_id.clone(),
            clone_url: None,
            branch: None,
            auth_token_env: None,
            trigger: JobTrigger::Human,
            force: body.force,
        },
        false,
        None,
    )
    .await?;
    audit(
        &state,
        &actor,
        &project_id,
        repo_id.as_deref().unwrap_or(&project_id),
        "admin_reindex_started",
        &json!({ "repo_id": repo_id }),
    );
    Ok(response)
}

/// `POST /v1/admin/reindex/jobs/{job_id}/{pause|resume|cancel}` (administrateur, audité).
pub async fn admin_control_job(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((job_id, action)): Path<(String, String)>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_admin(&state, &actor)?;
    let snap = match action.as_str() {
        "pause" => state.reindex.set_paused(&job_id, true),
        "resume" => state.reindex.set_paused(&job_id, false),
        "cancel" => state.reindex.cancel(&job_id),
        other => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "bad_request",
                    "message": format!("action inconnue '{other}' (attendu : pause, resume, cancel)")
                })),
            ))
        }
    };
    let snap = snap.ok_or_else(|| {
        (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "job_not_active",
                "message": format!("le job '{job_id}' n'est pas actif (terminé ou inconnu)")
            })),
        )
    })?;
    audit(
        &state,
        &actor,
        &snap.project_id,
        &job_id,
        &format!("admin_reindex_{action}"),
        &json!({ "job_id": job_id }),
    );
    Ok(Json(json!(snap)))
}

/// `GET /v1/admin/projects/{project_id}/reindex/settings` : réglages de réindexation.
pub async fn get_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_admin(&state, &actor)?;
    require_project(&state, &project_id)?;
    let mut out = state
        .reindex
        .settings_with_meta(&project_id)
        .map_err(storage_error)?;
    if let Some(obj) = out.as_object_mut() {
        obj.insert("can_admin".into(), json!(state.licensing.is_admin(&actor)));
        obj.insert(
            "repos".into(),
            json!(state.packs.get(&project_id).map(|p| p
                .repos
                .repositories
                .iter()
                .map(|r| json!({
                    "repo_id": r.id,
                    "codegraph_enabled": r.codegraph.enabled,
                    "branch": r.codegraph.branch,
                }))
                .collect::<Vec<_>>())),
        );
    }
    Ok(Json(out))
}

/// `PUT /v1/admin/projects/{project_id}/reindex/settings` (administrateur, audité).
pub async fn put_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Json(settings): Json<ReindexSettings>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_admin(&state, &actor)?;
    require_project(&state, &project_id)?;
    state
        .reindex
        .save_settings(&project_id, &settings, &actor)
        .map_err(map_codegraph_error)?;
    audit(
        &state,
        &actor,
        &project_id,
        &project_id,
        "admin_reindex_settings_updated",
        &json!(settings),
    );
    state.emit_event(
        project_id.clone(),
        "codegraph",
        "codegraph_reindex_settings_updated",
        None,
        &actor.actor,
    );
    let out = state
        .reindex
        .settings_with_meta(&project_id)
        .map_err(storage_error)?;
    Ok(Json(out))
}

/// `POST /v1/admin/projects/{project_id}/reindex/test-embeddings` : latence et dimensions du
/// moteur d'embeddings (administrateur, audité, rien n'est écrit dans Qdrant).
pub async fn test_embeddings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_admin(&state, &actor)?;
    require_project(&state, &project_id)?;
    let probe = state
        .reindex
        .probe_embeddings(&project_id)
        .await
        .map_err(map_codegraph_error)?;
    audit(
        &state,
        &actor,
        &project_id,
        "code_embeddings",
        "admin_embeddings_tested",
        &json!({
            "ok": probe.get("ok"),
            "latency_ms": probe.get("latency_ms"),
            "dimensions": probe.get("dimensions"),
        }),
    );
    Ok(Json(probe))
}

/// `GET /v1/admin/projects/{project_id}/inference/profiles` : profils d'inférence actifs et leur
/// origine (fichier du pack), en lecture seule. Seul le nom de la variable de la clé est montré.
pub async fn inference_profiles(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_admin(&state, &actor)?;
    let pack = state
        .packs
        .get(&project_id)
        .ok_or_else(|| not_found(format!("projet introuvable : '{project_id}'")))?;
    let declared_file = pack.manifest.files.inference.clone();
    let declared = declared_file.is_some();
    let origin_file = declared_file
        .as_deref()
        .map(|rel| pack.source_dir.join(rel).display().to_string());
    let profiles: Vec<Value> = [
        &pack.inference.code_embeddings,
        &pack.inference.docs_embeddings,
        &pack.inference.code_summarizer,
        &pack.inference.advisor,
    ]
    .iter()
    .map(|p| {
        json!({
            "role": p.role.as_str(),
            "enabled": p.is_enabled(),
            "preset": p.preset,
            "protocol": p.protocol.as_str(),
            "base_url": p.base_url,
            "model": p.model,
            "dimensions": p.dimensions,
            "api_key_env": p.api_key_env,
            "timeout_ms": p.timeout_ms,
            "auto_manage_models": p.auto_manage_models,
            "model_fingerprint": p.model_fingerprint(),
        })
    })
    .collect();
    Ok(Json(json!({
        "project_id": project_id,
        "editable": false,
        "origin": {
            "pack_source": pack.source.as_str(),
            "file": origin_file,
            "declared_as": declared_file,
            "note": if declared {
                "profils lus dans le fichier d'inférence du pack ; modifiez ce fichier puis rechargez les packs"
            } else {
                "aucun fichier d'inférence déclaré dans pack.yaml : valeurs par défaut (inférence désactivée)"
            }
        },
        "profiles": profiles,
    })))
}
