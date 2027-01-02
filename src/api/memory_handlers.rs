use std::path::PathBuf;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::auth::{extract_actor, ApiErrorResponse};
use crate::api::AppState;
use crate::codegraph::{BeaconQuery, MemoryError, VectorMapQuery};

pub fn map_memory_error(err: MemoryError) -> ApiErrorResponse {
    let (status, code) = match &err {
        MemoryError::ProjectNotFound(_)
        | MemoryError::MissingVaultDir(_)
        | MemoryError::VaultNotFound { .. }
        | MemoryError::NoteNotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
        MemoryError::VaultDirNotConfigured(_) | MemoryError::InvalidVaultPath(_) => {
            (StatusCode::BAD_REQUEST, "invalid_vault_dir")
        }
        MemoryError::InvalidInput(_) => (StatusCode::BAD_REQUEST, "bad_request"),
        MemoryError::Inference(_) => (StatusCode::BAD_REQUEST, "inference_error"),
        MemoryError::Qdrant(_) => (StatusCode::BAD_GATEWAY, "qdrant_error"),
        MemoryError::GitVault(_) => (StatusCode::BAD_GATEWAY, "git_vault_error"),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "memory_error"),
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
pub struct IndexVaultBody {
    #[serde(default)]
    pub vault_dir: Option<PathBuf>,
    #[serde(default)]
    pub vault_id: Option<String>,
    #[serde(default)]
    pub all: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct VaultListQuery {
    #[serde(default)]
    pub vault_id: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default = "default_vault_list_limit")]
    pub limit: usize,
    #[serde(default)]
    pub refresh: bool,
}

#[derive(Debug, Deserialize)]
pub struct VaultReadQuery {
    #[serde(default)]
    pub vault_id: Option<String>,
    pub path: String,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub refresh: bool,
}

const fn default_vault_list_limit() -> usize {
    100
}

#[derive(Debug, Deserialize)]
pub struct SyncCodeBody {
    pub repo_id: String,
}

#[derive(Debug, Deserialize)]
pub struct MemorySearchQuery {
    pub q: String,
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub vault_id: Option<String>,
    #[serde(default)]
    pub vault_role: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub doc_type: Option<String>,
    #[serde(default)]
    pub include_superseded: bool,
}

#[derive(Debug, Deserialize)]
pub struct VectorMapHttpQuery {
    #[serde(default = "default_vector_scope")]
    pub scope: String,
    pub repo_id: Option<String>,
    pub vault_id: Option<String>,
    #[serde(default = "default_sample_limit")]
    pub sample_limit: usize,
    #[serde(default = "default_vector_projection")]
    pub projection: String,
    #[serde(default = "default_vector_dims")]
    pub dims: usize,
    #[serde(default = "default_vector_k")]
    pub k: usize,
    #[serde(default)]
    pub include_edges: bool,
    #[serde(default)]
    pub include_both: bool,
}

fn default_vector_scope() -> String {
    "code".to_string()
}

fn default_vector_projection() -> String {
    "pca".to_string()
}

const fn default_vector_dims() -> usize {
    2
}

const fn default_vector_k() -> usize {
    12
}

const fn default_sample_limit() -> usize {
    600
}

const fn default_limit() -> usize {
    8
}

pub async fn index_vault(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    body: Option<Json<IndexVaultBody>>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let opts = body.map(|Json(b)| b).unwrap_or_default();
    if opts
        .vault_dir
        .as_deref()
        .is_some_and(|p| !p.as_os_str().is_empty())
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "forbidden",
                "message": "le champ 'vault_dir' arbitraire est désactivé sur l'API HTTP (D010) : déclarez vos vaults dans pack.yaml et utilisez 'vault_id' ou 'all: true'"
            })),
        ));
    }
    let report = state
        .memory
        .index_vault_target(
            &actor,
            &project_id,
            opts.vault_id.as_deref(),
            None,
            opts.all,
        )
        .await
        .map_err(map_memory_error)?;
    state.emit_event(
        project_id,
        "vault",
        "vault_indexed",
        opts.vault_id.as_deref(),
        &actor.actor,
    );
    Ok(Json(json!(report)))
}

pub async fn vault_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<VaultListQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let res = state
        .memory
        .list_vault_notes_synced(
            &project_id,
            q.vault_id.as_deref(),
            q.prefix.as_deref(),
            q.limit,
            q.refresh,
        )
        .await
        .map_err(map_memory_error)?;
    Ok(Json(json!(res)))
}

pub async fn vault_read(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<VaultReadQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let note = state
        .memory
        .read_vault_note_synced(
            &project_id,
            q.vault_id.as_deref(),
            &q.path,
            q.max_bytes,
            q.refresh,
        )
        .await
        .map_err(map_memory_error)?;
    Ok(Json(json!(note)))
}

pub async fn sync_code_vectors(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Json(body): Json<SyncCodeBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let report = state
        .memory
        .sync_code_vectors(&actor, &project_id, &body.repo_id)
        .await
        .map_err(map_memory_error)?;
    state.emit_event(
        project_id,
        "codegraph",
        "code_vectors_synced",
        Some(&body.repo_id),
        &actor.actor,
    );
    Ok(Json(json!(report)))
}

pub async fn memory_search(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<MemorySearchQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let filter = crate::codegraph::MemorySearchFilter {
        repo_id: q.repo_id.as_deref(),
        vault_id: q.vault_id.as_deref(),
        vault_role: q.vault_role.as_deref(),
        language: q.language.as_deref(),
        path_prefix: q.path_prefix.as_deref(),
        doc_type: q.doc_type.as_deref(),
        include_superseded: q.include_superseded,
    };
    let res = state
        .memory
        .hybrid_search_filtered(&project_id, &q.q, &filter, q.limit)
        .await
        .map_err(map_memory_error)?;
    Ok(Json(json!(res)))
}

#[derive(Debug, Deserialize)]
pub struct KnowledgeTimelineQuery {
    pub q: String,
    #[serde(default = "default_timeline_limit")]
    pub limit: usize,
}

const fn default_timeline_limit() -> usize {
    20
}

pub async fn knowledge_timeline(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<KnowledgeTimelineQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let timeline = state
        .memory
        .build_knowledge_timeline(&project_id, &q.q, q.limit)
        .await
        .map_err(map_memory_error)?;
    Ok(Json(json!(timeline)))
}

pub async fn get_vector_map(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<VectorMapHttpQuery>,
) -> Result<impl IntoResponse, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let outcome = state
        .memory
        .vector_map_v14(
            &project_id,
            &VectorMapQuery {
                scope: q.scope,
                repo_id: q.repo_id,
                vault_id: q.vault_id,
                sample_limit: q.sample_limit,
                projection: q.projection,
                dims: q.dims,
                k: q.k,
                include_edges: q.include_edges,
                include_both: q.include_both,
            },
        )
        .await
        .map_err(map_memory_error)?;

    let mut out_headers = HeaderMap::new();
    let cache_tag = if outcome.cache_hit { "HIT" } else { "MISS" };
    out_headers.insert("x-trimtab-cache", HeaderValue::from_static(cache_tag));
    Ok((out_headers, Json(json!(outcome.response))))
}

pub async fn query_beacon(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Json(body): Json<BeaconQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let res = state
        .memory
        .query_beacon(&project_id, &body)
        .await
        .map_err(map_memory_error)?;
    Ok(Json(json!(res)))
}
