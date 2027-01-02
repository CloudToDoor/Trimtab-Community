use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::auth::{extract_actor, ApiErrorResponse};
use crate::api::memory_handlers::map_memory_error;
use crate::api::AppState;
use crate::codegraph::reindex_jobs::StartJobRequest;
use crate::codegraph::{
    parse_csv_filter, CodeGraphError, GraphNetworkFilter, JobTrigger, SymbolSearchFilter,
    DEFAULT_NETWORK_LIMIT_NODES,
};

pub fn map_codegraph_error(err: CodeGraphError) -> ApiErrorResponse {
    let (status, code) = match &err {
        CodeGraphError::ProjectNotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
        CodeGraphError::InvalidInput(_) => (StatusCode::BAD_REQUEST, "bad_request"),
        CodeGraphError::GitFetch(_) => (StatusCode::BAD_GATEWAY, "git_fetch_error"),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "codegraph_error"),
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
pub struct ReindexBody {
    #[serde(default)]
    pub all: bool,
    /// Attendre la fin du job avant de répondre (scripts, essais).
    #[serde(default)]
    pub wait: bool,
    #[serde(default)]
    pub wait_timeout_secs: Option<u64>,
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub clone_url: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub auth_token_env: Option<String>,
    /// Si `true`, contourne le pré-contrôle HEAD (`git ls-remote`) et force le recalcul complet.
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Deserialize)]
pub struct GraphSearchQuery {
    pub q: String,
    pub repo_id: Option<String>,
    pub language: Option<String>,
    pub path_prefix: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize)]
pub struct GraphSymbolQuery {
    pub name: String,
    pub repo_id: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize)]
pub struct GraphEdgeQuery {
    pub symbol: String,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize)]
pub struct GraphImpactQuery {
    pub target: String,
    #[serde(default = "default_depth")]
    pub depth: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize)]
pub struct GraphNetworkQuery {
    pub repo_id: Option<String>,
    pub language: Option<String>,
    pub kind: Option<String>,
    #[serde(default = "default_include_orphans")]
    pub include_orphans: bool,
    #[serde(default = "default_network_limit")]
    pub limit_nodes: usize,
    pub q: Option<String>,
    #[serde(default)]
    pub compact: Option<bool>,
    #[serde(default = "default_include_cross_edges")]
    pub include_cross_edges: bool,
}

#[derive(Debug, Deserialize)]
pub struct BlastRadiusQuery {
    pub symbol_id: Option<i64>,
    pub target: Option<String>,
    #[serde(default = "default_blast_depth")]
    pub depth: usize,
    #[serde(default = "default_blast_limit")]
    pub limit: usize,
}

#[derive(Debug, Default, Deserialize)]
pub struct EnrichCommunitiesBody {
    #[serde(default = "default_enrich_scope")]
    pub scope: String,
}

const fn default_include_orphans() -> bool {
    true
}

const fn default_include_cross_edges() -> bool {
    true
}

const fn default_blast_depth() -> usize {
    3
}

const fn default_blast_limit() -> usize {
    180
}

fn default_enrich_scope() -> String {
    "ast".to_string()
}

const fn default_network_limit() -> usize {
    DEFAULT_NETWORK_LIMIT_NODES
}

const fn default_limit() -> usize {
    50
}

const fn default_depth() -> usize {
    2
}

/// `POST /v1/projects/{project_id}/graph/reindex` : lance un job de réindexation en tâche de
/// fond et répond aussitôt (202, `job_id`). Avec `wait: true`, attend la fin du job (200).
pub async fn reindex_repo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Json(body): Json<ReindexBody>,
) -> Result<Response, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let repo_id = if body.all {
        None
    } else {
        let Some(repo_id) = body.repo_id.filter(|s| !s.trim().is_empty()) else {
            return Err(map_codegraph_error(CodeGraphError::InvalidInput(
                "fournissez 'repo_id' ou 'all: true'".to_string(),
            )));
        };
        Some(repo_id)
    };
    crate::api::reindex_handlers::start_job_response(
        &state,
        &actor,
        StartJobRequest {
            project_id,
            repo_id,
            clone_url: body.clone_url,
            branch: body.branch,
            auth_token_env: body.auth_token_env,
            trigger: JobTrigger::from_actor(&actor),
            force: body.force,
        },
        body.wait,
        body.wait_timeout_secs,
    )
    .await
}

pub async fn search_symbols(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<GraphSearchQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let symbols = state
        .codegraph
        .search_symbols_filtered(
            &project_id,
            &q.q,
            SymbolSearchFilter {
                repo_id: q.repo_id.as_deref(),
                language: q.language.as_deref(),
                path_prefix: q.path_prefix.as_deref(),
            },
            q.limit,
        )
        .map_err(map_codegraph_error)?;
    Ok(Json(json!({ "symbols": symbols })))
}

pub async fn semantic_search_symbols(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<GraphSearchQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let res = state
        .memory
        .semantic_code_search(
            &project_id,
            &q.q,
            SymbolSearchFilter {
                repo_id: q.repo_id.as_deref(),
                language: q.language.as_deref(),
                path_prefix: q.path_prefix.as_deref(),
            },
            q.limit,
        )
        .await
        .map_err(map_memory_error)?;
    Ok(Json(json!(res)))
}

pub async fn get_symbol(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<GraphSymbolQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let symbols = state
        .codegraph
        .get_symbol(&project_id, &q.name, q.repo_id.as_deref(), q.limit)
        .map_err(map_codegraph_error)?;
    Ok(Json(json!({ "symbols": symbols })))
}

pub async fn get_callers(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<GraphEdgeQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let callers = state
        .codegraph
        .callers(&project_id, &q.symbol, q.limit)
        .map_err(map_codegraph_error)?;
    Ok(Json(json!({ "callers": callers })))
}

pub async fn get_callees(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<GraphEdgeQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let callees = state
        .codegraph
        .callees(&project_id, &q.symbol, q.limit)
        .map_err(map_codegraph_error)?;
    Ok(Json(json!({ "callees": callees })))
}

pub async fn get_impact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<GraphImpactQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let report = state
        .codegraph
        .impact(&project_id, &q.target, q.depth, q.limit)
        .map_err(map_codegraph_error)?;
    Ok(Json(json!(report)))
}

pub async fn get_network(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<GraphNetworkQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let filter = GraphNetworkFilter {
        repo_ids: parse_csv_filter(q.repo_id.as_deref(), false),
        languages: parse_csv_filter(q.language.as_deref(), true),
        kinds: parse_csv_filter(q.kind.as_deref(), true),
        include_orphans: q.include_orphans,
        limit_nodes: q.limit_nodes,
        query: q.q,
        compact: q.compact.unwrap_or(false),
        include_cross_edges: q.include_cross_edges,
    };
    let cg = state.codegraph.clone();
    let project_id_cl = project_id.clone();
    let network = tokio::task::spawn_blocking(move || cg.graph_network(&project_id_cl, &filter))
        .await
        .map_err(|e| map_codegraph_error(CodeGraphError::Io(std::io::Error::other(e.to_string()))))?
        .map_err(map_codegraph_error)?;
    Ok(Json(json!(network)))
}

#[derive(Debug, Deserialize)]
pub struct GraphBridgesQuery {
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default = "default_bridges_limit")]
    pub limit: usize,
}

const fn default_bridges_limit() -> usize {
    120
}

#[derive(Debug, Deserialize)]
pub struct LinkTaskSymbolBody {
    pub symbol_qname: String,
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub commit_sha: Option<String>,
    #[serde(default = "default_link_kind")]
    pub link_kind: String,
}

fn default_link_kind() -> String {
    "touched".to_string()
}

pub async fn get_bridges(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<GraphBridgesQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let cg = state.codegraph.clone();
    let pid = project_id.clone();
    let report = tokio::task::spawn_blocking(move || {
        cg.list_cross_repo_bridges(&pid, q.repo_id.as_deref(), q.limit)
    })
    .await
    .map_err(|e| map_codegraph_error(CodeGraphError::Io(std::io::Error::other(e.to_string()))))?
    .map_err(map_codegraph_error)?;
    Ok(Json(json!(report)))
}

pub async fn link_task_symbol(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, task_id)): Path<(String, String)>,
    Json(body): Json<LinkTaskSymbolBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    if actor.role.is_read_only() {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "forbidden",
                "message": "rôle viewer lecture seule"
            })),
        ));
    }
    let link = state
        .codegraph
        .link_task_symbol(
            &project_id,
            &task_id,
            &body.symbol_qname,
            body.repo_id.as_deref(),
            body.commit_sha.as_deref(),
            &body.link_kind,
        )
        .map_err(map_codegraph_error)?;
    Ok(Json(json!(link)))
}

pub async fn get_blast_radius(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<BlastRadiusQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let cg = state.codegraph.clone();
    let pid = project_id.clone();
    let report = tokio::task::spawn_blocking(move || {
        cg.blast_radius(&pid, q.symbol_id, q.target.as_deref(), q.depth, q.limit)
    })
    .await
    .map_err(|e| map_codegraph_error(CodeGraphError::Io(std::io::Error::other(e.to_string()))))?
    .map_err(map_codegraph_error)?;
    Ok(Json(json!(report)))
}

pub async fn get_semantic_drift(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let report = state
        .memory
        .semantic_drift(&project_id)
        .await
        .map_err(map_memory_error)?;
    Ok(Json(json!(report)))
}

pub async fn enrich_communities(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    body: Option<Json<EnrichCommunitiesBody>>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let opts = body.map(|Json(b)| b).unwrap_or_default();
    let res = state
        .memory
        .enrich_communities_with_advisor(&project_id, &opts.scope)
        .await
        .map_err(map_memory_error)?;
    state.emit_event(
        project_id,
        "codegraph",
        "communities_enriched",
        Some(&opts.scope),
        &actor.actor,
    );
    Ok(Json(json!(res)))
}
