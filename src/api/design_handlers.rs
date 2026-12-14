//! Endpoints HTTP REST du studio de design local-first (OpenPencil — D016).
//! Toutes les routes vérifient `extract_actor` (OIDC D010) et le confinement disque par `project_id`.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::auth::{extract_actor, ApiErrorResponse};
use crate::api::AppState;
use crate::design::{
    DesignApplyCmd, DesignError, DesignExportCodeCmd, DesignImportFigmaCmd, DesignInspectCmd,
    DesignLintCmd, DesignRawCallCmd, DesignScreenshotCmd,
};
use crate::domain::EvidenceSource;

pub fn map_design_error(err: DesignError) -> ApiErrorResponse {
    let msg = err.to_string();
    let (status, code) = match err {
        DesignError::ProjectNotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
        DesignError::Disabled(_) => (StatusCode::SERVICE_UNAVAILABLE, "design_disabled"),
        DesignError::ReadOnly(_) | DesignError::ToolNotAllowed(_) => {
            (StatusCode::FORBIDDEN, "design_forbidden")
        }
        DesignError::PathOutsideWorkspace(_) => {
            (StatusCode::FORBIDDEN, "design_path_outside_workspace")
        }
        DesignError::InvalidInput(_) | DesignError::Configuration(_) => {
            (StatusCode::BAD_REQUEST, "bad_request")
        }
        DesignError::AuthenticationFailed(_) => (StatusCode::BAD_GATEWAY, "design_auth_failed"),
        DesignError::Unreachable(_) => (StatusCode::BAD_GATEWAY, "design_unreachable"),
        DesignError::Timeout(_) => (StatusCode::GATEWAY_TIMEOUT, "design_timeout"),
        DesignError::Transport(_) | DesignError::Protocol(_) | DesignError::ToolFailed(_) => {
            (StatusCode::BAD_GATEWAY, "design_upstream_error")
        }
        DesignError::Domain(d) => return crate::api::handlers::map_domain_error(d),
        DesignError::Io(_) => (StatusCode::INTERNAL_SERVER_ERROR, "design_io_error"),
    };
    (
        status,
        Json(json!({
            "error": code,
            "message": msg
        })),
    )
}

#[derive(Debug, Default, Deserialize)]
pub struct DesignFilesQuery {
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub include_fig: bool,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
pub struct DesignInspectBody {
    #[serde(default)]
    pub file_path: Option<String>,
    #[serde(default)]
    pub page_id: Option<String>,
    #[serde(default)]
    pub node_ids: Vec<String>,
    #[serde(default)]
    pub depth: Option<i64>,
    #[serde(default)]
    pub include_variables: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct DesignScreenshotBody {
    #[serde(default)]
    pub file_path: Option<String>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub scale: Option<f32>,
    #[serde(default)]
    pub output_path: Option<String>,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub gate_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct DesignApplyBody {
    #[serde(default)]
    pub file_path: Option<String>,
    #[serde(default)]
    pub page_id: Option<String>,
    #[serde(default)]
    pub operations: Option<String>,
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub nodes_json: Option<String>,
    #[serde(default)]
    pub finalize: bool,
    #[serde(default)]
    pub root_ids: Vec<String>,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub gate_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct DesignLintBody {
    #[serde(default)]
    pub file_path: Option<String>,
    #[serde(default)]
    pub node_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct DesignExportCodeBody {
    #[serde(default)]
    pub file_path: Option<String>,
    #[serde(default)]
    pub framework: Option<String>,
    #[serde(default)]
    pub node_ids: Vec<String>,
    #[serde(default)]
    pub page_id: Option<String>,
    #[serde(default)]
    pub output_dir: Option<String>,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub gate_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DesignImportFigmaBody {
    pub fig_path: String,
    #[serde(default)]
    pub output_path: Option<String>,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub gate_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DesignRawCallBody {
    pub tool: String,
    #[serde(default)]
    pub arguments: Value,
    #[serde(default)]
    pub file_path: Option<String>,
}

pub async fn design_status(
    State(state): State<AppState>,
    Path(project_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let report = state
        .design
        .status(&project_id)
        .await
        .map_err(map_design_error)?;
    Ok(Json(json!(report)))
}

pub async fn design_list_files(
    State(state): State<AppState>,
    Path(project_id): Path<String>,
    Query(query): Query<DesignFilesQuery>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let report = state
        .design
        .list_files(
            &project_id,
            query.prefix.as_deref(),
            query.include_fig,
            query.limit,
        )
        .map_err(map_design_error)?;
    Ok(Json(json!(report)))
}

pub async fn design_inspect(
    State(state): State<AppState>,
    Path(project_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<DesignInspectBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let out = state
        .design
        .inspect(
            &project_id,
            DesignInspectCmd {
                file_path: body.file_path,
                page_id: body.page_id,
                node_ids: body.node_ids,
                depth: body.depth,
                include_variables: body.include_variables,
            },
        )
        .await
        .map_err(map_design_error)?;
    Ok(Json(json!(out)))
}

pub async fn design_screenshot(
    State(state): State<AppState>,
    Path(project_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<DesignScreenshotBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let task_id_clone = body.task_id.clone();
    let report = state
        .design
        .screenshot(
            &actor,
            &project_id,
            DesignScreenshotCmd {
                file_path: body.file_path,
                node_id: body.node_id.unwrap_or_default(),
                format: body.format.unwrap_or_else(|| "png".to_string()),
                scale: body.scale.unwrap_or(1.0),
                output_path: body.output_path,
                task_id: body.task_id,
                gate_id: body.gate_id,
                source: EvidenceSource::Api,
            },
        )
        .await
        .map_err(map_design_error)?;
    if report.evidence.is_some() {
        state.emit_event(
            project_id,
            "evidence",
            "design_screenshot_recorded",
            task_id_clone.as_deref(),
            &actor.actor,
        );
    }
    Ok(Json(json!(report)))
}

pub async fn design_apply(
    State(state): State<AppState>,
    Path(project_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<DesignApplyBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let task_id_clone = body.task_id.clone();
    let report = state
        .design
        .apply(
            &actor,
            &project_id,
            DesignApplyCmd {
                file_path: body.file_path,
                page_id: body.page_id,
                operations: body.operations,
                script: body.script,
                nodes_json: body.nodes_json,
                finalize: body.finalize,
                root_ids: body.root_ids,
                task_id: body.task_id,
                gate_id: body.gate_id,
                source: EvidenceSource::Api,
            },
        )
        .await
        .map_err(map_design_error)?;
    state.emit_event(
        project_id,
        "design",
        "design_applied",
        task_id_clone.as_deref(),
        &actor.actor,
    );
    Ok(Json(json!(report)))
}

pub async fn design_lint(
    State(state): State<AppState>,
    Path(project_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<DesignLintBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let report = state
        .design
        .lint(
            &project_id,
            DesignLintCmd {
                file_path: body.file_path,
                node_id: body.node_id,
            },
        )
        .await
        .map_err(map_design_error)?;
    Ok(Json(json!(report)))
}

pub async fn design_export_code(
    State(state): State<AppState>,
    Path(project_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<DesignExportCodeBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let task_id_clone = body.task_id.clone();
    let report = state
        .design
        .export_code(
            &actor,
            &project_id,
            DesignExportCodeCmd {
                file_path: body.file_path,
                framework: body
                    .framework
                    .unwrap_or_else(|| "react-tailwind".to_string()),
                node_ids: body.node_ids,
                page_id: body.page_id,
                output_dir: body.output_dir,
                task_id: body.task_id,
                gate_id: body.gate_id,
                source: EvidenceSource::Api,
            },
        )
        .await
        .map_err(map_design_error)?;
    if report.evidence.is_some() {
        state.emit_event(
            project_id,
            "design",
            "design_code_exported",
            task_id_clone.as_deref(),
            &actor.actor,
        );
    }
    Ok(Json(json!(report)))
}

pub async fn design_import_figma(
    State(state): State<AppState>,
    Path(project_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<DesignImportFigmaBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let task_id_clone = body.task_id.clone();
    let report = state
        .design
        .import_figma(
            &actor,
            &project_id,
            DesignImportFigmaCmd {
                fig_path: body.fig_path,
                output_path: body.output_path,
                task_id: body.task_id,
                gate_id: body.gate_id,
                source: EvidenceSource::Api,
            },
        )
        .await
        .map_err(map_design_error)?;
    state.emit_event(
        project_id,
        "design",
        "design_figma_imported",
        task_id_clone.as_deref(),
        &actor.actor,
    );
    Ok(Json(json!(report)))
}

pub async fn design_call_raw(
    State(state): State<AppState>,
    Path(project_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<DesignRawCallBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let report = state
        .design
        .call_raw(
            &project_id,
            DesignRawCallCmd {
                tool: body.tool,
                arguments: body.arguments,
                file_path: body.file_path,
            },
        )
        .await
        .map_err(map_design_error)?;
    Ok(Json(json!(report)))
}
