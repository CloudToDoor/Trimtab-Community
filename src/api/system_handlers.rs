//! Routes d'instance V1.8.1 : licence, feature flags, onboarding et rapports Trimtab.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::auth::{extract_actor, ApiErrorResponse};
use crate::api::AppState;
use crate::licensing::LicensingError;
use crate::reporting::{ReportDraft, ReportError, ReportStatus};

pub(crate) fn licensing_error(err: LicensingError) -> ApiErrorResponse {
    let (status, code) = match &err {
        LicensingError::UnknownFlag(_) => (StatusCode::NOT_FOUND, "unknown_flag"),
        LicensingError::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
        LicensingError::Locked { .. } => (StatusCode::CONFLICT, "flag_locked"),
        LicensingError::NotToggleable(_) => (StatusCode::CONFLICT, "flag_not_toggleable"),
        LicensingError::NotEntitled { .. } => (StatusCode::PAYMENT_REQUIRED, "not_entitled"),
        LicensingError::Invalid(_) => (StatusCode::BAD_REQUEST, "invalid_request"),
        LicensingError::Storage(_) => (StatusCode::INTERNAL_SERVER_ERROR, "storage_error"),
    };
    (
        status,
        Json(json!({ "error": code, "message": err.to_string() })),
    )
}

pub(crate) fn report_error(err: ReportError) -> ApiErrorResponse {
    let (status, code) = match &err {
        ReportError::Disabled(_) => (StatusCode::FORBIDDEN, "report_disabled"),
        ReportError::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
        ReportError::Invalid(_) => (StatusCode::BAD_REQUEST, "invalid_report"),
        ReportError::NotFound(_) => (StatusCode::NOT_FOUND, "report_not_found"),
        ReportError::Conflict(_) => (StatusCode::CONFLICT, "report_conflict"),
        ReportError::RateLimited(_) => (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
        ReportError::Licensing(_) | ReportError::Storage(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "storage_error")
        }
    };
    (
        status,
        Json(json!({ "error": code, "message": err.to_string() })),
    )
}

/// `GET /v1/system/licence` : édition, licence, flags effectifs, onboarding et droits du lecteur.
pub async fn licence_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let overview = state.licensing.overview(&actor).map_err(licensing_error)?;
    Ok(Json(json!(overview)))
}

#[derive(Debug, Deserialize)]
pub struct OnboardingBody {
    pub terms_version: String,
}

/// `POST /v1/system/onboarding/accept` : acceptation des conditions (humain uniquement).
pub async fn accept_onboarding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<OnboardingBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let status = state
        .licensing
        .accept_onboarding(&actor, &body.terms_version)
        .map_err(licensing_error)?;
    Ok(Json(json!(status)))
}

#[derive(Debug, Deserialize)]
pub struct FlagBody {
    pub enabled: bool,
    #[serde(default)]
    pub reason: String,
}

/// `PUT /v1/system/flags/{flag_key}` : surcharge d'un flag (groupe administrateur uniquement).
pub async fn set_flag(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(flag_key): Path<String>,
    Json(body): Json<FlagBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let flag = state
        .licensing
        .set_flag(&actor, &flag_key, body.enabled, &body.reason)
        .map_err(licensing_error)?;
    Ok(Json(json!(flag)))
}

#[derive(Debug, Deserialize)]
pub struct ReportListQuery {
    #[serde(default = "default_limit")]
    pub limit: usize,
}

const fn default_limit() -> usize {
    50
}

/// `GET /v1/system/reports` : derniers rapports, sans leur corps. Le contenu d'un signalement
/// de sécurité est réservé à son auteur et aux administrateurs.
pub async fn list_reports(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ReportListQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let reports = state
        .reporting
        .list(&actor, q.limit)
        .map_err(report_error)?;
    Ok(Json(json!({
        "publication_mode": state.reporting.publication_mode(),
        "reports": reports
    })))
}

/// `GET /v1/system/reports/{report_id}` : rapport complet et, s'il reste à publier, ses
/// instructions de publication.
pub async fn get_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(report_id): Path<String>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let detail = state
        .reporting
        .detail(&actor, &report_id)
        .map_err(report_error)?;
    Ok(Json(json!(detail)))
}

/// `POST /v1/system/reports` : audite, vérifie et documente un rapport ; le publie aussitôt si
/// l'utilisateur a confié son jeton GitHub à l'instance.
pub async fn submit_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(draft): Json<ReportDraft>,
) -> Result<(StatusCode, Json<Value>), ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let outcome = state
        .reporting
        .submit_and_publish(&actor, draft)
        .await
        .map_err(report_error)?;
    Ok((StatusCode::CREATED, Json(json!(outcome))))
}

#[derive(Debug, Deserialize)]
pub struct PublishedBody {
    pub url: String,
}

/// `POST /v1/system/reports/{report_id}/published` : enregistre l'URL GitHub du rapport publié
/// (auteur du rapport ou administrateur).
pub async fn confirm_report_published(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(report_id): Path<String>,
    Json(body): Json<PublishedBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let report = state
        .reporting
        .confirm_published(&actor, &report_id, &body.url)
        .map_err(report_error)?;
    Ok(Json(json!(report)))
}

#[derive(Debug, Deserialize)]
pub struct ResolveReportBody {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

/// `POST /v1/system/reports/{report_id}/resolve` : clôt (`resolved`) ou archive (`archived`) un
/// rapport automatique résolu ou obsolète (réservé aux administrateurs).
pub async fn resolve_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(report_id): Path<String>,
    Json(body): Json<ResolveReportBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let target = match body
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => ReportStatus::Resolved,
        Some(raw) => ReportStatus::from_resolution_slug(raw).ok_or_else(|| {
            report_error(ReportError::Invalid(format!(
                "statut de clôture inconnu : '{raw}' (attendu : resolved ou archived)"
            )))
        })?,
    };
    let report = state
        .reporting
        .resolve_or_archive(&actor, &report_id, target, body.note.as_deref())
        .map_err(report_error)?;
    Ok(Json(json!(report)))
}

/// `GET /v1/system/update-check` : vérifie (avec cache 6 h, désactivable par
/// `TRIMTAB_DISABLE_UPDATE_CHECK=1`) si une version plus récente de Trimtab est publiée.
pub async fn update_check(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let status = state.update_checker.check().await;
    Ok(Json(json!(status)))
}
