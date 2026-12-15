use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use futures_core::Stream;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::broadcast;

use crate::config::{RemoteServer, SyncTarget};
use crate::engine::{SyncEngine, SyncEvent};
use crate::fleet::{run_local_trimtab_enroll, LocalEnrollRequest};
use crate::windows::{
    build_target_from_windows_task, delete_windows_task, disable_windows_task,
    get_autostart_status, list_windows_trimtab_tasks, open_in_system, set_autostart_enabled,
};

const INDEX_HTML_TEMPLATE: &str = include_str!("ui/index.html");
const STYLE_CSS: &str = include_str!("ui/style.css");
const APP_JS: &str = include_str!("ui/app.js");

#[derive(Clone)]
pub struct WebState {
    pub engine: SyncEngine,
    pub csrf_token: Arc<String>,
    pub bind_port: u16,
}

impl WebState {
    pub fn new(engine: SyncEngine, bind_addr: SocketAddr) -> Self {
        let token = generate_session_csrf_token();
        Self {
            engine,
            csrf_token: Arc::new(token),
            bind_port: bind_addr.port(),
        }
    }
}

/// Génère un jeton CSRF de 256 bits via le CSPRNG OS (`getrandom`, M1).
fn generate_session_csrf_token() -> String {
    let mut bytes = [0u8; 32];
    if getrandom::fill(&mut bytes).is_ok() {
        return hex::encode(bytes);
    }
    // Repli extrêmement improbable si l'OS échoue : SHA-256 horodaté
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hex::encode(hasher.finalize())
}

pub fn build_router(state: WebState) -> Router {
    let api_routes = Router::new()
        .route("/state", get(get_state))
        .route("/events", get(sse_events))
        .route("/sync-all", post(post_sync_all))
        .route("/global-pause", post(post_global_pause))
        .route("/targets", post(post_upsert_target))
        .route(
            "/targets/{id}",
            put(put_upsert_target).delete(delete_target_handler),
        )
        .route("/targets/{id}/sync", post(post_sync_target))
        .route("/targets/{id}/pause", post(post_pause_target))
        .route("/targets/{id}/open", post(post_open_target))
        .route("/remotes", post(post_upsert_remote))
        .route("/remotes/{id}", delete(delete_remote_handler))
        .route("/remotes/{id}/discover", post(post_discover_remote))
        .route("/fleet", get(get_fleet_statuses))
        .route("/fleet/refresh", post(post_refresh_fleet))
        .route("/fleet/enroll", post(post_enroll_local))
        .route("/windows/tasks", get(get_windows_tasks))
        .route("/windows/tasks/import", post(post_import_windows_task))
        .route(
            "/windows/tasks/{name}/disable",
            post(post_disable_windows_task),
        )
        .route("/windows/tasks/{name}", delete(delete_windows_task_handler))
        .route(
            "/windows/autostart",
            get(get_windows_autostart).post(post_windows_autostart),
        );

    Router::new()
        .route("/", get(serve_index))
        .route("/assets/style.css", get(serve_css))
        .route("/assets/app.js", get(serve_js))
        .route("/healthz", get(healthz))
        .nest("/api", api_routes)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_guard_middleware,
        ))
        .with_state(state)
}

async fn security_guard_middleware(
    State(state): State<WebState>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    // 1. Anti DNS-rebinding (H2) : Host obligatoire, ASCII strict, loopback + port exact
    let Some(host_val) = req.headers().get(header::HOST) else {
        return json_error(
            StatusCode::FORBIDDEN,
            "missing_host",
            "accès refusé : en-tête Host manquant",
        );
    };
    let Ok(host_str) = host_val.to_str() else {
        return json_error(
            StatusCode::FORBIDDEN,
            "invalid_host",
            "accès refusé : en-tête Host non ASCII",
        );
    };
    if !is_expected_loopback_host(host_str, state.bind_port) {
        return json_error(
            StatusCode::FORBIDDEN,
            "invalid_host",
            "accès refusé : en-tête Host hors loopback ou port inattendu",
        );
    }

    // 2. Défense Fetch Metadata : bloquer cross-site sur /api/*
    if req.uri().path().starts_with("/api/") {
        if let Some(sfs) = req.headers().get("sec-fetch-site") {
            let Ok(sfs_str) = sfs.to_str() else {
                return json_error(StatusCode::FORBIDDEN, "invalid_fetch_site", "accès refusé");
            };
            if sfs_str.eq_ignore_ascii_case("cross-site") {
                return json_error(
                    StatusCode::FORBIDDEN,
                    "cross_site_forbidden",
                    "requête cross-site refusée sur l'API locale",
                );
            }
        }
    }

    // 3. Sur toute mutation HTTP, vérifier Origin (si présent) ET le jeton CSRF de session
    if matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    ) {
        if let Some(origin_val) = req.headers().get(header::ORIGIN) {
            let Ok(origin_str) = origin_val.to_str() else {
                return json_error(
                    StatusCode::FORBIDDEN,
                    "invalid_origin",
                    "en-tête Origin invalide",
                );
            };
            if !is_expected_loopback_origin(origin_str, state.bind_port) {
                return json_error(
                    StatusCode::FORBIDDEN,
                    "invalid_origin",
                    "requête cross-origin refusée",
                );
            }
        }
        let provided = req
            .headers()
            .get("x-trimtab-sync-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !constant_time_eq(provided.as_bytes(), state.csrf_token.as_bytes()) {
            return json_error(
                StatusCode::FORBIDDEN,
                "invalid_csrf_token",
                "jeton de session local manquant ou invalide (rechargez la page)",
            );
        }
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    resp
}

fn parse_strict_host_port(raw: &str) -> Option<(&str, Option<u16>)> {
    let s = raw.trim();
    if s.is_empty() || s.contains('@') || s.contains('/') || s.chars().any(char::is_whitespace) {
        return None;
    }
    if let Some(after_open) = s.strip_prefix('[') {
        let (addr, rest) = after_open.split_once(']')?;
        if addr != "::1" {
            return None;
        }
        if rest.is_empty() {
            return Some(("[::1]", None));
        }
        let port_str = rest.strip_prefix(':')?;
        let port: u16 = port_str.parse().ok()?;
        return Some(("[::1]", Some(port)));
    }
    match s.split_once(':') {
        Some((host, port_str)) => {
            let port: u16 = port_str.parse().ok()?;
            Some((host, Some(port)))
        }
        None => Some((s, None)),
    }
}

fn is_expected_loopback_host(host: &str, expected_port: u16) -> bool {
    let Some((h, port_opt)) = parse_strict_host_port(host) else {
        return false;
    };
    let h_lower = h.to_ascii_lowercase();
    if !matches!(h_lower.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
        return false;
    }
    match port_opt {
        Some(p) => p == expected_port,
        None => expected_port == 80,
    }
}

fn is_expected_loopback_origin(origin: &str, expected_port: u16) -> bool {
    let trimmed = origin.trim();
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return false;
    };
    is_expected_loopback_host(rest, expected_port)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn serve_index(State(state): State<WebState>) -> impl IntoResponse {
    let rendered = INDEX_HTML_TEMPLATE.replace("__TRIMTAB_SYNC_TOKEN__", &state.csrf_token);
    ([(header::CACHE_CONTROL, "no-store")], Html(rendered))
}

async fn serve_css() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        STYLE_CSS,
    )
}

async fn serve_js() -> impl IntoResponse {
    (
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        APP_JS,
    )
}

async fn healthz(State(state): State<WebState>) -> Json<Value> {
    let full = state.engine.full_state();
    Json(json!({
        "status": "ok",
        "service": "trimtab-sync",
        "version": full.version,
        "targets_count": full.summary.total,
        "alerts_count": full.summary.alerts,
        "fleet_alerts_count": full.summary.fleet_alerts,
        "fleet_alert_level": full.summary.fleet_alert_level,
        "fleet_alert_summary": full.summary.fleet_alert_summary,
        "global_paused": full.global_paused
    }))
}

async fn get_state(State(state): State<WebState>) -> Json<Value> {
    Json(json!(state.engine.full_state()))
}

type RecvStep = (
    broadcast::Receiver<SyncEvent>,
    Result<SyncEvent, broadcast::error::RecvError>,
);
type RecvFuture = Pin<Box<dyn Future<Output = RecvStep> + Send>>;

/// Stream SSE véritablement asynchrone sur `broadcast::Receiver::recv()` (C2 : zéro polling, zéro spawn).
struct BroadcastSseStream {
    rx: Option<broadcast::Receiver<SyncEvent>>,
    pending: Option<RecvFuture>,
}

impl BroadcastSseStream {
    fn new(rx: broadcast::Receiver<SyncEvent>) -> Self {
        Self {
            rx: Some(rx),
            pending: None,
        }
    }
}

impl Stream for BroadcastSseStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.pending.is_none() {
            let Some(mut rx) = self.rx.take() else {
                return Poll::Ready(None);
            };
            self.pending = Some(Box::pin(async move {
                let res = rx.recv().await;
                (rx, res)
            }));
        }
        let Some(fut) = self.pending.as_mut() else {
            return Poll::Ready(None);
        };
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready((rx, res)) => {
                self.pending = None;
                match res {
                    Ok(evt) => {
                        self.rx = Some(rx);
                        let data = serde_json::to_string(&evt).unwrap_or_else(|_| "{}".to_string());
                        Poll::Ready(Some(Ok(Event::default().event(evt.kind).data(data))))
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        self.rx = Some(rx);
                        Poll::Ready(Some(Ok(Event::default()
                            .event("state_changed")
                            .data("{\"kind\":\"state_changed\"}"))))
                    }
                    Err(broadcast::error::RecvError::Closed) => Poll::Ready(None),
                }
            }
        }
    }
}

async fn sse_events(
    State(state): State<WebState>,
    _headers: HeaderMap,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let stream = BroadcastSseStream::new(state.engine.subscribe_events());
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(20))
            .text("keep-alive"),
    )
}

async fn post_sync_all(State(state): State<WebState>) -> Json<Value> {
    let eng = state.engine;
    tokio::spawn(async move {
        let _ = eng.sync_all_now("manual").await;
    });
    Json(json!({
        "started": true
    }))
}

#[derive(Deserialize)]
struct PausePayload {
    paused: bool,
}

async fn post_global_pause(
    State(state): State<WebState>,
    Json(body): Json<PausePayload>,
) -> Response {
    match state.engine.set_global_paused(body.paused) {
        Ok(_) => Json(json!(state.engine.full_state())).into_response(),
        Err(err) => json_error(StatusCode::BAD_REQUEST, "config_error", &err.to_string()),
    }
}

async fn post_upsert_target(
    State(state): State<WebState>,
    Json(target): Json<SyncTarget>,
) -> Response {
    match state.engine.upsert_target(target) {
        Ok(_) => {
            let eng = state.engine.clone();
            tokio::spawn(async move {
                eng.inspect_all_targets().await;
            });
            Json(json!(state.engine.full_state())).into_response()
        }
        Err(err) => json_error(
            StatusCode::BAD_REQUEST,
            "validation_error",
            &err.to_string(),
        ),
    }
}

async fn put_upsert_target(
    State(state): State<WebState>,
    Path(id): Path<String>,
    Json(mut target): Json<SyncTarget>,
) -> Response {
    target.id = id;
    match state.engine.upsert_target(target) {
        Ok(_) => {
            let eng = state.engine.clone();
            tokio::spawn(async move {
                eng.inspect_all_targets().await;
            });
            Json(json!(state.engine.full_state())).into_response()
        }
        Err(err) => json_error(
            StatusCode::BAD_REQUEST,
            "validation_error",
            &err.to_string(),
        ),
    }
}

async fn delete_target_handler(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    match state.engine.delete_target(&id) {
        Ok(_) => Json(json!(state.engine.full_state())).into_response(),
        Err(err) => json_error(StatusCode::NOT_FOUND, "not_found", &err.to_string()),
    }
}

async fn post_sync_target(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    match state.engine.sync_target_now(&id, "manual").await {
        Ok(rt) => Json(json!(rt)).into_response(),
        Err(err) => json_error(StatusCode::NOT_FOUND, "sync_error", &err),
    }
}

async fn post_pause_target(
    State(state): State<WebState>,
    Path(id): Path<String>,
    Json(body): Json<PausePayload>,
) -> Response {
    match state.engine.set_target_paused(&id, body.paused) {
        Ok(_) => Json(json!(state.engine.full_state())).into_response(),
        Err(err) => json_error(StatusCode::NOT_FOUND, "not_found", &err.to_string()),
    }
}

async fn post_open_target(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let cfg = state.engine.config_snapshot();
    let Some(target) = cfg.targets.iter().find(|t| t.id == id) else {
        return json_error(StatusCode::NOT_FOUND, "not_found", "cible introuvable");
    };
    if crate::config::is_unc_path(&target.work_tree) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "unc_forbidden",
            "chemin UNC réseau refusé",
        );
    }
    let path = std::path::Path::new(target.work_tree.trim());
    if !path.is_dir() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "missing_dir",
            "dossier local inexistant",
        );
    }
    match open_in_system(&target.work_tree) {
        Ok(()) => Json(json!({ "opened": true })).into_response(),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "open_error", &err),
    }
}

async fn post_upsert_remote(
    State(state): State<WebState>,
    Json(remote): Json<RemoteServer>,
) -> Response {
    match state.engine.upsert_remote(remote) {
        Ok(_) => Json(json!(state.engine.full_state())).into_response(),
        Err(err) => json_error(
            StatusCode::BAD_REQUEST,
            "validation_error",
            &err.to_string(),
        ),
    }
}

async fn delete_remote_handler(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    match state.engine.delete_remote(&id) {
        Ok(_) => Json(json!(state.engine.full_state())).into_response(),
        Err(err) => json_error(StatusCode::NOT_FOUND, "not_found", &err.to_string()),
    }
}

async fn post_discover_remote(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let cfg = state.engine.config_snapshot();
    let Some(remote) = cfg.remotes.iter().find(|r| r.id == id) else {
        return json_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "serveur distant introuvable",
        );
    };
    match state.engine.discover_remote_projects(remote).await {
        Ok(projects) => Json(json!({
            "remote_id": id,
            "projects": projects
        }))
        .into_response(),
        Err(err) => json_error(StatusCode::BAD_GATEWAY, "remote_unreachable", &err),
    }
}

async fn get_windows_tasks(State(state): State<WebState>) -> Response {
    let cfg = state.engine.config_snapshot();
    let imported: Vec<String> = cfg
        .targets
        .iter()
        .filter_map(|t| t.imported_from_task.clone())
        .collect();
    match list_windows_trimtab_tasks(&imported).await {
        Ok(tasks) => Json(json!({
            "supported": crate::windows::is_windows_platform(),
            "tasks": tasks
        }))
        .into_response(),
        Err(err) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "windows_task_error",
            &err,
        ),
    }
}

#[derive(Deserialize)]
struct ImportTaskPayload {
    task_name: String,
    #[serde(default)]
    disable_after_import: bool,
}

async fn post_import_windows_task(
    State(state): State<WebState>,
    Json(body): Json<ImportTaskPayload>,
) -> Response {
    let cfg = state.engine.config_snapshot();
    let imported: Vec<String> = cfg
        .targets
        .iter()
        .filter_map(|t| t.imported_from_task.clone())
        .collect();
    let tasks = match list_windows_trimtab_tasks(&imported).await {
        Ok(t) => t,
        Err(err) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "windows_task_error",
                &err,
            );
        }
    };
    let Some(found) = tasks
        .iter()
        .find(|t| t.task_name.eq_ignore_ascii_case(body.task_name.trim()))
    else {
        return json_error(
            StatusCode::NOT_FOUND,
            "task_not_found",
            "tâche planifiée Windows introuvable",
        );
    };
    let target = match build_target_from_windows_task(found) {
        Ok(t) => t,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, "import_error", &err),
    };
    if let Err(err) = state.engine.upsert_target(target.clone()) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "validation_error",
            &err.to_string(),
        );
    }
    let mut disabled = false;
    if body.disable_after_import && disable_windows_task(&found.task_name).await.is_ok() {
        disabled = true;
    }
    let eng = state.engine.clone();
    tokio::spawn(async move {
        eng.inspect_all_targets().await;
    });
    Json(json!({
        "imported_target": target,
        "disabled_windows_task": disabled,
        "state": state.engine.full_state()
    }))
    .into_response()
}

async fn post_disable_windows_task(Path(name): Path<String>) -> Response {
    match disable_windows_task(&name).await {
        Ok(()) => Json(json!({ "disabled": true, "task_name": name })).into_response(),
        Err(err) => json_error(StatusCode::BAD_REQUEST, "windows_task_error", &err),
    }
}

async fn delete_windows_task_handler(Path(name): Path<String>) -> Response {
    match delete_windows_task(&name).await {
        Ok(()) => Json(json!({ "deleted": true, "task_name": name })).into_response(),
        Err(err) => json_error(StatusCode::BAD_REQUEST, "windows_task_error", &err),
    }
}

async fn get_windows_autostart() -> Json<Value> {
    Json(json!(get_autostart_status().await))
}

#[derive(Deserialize)]
struct AutostartPayload {
    enabled: bool,
}

async fn post_windows_autostart(Json(body): Json<AutostartPayload>) -> Response {
    match set_autostart_enabled(body.enabled).await {
        Ok(status) => Json(json!(status)).into_response(),
        Err(err) => json_error(StatusCode::BAD_REQUEST, "autostart_error", &err),
    }
}

async fn get_fleet_statuses(State(state): State<WebState>) -> Json<Value> {
    Json(json!({
        "fleet": state.engine.fleet_statuses()
    }))
}

#[derive(Debug, Default, Deserialize)]
struct RefreshFleetPayload {
    #[serde(default)]
    remote_id: Option<String>,
}

async fn post_refresh_fleet(
    State(state): State<WebState>,
    Json(body): Json<RefreshFleetPayload>,
) -> Json<Value> {
    let items = state
        .engine
        .refresh_fleet_statuses(body.remote_id.as_deref())
        .await;
    Json(json!({
        "fleet": items,
        "state": state.engine.full_state()
    }))
}

async fn post_enroll_local(
    State(state): State<WebState>,
    Json(body): Json<LocalEnrollRequest>,
) -> Response {
    match run_local_trimtab_enroll(&body).await {
        Ok(res) => {
            if res.executed {
                let eng = state.engine.clone();
                tokio::spawn(async move {
                    let _ = eng.refresh_fleet_statuses(None).await;
                });
            }
            Json(json!(res)).into_response()
        }
        Err(err) => json_error(StatusCode::BAD_REQUEST, "enroll_error", &err),
    }
}

fn json_error(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({
            "error": code,
            "message": message
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_and_origin_guards_reject_spoofed_loopback_and_wrong_ports() {
        assert!(is_expected_loopback_host("127.0.0.1:7421", 7421));
        assert!(is_expected_loopback_host("localhost:7421", 7421));
        assert!(is_expected_loopback_host("[::1]:7421", 7421));

        assert!(!is_expected_loopback_host("127.0.0.1:8080", 7421));
        assert!(!is_expected_loopback_host("[::1].evil.com", 7421));
        assert!(!is_expected_loopback_host("localhost:foo@evil.com", 7421));
        assert!(!is_expected_loopback_origin("http://127.0.0.1:3000", 7421));
        assert!(!is_expected_loopback_origin("https://127.0.0.1:7421", 7421));
        assert!(is_expected_loopback_origin("http://127.0.0.1:7421", 7421));
    }
}
