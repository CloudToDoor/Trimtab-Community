pub mod admin_handlers;
pub mod advisor_handlers;
pub mod auth;
pub mod design_handlers;
pub mod events;
pub mod exec_handlers;
pub mod forge_handlers;
pub mod graph_handlers;
pub mod handlers;
pub mod memory_handlers;
pub mod metrics_handlers;
pub mod openapi;
pub mod radar_handlers;
pub mod reindex_handlers;
pub mod system_handlers;
pub mod update_check;

use std::sync::Arc;
use std::time::Instant;

use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Serialize;
use serde_json::Value;

use crate::advisor::AdvisorEngine;
use crate::api::auth::extract_actor;
use crate::api::events::{LiveEvent, SseTicketStore, LIVE_BUS_CAPACITY};
use crate::api::update_check::UpdateChecker;
use crate::codegraph::{CodeGraphEngine, MemoryEngine, MemoryError, ReindexJobManager};
use crate::config::AppConfig;
use crate::design::{DesignEngine, DesignHealthSummary};
use crate::domain::ProtocolEngine;
use crate::exec::{ExecEngine, ExecHealthSummary};
use crate::forge::ForgeEngine;
use crate::licensing::{flags, LicenseInfo, LicensingEngine, LicensingHealth};
use crate::mcp::handle_mcp_http;
use crate::pack::{PackRegistry, PackStore};
use crate::radar::RadarEngine;
use crate::reporting::github::GithubPublisher;
use crate::reporting::ReportingEngine;
use crate::security::OidcVerifier;
use crate::storage::Database;
use crate::ui::{
    app_js, components_css, experience_css, experience_js, graph_explorer_js, index_html,
    math_viz_js, render_engine_js, tokens_css, vector_map_js,
};
use tokio::sync::broadcast;

/// État partagé de l'application HTTP (4 piliers + MCP + SSE temps réel + Micro-UI).
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub db: Database,
    pub packs: PackStore,
    pub engine: ProtocolEngine,
    pub codegraph: CodeGraphEngine,
    pub memory: MemoryEngine,
    pub forge: ForgeEngine,
    pub advisor: AdvisorEngine,
    pub radar: RadarEngine,
    pub design: DesignEngine,
    pub exec: ExecEngine,
    pub oidc: OidcVerifier,
    pub licensing: LicensingEngine,
    pub reporting: ReportingEngine,
    pub reindex: ReindexJobManager,
    pub events: broadcast::Sender<LiveEvent>,
    pub sse_tickets: SseTicketStore,
    pub update_checker: UpdateChecker,
    pub started_at: Instant,
}

impl AppState {
    /// État par défaut : édition personnelle, aucune publication par l'instance. Rien n'est lu
    /// dans l'environnement ici ; `trimtab serve` applique ensuite la licence déclarée
    /// ([`Self::with_license`]) et le jeton GitHub de l'utilisateur
    /// ([`Self::with_report_publisher`]).
    pub fn new(
        config: Arc<AppConfig>,
        db: Database,
        packs: Arc<PackRegistry>,
    ) -> Result<Self, MemoryError> {
        let pack_store = PackStore::new(packs);
        let engine = ProtocolEngine::new(db.clone(), pack_store.clone());
        let codegraph =
            CodeGraphEngine::new(db.clone(), pack_store.clone(), config.work_dir.clone());
        let memory = MemoryEngine::new(
            db.clone(),
            pack_store.clone(),
            codegraph.clone(),
            &config.qdrant_url,
        )?;
        let forge = ForgeEngine::new(
            db.clone(),
            pack_store.clone(),
            engine.clone(),
            codegraph.clone(),
            config.work_dir.clone(),
        )
        .map_err(|e| MemoryError::Io(std::io::Error::other(e.to_string())))?;
        let advisor = AdvisorEngine::new(pack_store.clone(), engine.clone(), memory.clone());
        let radar = RadarEngine::new(db.clone(), pack_store.clone(), engine.clone())
            .map_err(|e| MemoryError::Io(std::io::Error::other(e.to_string())))?;
        let design = DesignEngine::new(pack_store.clone(), engine.clone())
            .map_err(|e| MemoryError::Io(std::io::Error::other(e.to_string())))?;
        let exec = ExecEngine::new(
            db.clone(),
            pack_store.clone(),
            engine.clone(),
            config.work_dir.clone(),
        );
        let oidc = OidcVerifier::new(config.oidc.clone())
            .map_err(|e| MemoryError::Io(std::io::Error::other(e.to_string())))?;
        let licensing = LicensingEngine::new(
            db.clone(),
            LicenseInfo::personal(),
            config.oidc.enabled,
            config.oidc.admin_group.clone(),
        );
        let reporting = ReportingEngine::new(db.clone(), licensing.clone());
        let (events, _) = broadcast::channel(LIVE_BUS_CAPACITY);
        let reindex = ReindexJobManager::new(
            db.clone(),
            pack_store.clone(),
            codegraph.clone(),
            memory.clone(),
        );
        let bus = events.clone();
        reindex.set_emitter(Arc::new(move |project_id, action, job_id, data| {
            let ev = LiveEvent::new(
                project_id,
                "codegraph",
                action,
                Some(job_id),
                "trimtab-reindex",
            )
            .with_data(data);
            let _ = bus.send(ev);
        }));
        Ok(Self {
            config,
            db,
            packs: pack_store,
            engine,
            codegraph,
            memory,
            forge,
            advisor,
            radar,
            design,
            exec,
            oidc,
            licensing,
            reporting,
            reindex,
            events,
            sse_tickets: SseTicketStore::default(),
            update_checker: UpdateChecker::from_env(),
            started_at: Instant::now(),
        })
    }

    /// Applique la licence effective (licence déclarée au démarrage, tests, futur fournisseur de
    /// licences signées).
    pub fn with_license(mut self, license: LicenseInfo) -> Self {
        self.licensing = LicensingEngine::new(
            self.db.clone(),
            license,
            self.config.oidc.enabled,
            self.config.oidc.admin_group.clone(),
        );
        self.reporting = self.reporting.with_licensing(self.licensing.clone());
        self
    }

    /// Autorise l'instance à publier elle-même les rapports vérifiés, avec le jeton GitHub que
    /// l'utilisateur lui a confié.
    pub fn with_report_publisher(mut self, publisher: GithubPublisher) -> Self {
        self.reporting = self.reporting.with_publisher(publisher);
        self
    }

    /// Remplace le transport d'exécution distante (utile pour les tests ou un futur agent mTLS).
    pub fn with_exec_transport(
        mut self,
        transport: Arc<dyn crate::exec::transport::ExecTransport>,
    ) -> Self {
        self.exec = ExecEngine::with_transport(
            self.db.clone(),
            self.packs.clone(),
            self.engine.clone(),
            transport,
        );
        self
    }

    /// Remplace le vérificateur de mise à jour (utile pour les tests avec serveur local).
    pub fn with_update_checker(mut self, checker: UpdateChecker) -> Self {
        self.update_checker = checker;
        self
    }

    /// Publie un événement temps réel sur le bus SSE sans jamais bloquer la mutation appelante.
    pub fn emit_event(
        &self,
        project_id: impl Into<String>,
        kind: &'static str,
        action: impl Into<String>,
        entity_id: Option<&str>,
        actor: &str,
    ) {
        let ev = LiveEvent::new(project_id, kind, action, entity_id, actor);
        let _ = self.events.send(ev);
    }
}

#[derive(Debug, Serialize)]
pub struct ProjectSummary {
    pub project_id: String,
    pub name: String,
    pub pack_id: String,
    pub pack_sha256: String,
    pub qdrant_prefix: String,
    pub is_default: bool,
}

/// Résout le projet par défaut configuré sur l'instance (`instance_settings.default_project_id`
/// puis variable d'environnement `TRIMTAB_DEFAULT_PROJECT`), uniquement s'il existe dans le registre.
pub fn resolve_default_project_id(state: &AppState) -> Option<String> {
    let registry = state.packs.snapshot();
    if let Ok(Some(saved)) = state
        .db
        .get_instance_setting_nonblocking("default_project_id")
    {
        let trimmed = saved.trim();
        if !trimmed.is_empty() && registry.projects.contains_key(trimmed) {
            return Some(trimmed.to_string());
        }
    }
    if let Ok(env_val) = std::env::var("TRIMTAB_DEFAULT_PROJECT") {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() && registry.projects.contains_key(trimmed) {
            return Some(trimmed.to_string());
        }
    }
    None
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub version: &'static str,
    pub db_journal_mode: String,
    pub oidc_enabled: bool,
    pub projects_count: usize,
    pub projects: Vec<ProjectSummary>,
    pub qdrant_url: String,
    pub llm_mode: String,
    pub onnx_feature_enabled: bool,
    pub design: DesignHealthSummary,
    pub exec: ExecHealthSummary,
    pub licensing: LicensingHealth,
    /// Jobs de réindexation en cours (V1.9.0).
    pub reindex_running: usize,
}

#[derive(Debug, Serialize)]
pub struct AuthConfigResponse {
    pub oidc_enabled: bool,
    pub issuer_url: Option<String>,
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    pub scopes: String,
    pub role_claim: String,
    pub human_role_value: String,
    pub agent_role_value: String,
    pub viewer_role_value: String,
    pub redirect_uri_path: &'static str,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub end_session_endpoint: Option<String>,
    pub userinfo_endpoint: Option<String>,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index_html))
        .route("/assets/tokens.css", get(tokens_css))
        .route("/assets/components.css", get(components_css))
        .route("/assets/app.js", get(app_js))
        .route("/assets/math-viz.js", get(math_viz_js))
        .route("/assets/render-engine.js", get(render_engine_js))
        .route("/assets/graph-explorer.js", get(graph_explorer_js))
        .route("/assets/vector-map.js", get(vector_map_js))
        .route("/assets/experience.css", get(experience_css))
        .route("/assets/experience.js", get(experience_js))
        .route("/auth/callback", get(index_html))
        .route("/auth/config", get(auth_config))
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics_handlers::prometheus_metrics))
        .route("/openapi.json", get(serve_openapi))
        .route("/mcp", post(handle_mcp_http))
        .route("/v1/projects", get(handlers::list_projects))
        .route(
            "/v1/projects/{project_id}/events",
            get(events::project_events),
        )
        .route(
            "/v1/projects/{project_id}/events/ticket",
            post(events::issue_sse_ticket),
        )
        .route(
            "/v1/projects/{project_id}/tasks",
            get(handlers::list_tasks).post(handlers::create_task),
        )
        .route(
            "/v1/projects/{project_id}/tasks/{task_id}",
            get(handlers::get_task),
        )
        .route(
            "/v1/projects/{project_id}/tasks/{task_id}/context",
            get(handlers::get_task_context),
        )
        .route(
            "/v1/projects/{project_id}/tasks/{task_id}/claim",
            post(handlers::claim_task),
        )
        .route(
            "/v1/projects/{project_id}/tasks/{task_id}/release",
            post(handlers::release_task),
        )
        .route(
            "/v1/projects/{project_id}/tasks/{task_id}/cancel",
            post(handlers::cancel_task),
        )
        .route(
            "/v1/projects/{project_id}/tasks/{task_id}/amend",
            post(handlers::amend_task),
        )
        .route(
            "/v1/projects/{project_id}/tasks/{task_id}/urgent",
            post(handlers::push_urgent_task),
        )
        .route(
            "/v1/projects/{project_id}/tasks/{task_id}/transition",
            post(handlers::transition_task),
        )
        .route(
            "/v1/projects/{project_id}/tasks/{task_id}/evidences",
            post(handlers::record_evidence),
        )
        .route(
            "/v1/projects/{project_id}/waits",
            get(handlers::list_waits).post(handlers::open_wait),
        )
        .route(
            "/v1/projects/{project_id}/waits/{wait_id}/resolve",
            post(handlers::resolve_wait),
        )
        .route(
            "/v1/projects/{project_id}/waits/{wait_id}/reject",
            post(handlers::reject_wait),
        )
        .route(
            "/v1/projects/{project_id}/inbox",
            get(handlers::list_inbox).post(handlers::capture_inbox),
        )
        .route(
            "/v1/projects/{project_id}/inbox/{item_id}/promote",
            post(handlers::promote_inbox),
        )
        .route(
            "/v1/projects/{project_id}/inbox/{item_id}/dismiss",
            post(handlers::dismiss_inbox),
        )
        .route("/v1/projects/{project_id}/audit", get(handlers::list_audit))
        .route(
            "/v1/projects/{project_id}/graph/reindex",
            post(graph_handlers::reindex_repo),
        )
        .route(
            "/v1/projects/{project_id}/graph/reindex/jobs",
            get(reindex_handlers::list_jobs),
        )
        .route(
            "/v1/projects/{project_id}/graph/reindex/jobs/{job_id}",
            get(reindex_handlers::get_job),
        )
        .route(
            "/v1/projects/{project_id}/graph/search",
            get(graph_handlers::search_symbols),
        )
        .route(
            "/v1/projects/{project_id}/graph/semantic-search",
            get(graph_handlers::semantic_search_symbols),
        )
        .route(
            "/v1/projects/{project_id}/graph/symbol",
            get(graph_handlers::get_symbol),
        )
        .route(
            "/v1/projects/{project_id}/graph/callers",
            get(graph_handlers::get_callers),
        )
        .route(
            "/v1/projects/{project_id}/graph/callees",
            get(graph_handlers::get_callees),
        )
        .route(
            "/v1/projects/{project_id}/graph/impact",
            get(graph_handlers::get_impact),
        )
        .route(
            "/v1/projects/{project_id}/graph/network",
            get(graph_handlers::get_network),
        )
        .route(
            "/v1/projects/{project_id}/graph/blast-radius",
            get(graph_handlers::get_blast_radius),
        )
        .route(
            "/v1/projects/{project_id}/graph/bridges",
            get(graph_handlers::get_bridges),
        )
        .route(
            "/v1/projects/{project_id}/graph/semantic-drift",
            get(graph_handlers::get_semantic_drift),
        )
        .route(
            "/v1/projects/{project_id}/tasks/{task_id}/symbol-links",
            post(graph_handlers::link_task_symbol),
        )
        .route(
            "/v1/projects/{project_id}/knowledge/timeline",
            get(memory_handlers::knowledge_timeline),
        )
        .route(
            "/v1/projects/{project_id}/graph/communities/enrich",
            post(graph_handlers::enrich_communities),
        )
        .route(
            "/v1/projects/{project_id}/vectors/map",
            get(memory_handlers::get_vector_map),
        )
        .route(
            "/v1/projects/{project_id}/vectors/beacon",
            post(memory_handlers::query_beacon),
        )
        .route(
            "/v1/projects/{project_id}/memory/index-vault",
            post(memory_handlers::index_vault),
        )
        .route(
            "/v1/projects/{project_id}/memory/sync-code",
            post(memory_handlers::sync_code_vectors),
        )
        .route(
            "/v1/projects/{project_id}/memory/search",
            get(memory_handlers::memory_search),
        )
        .route(
            "/v1/projects/{project_id}/vault/list",
            get(memory_handlers::vault_list),
        )
        .route(
            "/v1/projects/{project_id}/vault/read",
            get(memory_handlers::vault_read),
        )
        .route(
            "/v1/projects/{project_id}/advisor/triage-inbox",
            post(advisor_handlers::triage_inbox),
        )
        .route(
            "/v1/projects/{project_id}/advisor/tasks/{task_id}/contradictions",
            post(advisor_handlers::check_contradictions),
        )
        .route(
            "/v1/projects/{project_id}/advisor/tasks/{task_id}/review",
            post(advisor_handlers::devils_advocate_review),
        )
        .route(
            "/v1/projects/{project_id}/advisor/tasks/{task_id}/resume-brief",
            post(advisor_handlers::resume_brief),
        )
        .route(
            "/v1/projects/{project_id}/advisor/tasks/{task_id}/jit-tests",
            post(advisor_handlers::jit_catching_tests),
        )
        .merge(module_routes(&state))
        // Licence, feature flags, onboarding et rapports automatiques (V1.8.1)
        .route("/v1/system/licence", get(system_handlers::licence_overview))
        .route(
            "/v1/system/onboarding/accept",
            post(system_handlers::accept_onboarding),
        )
        .route(
            "/v1/system/flags/{flag_key}",
            put(system_handlers::set_flag),
        )
        .route(
            "/v1/system/reports",
            get(system_handlers::list_reports).post(system_handlers::submit_report),
        )
        .route(
            "/v1/system/reports/{report_id}",
            get(system_handlers::get_report),
        )
        .route(
            "/v1/system/reports/{report_id}/published",
            post(system_handlers::confirm_report_published),
        )
        .route(
            "/v1/system/reports/{report_id}/resolve",
            post(system_handlers::resolve_report),
        )
        .route(
            "/v1/system/preferences",
            get(admin_handlers::get_instance_preferences),
        )
        .route(
            "/v1/system/update-check",
            get(system_handlers::update_check),
        )
        .route(
            "/v1/admin/preferences",
            put(admin_handlers::update_instance_preferences),
        )
        .route("/v1/admin/overview", get(admin_handlers::admin_overview))
        .route(
            "/v1/admin/projects",
            post(admin_handlers::create_project_pack),
        )
        .route(
            "/v1/admin/projects/validate",
            post(admin_handlers::validate_project_draft),
        )
        .route(
            "/v1/admin/projects/parse-yaml",
            post(admin_handlers::parse_project_yaml_import),
        )
        .route(
            "/v1/admin/projects/{project_id}",
            put(admin_handlers::update_project_pack),
        )
        .route(
            "/v1/admin/projects/{project_id}/pack",
            get(admin_handlers::inspect_project_pack),
        )
        .route(
            "/v1/admin/projects/{project_id}/pack/files",
            get(admin_handlers::list_pack_files),
        )
        .route(
            "/v1/admin/projects/{project_id}/pack/files/{file_name}",
            get(admin_handlers::read_pack_file).put(admin_handlers::write_pack_file),
        )
        .route(
            "/v1/admin/projects/{project_id}/pack/promote-overlay",
            post(admin_handlers::promote_pack_overlay),
        )
        .route(
            "/v1/admin/projects/{project_id}/pack/overlay",
            delete(admin_handlers::remove_pack_overlay),
        )
        .route(
            "/v1/admin/inference/discover",
            get(admin_handlers::discover_local_models),
        )
        .route(
            "/v1/admin/projects/{project_id}/inference/models",
            get(admin_handlers::inspect_project_inference_models),
        )
        .route(
            "/v1/admin/projects/{project_id}/inference/sync",
            post(admin_handlers::sync_project_inference_model),
        )
        .route(
            "/v1/admin/projects/{project_id}/reindex/settings",
            get(reindex_handlers::get_settings).put(reindex_handlers::put_settings),
        )
        .route(
            "/v1/admin/projects/{project_id}/reindex/jobs",
            post(reindex_handlers::admin_start_job),
        )
        .route(
            "/v1/admin/projects/{project_id}/reindex/test-embeddings",
            post(reindex_handlers::test_embeddings),
        )
        .route(
            "/v1/admin/projects/{project_id}/inference/profiles",
            get(reindex_handlers::inference_profiles),
        )
        .route(
            "/v1/admin/reindex/jobs/{job_id}/{action}",
            post(reindex_handlers::admin_control_job),
        )
        .route("/v1/admin/packs/reload", post(admin_handlers::reload_packs))
        .route(
            "/v1/admin/db/checkpoint",
            post(admin_handlers::checkpoint_wal),
        )
        .route(
            "/v1/admin/backup/export",
            get(admin_handlers::export_backup_json),
        )
        .route(
            "/v1/admin/backup/snapshot",
            post(admin_handlers::create_hot_backup_snapshot),
        )
        .route(
            "/v1/admin/backup/restore",
            post(admin_handlers::restore_backup_json),
        )
        .route(
            "/v1/admin/bootstrap",
            get(admin_handlers::admin_bootstrap_kit),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            viewer_read_only_middleware,
        ))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

/// Indique si une route `POST` sous `/v1/*` est strictement en lecture seule et donc autorisée
/// au rôle OIDC `viewer` (D027 / D443) : ticket SSE, phare vectoriel, consultation Studio Design.
fn is_viewer_allowed_post_path(path: &str) -> bool {
    if path.starts_with("/v1/projects/") {
        if path.ends_with("/events/ticket")
            || path.ends_with("/vectors/beacon")
            || path.ends_with("/design/inspect")
            || path.ends_with("/design/screenshot")
            || path.ends_with("/design/lint")
            || path.ends_with("/design/export-code")
        {
            return true;
        }
        if path.contains("/webhooks/") {
            return true;
        }
    }
    false
}

/// Middleware global lecture seule pour le rôle OIDC `viewer` (D027 / D443) :
/// bloque en HTTP 403 strict toute mutation (`POST` / `PUT` / `PATCH` / `DELETE`) sur `/v1/*`
/// et `/api/*`, tout en préservant l'accès complet en lecture et les quelques routes `POST`
/// purement consultatives (`events/ticket`, `vectors/beacon`, `design/{inspect,screenshot,lint,export-code}`).
async fn viewer_read_only_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method();
    let is_safe = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    if !is_safe {
        let path = request.uri().path();
        let is_api_path = path.starts_with("/v1/") || path.starts_with("/api/");
        if is_api_path && !is_viewer_allowed_post_path(path) {
            if let Ok(actor) = extract_actor(request.headers(), &state.oidc).await {
                if let Err(denied) = auth::require_write_role(&actor, path) {
                    return denied.into_response();
                }
            }
        }
    }
    next.run(request).await
}

/// En-têtes de défense en profondeur posés sur chaque réponse. L'interface ne peut pas être
/// encadrée par un autre site (détournement de clic sur l'acceptation des conditions ou sur une
/// option réservée à un humain), le type des contenus n'est pas deviné par le navigateur, et
/// l'adresse de l'instance ne part pas en `Referer` vers les liens externes (formulaires GitHub
/// des rapports).
async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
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
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' https: http:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    response
}

/// Façon d'identifier l'appelant d'une route de module avant de lui révéler l'état de la licence.
#[derive(Clone, Copy)]
enum GateAuth {
    /// Appelant authentifié comme sur toute route : un anonyme reçoit 401, jamais l'état de la
    /// licence.
    Actor,
    /// Route authentifiée par signature dans son handler (webhooks de forge).
    Signature,
}

/// Garde de licence : toutes les routes d'un module répondent 402 `not_entitled` quand la
/// licence de l'instance ne couvre pas ce module (droit absent ou licence expirée). Module
/// couvert, la requête passe sans surcoût : ni base, ni seconde vérification du jeton.
fn module_gate(
    state: &AppState,
    flag: &'static str,
    auth: GateAuth,
    routes: Router<AppState>,
) -> Router<AppState> {
    let oidc = state.oidc.clone();
    let licensing = state.licensing.clone();
    routes.route_layer(middleware::from_fn(move |request: Request, next: Next| {
        let oidc = oidc.clone();
        let licensing = licensing.clone();
        async move {
            let Err(not_entitled) = licensing.require_module(flag) else {
                return next.run(request).await;
            };
            if matches!(auth, GateAuth::Actor) {
                if let Err(denied) = extract_actor(request.headers(), &oidc).await {
                    return denied.into_response();
                }
            }
            system_handlers::licensing_error(not_entitled).into_response()
        }
    }))
}

/// Routes des modules soumis à un droit de licence (forge, radar, design, exec).
fn module_routes(state: &AppState) -> Router<AppState> {
    let forge_webhooks = Router::new().route(
        "/v1/projects/{project_id}/webhooks/{provider}",
        post(forge_handlers::receive_webhook),
    );
    let forge = Router::new()
        .route(
            "/v1/projects/{project_id}/repos/status",
            get(forge_handlers::repos_status),
        )
        .route(
            "/v1/projects/{project_id}/repos/{repo_id}/sync",
            post(forge_handlers::trigger_manual_sync),
        )
        .route(
            "/v1/projects/{project_id}/repos/process-jobs",
            post(forge_handlers::process_jobs),
        );
    let radar = Router::new()
        .route(
            "/v1/projects/{project_id}/resources",
            get(radar_handlers::list_resources),
        )
        .route(
            "/v1/projects/{project_id}/resources/search",
            get(radar_handlers::search_resources),
        )
        .route(
            "/v1/projects/{project_id}/radar/findings",
            get(radar_handlers::list_radar_findings),
        )
        .route(
            "/v1/projects/{project_id}/radar/scan",
            post(radar_handlers::scan_radar),
        )
        .route(
            "/v1/projects/{project_id}/radar/findings/{finding_id}/promote-resource",
            post(radar_handlers::promote_finding_resource),
        )
        .route(
            "/v1/projects/{project_id}/radar/findings/{finding_id}/promote-task",
            post(radar_handlers::promote_finding_task),
        )
        .route(
            "/v1/projects/{project_id}/radar/findings/{finding_id}/dismiss",
            post(radar_handlers::dismiss_finding),
        )
        .route(
            "/v1/projects/{project_id}/radar/findings/{finding_id}/export-markdown",
            post(radar_handlers::export_finding_markdown),
        );
    let design = Router::new()
        .route(
            "/v1/projects/{project_id}/design/status",
            get(design_handlers::design_status),
        )
        .route(
            "/v1/projects/{project_id}/design/files",
            get(design_handlers::design_list_files),
        )
        .route(
            "/v1/projects/{project_id}/design/inspect",
            post(design_handlers::design_inspect),
        )
        .route(
            "/v1/projects/{project_id}/design/screenshot",
            post(design_handlers::design_screenshot),
        )
        .route(
            "/v1/projects/{project_id}/design/apply",
            post(design_handlers::design_apply),
        )
        .route(
            "/v1/projects/{project_id}/design/lint",
            post(design_handlers::design_lint),
        )
        .route(
            "/v1/projects/{project_id}/design/export-code",
            post(design_handlers::design_export_code),
        )
        .route(
            "/v1/projects/{project_id}/design/import-figma",
            post(design_handlers::design_import_figma),
        )
        .route(
            "/v1/projects/{project_id}/design/raw",
            post(design_handlers::design_call_raw),
        );
    // Moteur d'exécution de commandes distantes Zero Trust (V1.7.0)
    let exec = Router::new()
        .route(
            "/v1/projects/{project_id}/exec",
            get(exec_handlers::list_exec_runs).post(exec_handlers::submit_exec_run),
        )
        .route(
            "/v1/projects/{project_id}/exec/{run_id}",
            get(exec_handlers::get_exec_run),
        )
        .route(
            "/v1/projects/{project_id}/exec/{run_id}/approve",
            post(exec_handlers::approve_exec_run),
        )
        .route(
            "/v1/projects/{project_id}/exec/{run_id}/reject",
            post(exec_handlers::reject_exec_run),
        )
        .route(
            "/api/projects/{project_id}/exec",
            get(exec_handlers::list_exec_runs).post(exec_handlers::submit_exec_run),
        )
        .route(
            "/api/projects/{project_id}/exec/{run_id}",
            get(exec_handlers::get_exec_run),
        )
        .route(
            "/api/projects/{project_id}/exec/{run_id}/approve",
            post(exec_handlers::approve_exec_run),
        )
        .route(
            "/api/projects/{project_id}/exec/{run_id}/reject",
            post(exec_handlers::reject_exec_run),
        );
    Router::new()
        .merge(module_gate(
            state,
            flags::MODULE_FORGE,
            GateAuth::Signature,
            forge_webhooks,
        ))
        .merge(module_gate(
            state,
            flags::MODULE_FORGE,
            GateAuth::Actor,
            forge,
        ))
        .merge(module_gate(
            state,
            flags::MODULE_RADAR,
            GateAuth::Actor,
            radar,
        ))
        .merge(module_gate(
            state,
            flags::MODULE_DESIGN,
            GateAuth::Actor,
            design,
        ))
        .merge(module_gate(
            state,
            flags::MODULE_EXEC,
            GateAuth::Actor,
            exec,
        ))
}

async fn serve_openapi() -> Json<Value> {
    Json(openapi::openapi_document())
}

async fn auth_config(State(state): State<AppState>) -> Json<AuthConfigResponse> {
    let oidc = &state.config.oidc;
    let endpoints = state.oidc.discover_public_endpoints().await;
    Json(AuthConfigResponse {
        oidc_enabled: oidc.enabled,
        issuer_url: oidc.issuer_url.clone(),
        client_id: oidc.client_id.clone(),
        audience: oidc.audience.clone(),
        scopes: oidc.effective_scopes(),
        role_claim: oidc.role_claim.clone(),
        human_role_value: oidc.human_role_value.clone(),
        agent_role_value: oidc.agent_role_value.clone(),
        viewer_role_value: oidc.viewer_role_value.clone(),
        redirect_uri_path: "/auth/callback",
        authorization_endpoint: endpoints.authorization_endpoint,
        token_endpoint: endpoints.token_endpoint,
        end_session_endpoint: endpoints.end_session_endpoint,
        userinfo_endpoint: endpoints.userinfo_endpoint,
    })
}

async fn healthz(State(state): State<AppState>) -> Result<Json<HealthResponse>, StatusCode> {
    state
        .db
        .health_check()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;

    let db_journal_mode = state
        .db
        .journal_mode()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;

    let registry = state.packs.snapshot();
    let default_project = resolve_default_project_id(&state);
    let projects: Vec<ProjectSummary> = registry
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

    Ok(Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        db_journal_mode,
        oidc_enabled: state.config.oidc.enabled,
        projects_count: projects.len(),
        projects,
        qdrant_url: state.config.qdrant_url.clone(),
        llm_mode: state.config.llm_mode.clone(),
        onnx_feature_enabled: AppConfig::onnx_feature_enabled(),
        design: state.design.health_summary(),
        exec: state.exec.health_summary(),
        licensing: state.licensing.health(),
        reindex_running: state.reindex.running_count(),
    }))
}
