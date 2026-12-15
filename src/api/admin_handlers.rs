//! API complète de la page d'Administration (D010, D011, D015).
//! - Lecture (`/overview`, `/projects/{id}/pack`, `/bootstrap`) : authentifiée via OIDC si actif, zéro secret exposé.
//! - Mutations (`/packs/reload`, `/db/checkpoint`) : strictement réservées au rôle `human` (403 pour tout `agent`).

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::api::auth::{extract_actor, require_instance_admin, ApiErrorResponse};
use crate::api::AppState;
use crate::cli::bootstrap::{
    render_bootstrap_markdown, render_onboarding_agent_prompt, render_preflight_check_prompt,
    render_remote_vault_sync_compose, render_sync_setup_script_bash, render_sync_setup_script_ps1,
};
use crate::config::AppConfig;
use crate::inference::lifecycle::model_matches;
use crate::inference::{
    detect_local_server, discover_server_models, ensure_model_loaded_with_options, InferenceError,
    InferenceRole, LocalServerKind, ServerModelsDiscovery,
};
use crate::mcp::tools_catalog;
use crate::pack::{
    is_allowed_pack_file, parse_and_validate_yaml_import, promote_pack_to_overlay,
    update_single_pack_file, validate_and_render_draft, write_project_pack_to_data_dir,
    PackRegistry, PackSource, PackWriteError, ProjectPackDraft, ALLOWED_PACK_FILES,
};
use crate::storage::backup::BackupSnapshot;
use crate::storage::protocol::{insert_audit, AuditEntry};
use crate::storage::{ProjectMetrics, StorageError};

#[derive(Debug, Serialize)]
struct AdminProjectOverview {
    project_id: String,
    name: String,
    description: String,
    source: &'static str,
    editable: bool,
    pack_id: String,
    pack_sha256: String,
    qdrant_prefix: String,
    yaml_files: Vec<String>,
    rules_count: usize,
    gates_count: usize,
    repos_count: usize,
    vaults_count: usize,
    resources_count: usize,
    advisor_protocol: String,
    embeddings_protocol: String,
    metrics: ProjectMetrics,
}

/// `GET /v1/admin/overview` : vue consolidée moteur, SQLite WAL, Qdrant, OIDC et métriques projets.
pub async fn admin_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let is_admin = state.licensing.is_admin(&actor);
    let storage = state
        .db
        .storage_stats(&state.config.db_path)
        .map_err(map_storage_error)?;

    let registry = state.packs.snapshot();
    let mut projects = Vec::with_capacity(registry.projects.len());
    for pack in registry.projects.values() {
        let metrics = state
            .db
            .project_metrics(&pack.project_id)
            .map_err(map_storage_error)?;
        projects.push(AdminProjectOverview {
            project_id: pack.project_id.clone(),
            name: pack.manifest.name.clone(),
            description: pack.manifest.description.clone(),
            source: pack.source.as_str(),
            editable: pack.source.is_editable(),
            pack_id: pack.manifest.id.clone(),
            pack_sha256: pack.sha256.clone(),
            qdrant_prefix: pack.qdrant_prefix.clone(),
            yaml_files: pack.yaml_files.clone(),
            rules_count: pack.rules.as_ref().map_or(0, |r| r.rules.len()),
            gates_count: pack.protocol.as_ref().map_or(0, |p| p.gates.len()),
            repos_count: pack.repos.repositories.len(),
            vaults_count: pack.vaults.len(),
            resources_count: pack.resources.resources.len(),
            advisor_protocol: pack.inference.advisor.protocol.as_str().to_string(),
            embeddings_protocol: pack.inference.code_embeddings.protocol.as_str().to_string(),
            metrics,
        });
    }

    let qdrant_reachable = probe_qdrant(&state.config.qdrant_url).await;
    let oidc = &state.config.oidc;

    let engine_json = if is_admin {
        json!({
            "name": "trimtab",
            "version": env!("CARGO_PKG_VERSION"),
            "uptime_seconds": state.started_at.elapsed().as_secs(),
            "bind": state.config.bind.to_string(),
            "packs_dir": state.config.packs_dir.display().to_string(),
            "data_packs_dir": state.config.data_packs_dir().display().to_string(),
            "merge_conflicts": registry.merge_conflicts,
            "work_dir": state.config.work_dir.display().to_string(),
            "db_path": state.config.db_path.display().to_string(),
            "qdrant_url": state.config.qdrant_url,
            "qdrant_reachable": qdrant_reachable,
            "llm_mode": state.config.llm_mode,
            "onnx_feature_enabled": AppConfig::onnx_feature_enabled(),
            "ast_languages": ["rust", "javascript", "typescript", "python", "go", "c", "cpp", "java", "c_sharp"],
            "git_providers": ["forgejo", "github", "generic_git", "gitea", "codeberg", "gogs", "gitlab", "bitbucket", "azure_devops"]
        })
    } else {
        json!({
            "name": "trimtab",
            "version": env!("CARGO_PKG_VERSION"),
            "uptime_seconds": state.started_at.elapsed().as_secs(),
            "qdrant_reachable": qdrant_reachable,
            "llm_mode": state.config.llm_mode,
            "onnx_feature_enabled": AppConfig::onnx_feature_enabled(),
            "ast_languages": ["rust", "javascript", "typescript", "python", "go", "c", "cpp", "java", "c_sharp"],
            "git_providers": ["forgejo", "github", "generic_git", "gitea", "codeberg", "gogs", "gitlab", "bitbucket", "azure_devops"]
        })
    };

    Ok(Json(json!({
        "engine": engine_json,
        "viewer": {
            "actor": actor.actor,
            "role": actor.role.as_str(),
            "can_admin": is_admin,
            "is_admin": is_admin,
            "can_resolve_blocking_wait": actor.role.can_resolve_wait(true)
        },
        "security": {
            "oidc_enabled": oidc.enabled,
            "issuer_url": oidc.issuer_url,
            "jwks_url": oidc.jwks_url,
            "client_id": oidc.client_id,
            "audience": oidc.audience,
            "scopes": oidc.effective_scopes(),
            "role_claim": oidc.role_claim,
            "human_role_value": oidc.human_role_value,
            "agent_role_value": oidc.agent_role_value,
            "secrets_file_priority": true,
            "permissions_matrix": [
                { "capability": "Résoudre une user_wait bloquante (D010)", "human": true, "agent": false },
                { "capability": "Recharger les packs / maintenance WAL (D010)", "human": true, "agent": false },
                { "capability": "Valider une porte user_wait", "human": true, "agent": false },
                { "capability": "Créer / revendiquer / transitionner une tâche", "human": true, "agent": true },
                { "capability": "Interroger le graphe AST / mémoire / conseiller", "human": true, "agent": true }
            ]
        },
        "storage": storage,
        "projects": projects
    })))
}

/// `GET /v1/admin/projects/{project_id}/pack` : inspection complète du pack déclaratif actif (zéro secret).
pub async fn inspect_project_pack(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;
    let Some(pack) = state.packs.get(&project_id) else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "not_found",
                "message": format!("projet introuvable : '{project_id}'")
            })),
        ));
    };
    let metrics = state
        .db
        .project_metrics(&project_id)
        .map_err(map_storage_error)?;

    let protocol_json = pack.protocol.as_ref().map(|proto| {
        let gates_list: Vec<&crate::pack::GateDef> = proto.gates.values().collect();
        let profiles_map: serde_json::Map<String, Value> = proto
            .profiles_matrix()
            .into_iter()
            .map(|(prof, req)| (prof, json!({ "required_gates": req })))
            .collect();
        json!({
            "id": proto.id,
            "states": proto.states,
            "gates": gates_list,
            "profiles": Value::Object(profiles_map)
        })
    });

    Ok(Json(json!({
        "project_id": pack.project_id,
        "source": pack.source.as_str(),
        "editable": pack.source.is_editable(),
        "qdrant_prefix": pack.qdrant_prefix,
        "sha256": pack.sha256,
        "yaml_files": pack.yaml_files,
        "manifest": pack.manifest,
        "vaults": pack.vaults,
        "protocol": protocol_json,
        "rules": pack.rules,
        "inference": {
            "code_embeddings": profile_summary(&pack.inference.code_embeddings),
            "docs_embeddings": profile_summary(&pack.inference.docs_embeddings),
            "code_summarizer": profile_summary(&pack.inference.code_summarizer),
            "advisor": profile_summary(&pack.inference.advisor),
        },
        "repos": pack.repos,
        "resources": pack.resources,
        "exec": {
            "enabled": pack.exec.enabled,
            "default_timeout_secs": pack.exec.default_timeout_secs,
            "approval_ttl_secs": pack.exec.approval_ttl_secs,
            "targets": pack.exec.targets.iter().map(|t| json!({
                "id": t.id,
                "transport": t.transport.as_str(),
                "host": t.host,
                "port": t.port,
                "user": t.user,
                "allow_become": t.allow_become,
                "max_timeout_secs": t.max_timeout_secs,
            })).collect::<Vec<_>>(),
        },
        "metrics": metrics
    })))
}

/// `POST /v1/admin/projects/validate` : valide un brouillon de pack projet en direct sans écrire sur disque (humain uniquement, D010).
pub async fn validate_project_draft(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(draft): Json<ProjectPackDraft>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;

    let target_dir = state.config.data_packs_dir().join(draft.project_id.trim());
    let (_, report) = validate_and_render_draft(&draft, &target_dir);
    Ok(Json(json!(report)))
}

#[derive(Debug, Deserialize)]
pub struct ParseYamlImportBody {
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub files: std::collections::BTreeMap<String, String>,
}

/// `POST /v1/admin/projects/parse-yaml` : analyse, valide (liste blanche + zéro-secret D010) et
/// prépare l'aperçu/diff d'un ou plusieurs fichiers `.yaml` importés depuis l'UI sans écrire sur disque.
pub async fn parse_project_yaml_import(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ParseYamlImportBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;

    let existing = body
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|id| state.packs.get(id));
    let target_dir = body
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|id| state.config.data_packs_dir().join(id))
        .unwrap_or_else(|| state.config.data_packs_dir());

    let preview = parse_and_validate_yaml_import(&body.files, existing.as_deref(), &target_dir);
    Ok(Json(json!(preview)))
}

/// `POST /v1/admin/projects` : crée un nouveau projet dans `/data/packs` et recharge à chaud (humain uniquement, D010).
/// Refuse tout écrasement d'un projet existant (409 Conflict).
pub async fn create_project_pack(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(draft): Json<ProjectPackDraft>,
) -> Result<(StatusCode, Json<Value>), ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;

    let project_id = draft.project_id.trim().to_string();
    if let Some(existing) = state.packs.get(&project_id) {
        return Err((
            StatusCode::CONFLICT,
            Json(json!({
                "error": "project_already_exists",
                "message": format!(
                    "le projet '{}' existe déjà (source={}) : utilisez un autre identifiant ou PUT pour éditer un pack UI",
                    project_id,
                    existing.source.as_str()
                )
            })),
        ));
    }

    let data_dir = state.config.data_packs_dir();
    let (loaded, warnings) =
        write_project_pack_to_data_dir(&data_dir, &draft).map_err(map_pack_write_error)?;

    let reloaded = reload_merged_into_state(&state, &actor, "admin_project_created", &project_id)?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "created": true,
            "project_id": loaded.project_id,
            "source": loaded.source.as_str(),
            "sha256": loaded.sha256,
            "qdrant_prefix": loaded.qdrant_prefix,
            "warnings": warnings,
            "projects_count": reloaded.len()
        })),
    ))
}

/// `PUT /v1/admin/projects/{project_id}` : met à jour un projet persistant dans `/data/packs` et recharge à chaud (humain uniquement, D010).
/// Interdit toute modification silencieuse d'un pack issu de `/config/packs:ro` (409 Conflict).
pub async fn update_project_pack(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Json(mut draft): Json<ProjectPackDraft>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;

    let Some(existing) = state.packs.get(&project_id) else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "not_found",
                "message": format!("projet introuvable : '{project_id}'")
            })),
        ));
    };

    if !existing.source.is_editable() {
        return Err((
            StatusCode::CONFLICT,
            Json(json!({
                "error": "readonly_config_pack",
                "message": format!(
                    "le projet '{}' provient de /config/packs:ro et ne peut pas être écrasé directement ; utilisez POST /v1/admin/projects/{}/pack/promote-overlay ou modifiez le répertoire monté",
                    project_id, project_id
                )
            })),
        ));
    }

    draft.project_id = project_id.clone();
    let data_dir = state.config.data_packs_dir();
    let (loaded, warnings) =
        write_project_pack_to_data_dir(&data_dir, &draft).map_err(map_pack_write_error)?;

    let reloaded = reload_merged_into_state(&state, &actor, "admin_project_updated", &project_id)?;

    Ok(Json(json!({
        "updated": true,
        "project_id": loaded.project_id,
        "source": loaded.source.as_str(),
        "sha256": loaded.sha256,
        "qdrant_prefix": loaded.qdrant_prefix,
        "warnings": warnings,
        "projects_count": reloaded.len()
    })))
}

pub(crate) fn reload_merged_into_state(
    state: &AppState,
    actor: &crate::domain::ActorContext,
    audit_action: &str,
    focus_project_id: &str,
) -> Result<Arc<PackRegistry>, ApiErrorResponse> {
    let data_dir = state.config.data_packs_dir();
    let reloaded =
        PackRegistry::load_merged(&state.config.packs_dir, Some(&data_dir)).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "invalid_pack",
                    "message": e.to_string()
                })),
            )
        })?;

    state
        .db
        .sync_projects(&reloaded)
        .map_err(map_storage_error)?;

    let reloaded_arc = Arc::new(reloaded);
    state.packs.replace(Arc::clone(&reloaded_arc));

    let details = json!({
        "projects_count": reloaded_arc.len(),
        "packs_dir": state.config.packs_dir.display().to_string(),
        "data_packs_dir": data_dir.display().to_string(),
        "merge_conflicts": reloaded_arc.merge_conflicts
    })
    .to_string();
    let _ = state.db.with_conn::<(), StorageError>(|conn| {
        let tx = conn.transaction()?;
        if let Some(pack) = reloaded_arc.projects.get(focus_project_id) {
            let _ = insert_audit(
                &tx,
                &AuditEntry {
                    project_id: &pack.project_id,
                    entity_type: "project",
                    entity_id: &pack.project_id,
                    action: audit_action,
                    actor,
                    pack_sha256: Some(&pack.sha256),
                    details_json: &details,
                },
            );
        } else {
            for pack in reloaded_arc.projects.values() {
                let _ = insert_audit(
                    &tx,
                    &AuditEntry {
                        project_id: &pack.project_id,
                        entity_type: "project",
                        entity_id: &pack.project_id,
                        action: audit_action,
                        actor,
                        pack_sha256: Some(&pack.sha256),
                        details_json: &details,
                    },
                );
            }
        }
        tx.commit()?;
        Ok(())
    });

    let scope = if focus_project_id.trim().is_empty() {
        "*".to_string()
    } else {
        focus_project_id.to_string()
    };
    state.emit_event(scope, "packs", audit_action, None, &actor.actor);

    Ok(reloaded_arc)
}

fn map_pack_write_error(err: PackWriteError) -> ApiErrorResponse {
    let (status, code) = match &err {
        PackWriteError::Validation(_) | PackWriteError::Pack(_) => {
            (StatusCode::BAD_REQUEST, "invalid_pack")
        }
        PackWriteError::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
        PackWriteError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
        PackWriteError::Io(_) => (StatusCode::INTERNAL_SERVER_ERROR, "io_error"),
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
pub struct ReloadPacksQuery {
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Deserialize)]
pub struct WritePackFileBody {
    pub content: String,
    #[serde(default)]
    pub dry_run: bool,
}

/// `POST /v1/admin/packs/reload` : valide et recharge atomiquement tous les packs YAML
/// (`/config/packs:ro` + `/data/packs`, humain uniquement, D010).
/// Avec `?dry_run=true`, valide sur disque et retourne le diff (`added`, `removed`, `changed`)
/// sans modifier l'état actif (D021, A8=a).
pub async fn reload_packs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ReloadPacksQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;

    let before = state.packs.snapshot();
    let data_dir = state.config.data_packs_dir();
    let candidate =
        PackRegistry::load_merged(&state.config.packs_dir, Some(&data_dir)).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "invalid_pack",
                    "message": e.to_string()
                })),
            )
        })?;

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    for (id, next_pack) in &candidate.projects {
        match before.projects.get(id) {
            None => added.push(id.clone()),
            Some(prev) if prev.sha256 != next_pack.sha256 || prev.source != next_pack.source => {
                changed.push(json!({
                    "project_id": id,
                    "before_sha256": prev.sha256,
                    "after_sha256": next_pack.sha256,
                    "before_source": prev.source.as_str(),
                    "after_source": next_pack.source.as_str(),
                }));
            }
            Some(_) => {}
        }
    }
    for id in before.projects.keys() {
        if !candidate.projects.contains_key(id) {
            removed.push(id.clone());
        }
    }

    let reloaded_arc = if q.dry_run {
        Arc::new(candidate)
    } else {
        reload_merged_into_state(&state, &actor, "admin_packs_reloaded", "")?
    };

    let projects: Vec<Value> = reloaded_arc
        .projects
        .values()
        .map(|p| {
            json!({
                "project_id": p.project_id,
                "source": p.source.as_str(),
                "editable": p.source.is_editable(),
                "pack_id": p.manifest.id,
                "sha256": p.sha256,
                "qdrant_prefix": p.qdrant_prefix
            })
        })
        .collect();

    Ok(Json(json!({
        "reloaded": !q.dry_run,
        "dry_run": q.dry_run,
        "projects_count": projects.len(),
        "merge_conflicts": reloaded_arc.merge_conflicts,
        "diff": {
            "added": added,
            "removed": removed,
            "changed": changed,
        },
        "projects": projects
    })))
}

/// `GET /v1/admin/projects/{project_id}/pack/files` : liste les fichiers YAML du pack actif.
pub async fn list_pack_files(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;
    let Some(pack) = state.packs.get(&project_id) else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "not_found",
                "message": format!("projet introuvable : '{project_id}'")
            })),
        ));
    };

    let mut files = Vec::new();
    for &name in ALLOWED_PACK_FILES {
        let path = pack.source_dir.join(name);
        let exists = path.is_file();
        let size_bytes = if exists {
            std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0)
        } else {
            0
        };
        files.push(json!({
            "name": name,
            "exists": exists,
            "size_bytes": size_bytes,
            "editable": pack.source.is_editable(),
        }));
    }

    Ok(Json(json!({
        "project_id": pack.project_id,
        "source": pack.source.as_str(),
        "editable": pack.source.is_editable(),
        "sha256": pack.sha256,
        "files": files
    })))
}

/// `GET /v1/admin/projects/{project_id}/pack/files/{file_name}` : lit le contenu YAML brut d'un
/// fichier de pack (liste blanche stricte, zéro secret car secrets référencés par `*_env`).
pub async fn read_pack_file(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, file_name)): Path<(String, String)>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;
    if !is_allowed_pack_file(&file_name) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_file",
                "message": format!(
                    "fichier de pack non autorisé : '{file_name}' (autorisés : {})",
                    ALLOWED_PACK_FILES.join(", ")
                )
            })),
        ));
    }
    let Some(pack) = state.packs.get(&project_id) else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "not_found",
                "message": format!("projet introuvable : '{project_id}'")
            })),
        ));
    };
    let path = pack.source_dir.join(&file_name);
    if !path.is_file() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "not_found",
                "message": format!("fichier '{file_name}' absent du pack '{project_id}'")
            })),
        ));
    }
    let content = std::fs::read_to_string(&path).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "io_error", "message": e.to_string() })),
        )
    })?;
    Ok(Json(json!({
        "project_id": pack.project_id,
        "file_name": file_name,
        "source": pack.source.as_str(),
        "editable": pack.source.is_editable(),
        "sha256": pack.sha256,
        "content": content
    })))
}

/// `PUT /v1/admin/projects/{project_id}/pack/files/{file_name}` : valide et met à jour un fichier
/// YAML unique du pack (humain uniquement, écriture atomique + reload immédiat, D010/D021 A8=a).
pub async fn write_pack_file(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, file_name)): Path<(String, String)>,
    Json(body): Json<WritePackFileBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;

    if !is_allowed_pack_file(&file_name) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_file",
                "message": format!(
                    "fichier de pack non autorisé : '{file_name}' (autorisés : {})",
                    ALLOWED_PACK_FILES.join(", ")
                )
            })),
        ));
    }
    let Some(pack) = state.packs.get(&project_id) else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "not_found",
                "message": format!("projet introuvable : '{project_id}'")
            })),
        ));
    };
    if !pack.source.is_editable() {
        return Err((
            StatusCode::CONFLICT,
            Json(json!({
                "error": "readonly_config_pack",
                "message": format!(
                    "le projet '{}' est monté en lecture seule (/config/packs:ro) ; appelez d'abord POST /v1/admin/projects/{}/pack/promote-overlay pour créer un overlay éditable dans /data/packs",
                    project_id, project_id
                )
            })),
        ));
    }

    let (before_sha, after_sha, changed) =
        update_single_pack_file(&pack, &file_name, &body.content, body.dry_run).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "invalid_pack",
                    "message": e.to_string()
                })),
            )
        })?;

    if !body.dry_run {
        let _ = reload_merged_into_state(&state, &actor, "admin_pack_file_updated", &project_id)?;
        let details = json!({
            "file_name": file_name,
            "sha256_before": before_sha,
            "sha256_after": after_sha,
            "changed": changed,
        })
        .to_string();
        let _ = state.db.with_conn::<(), StorageError>(|conn| {
            let tx = conn.transaction()?;
            let _ = insert_audit(
                &tx,
                &AuditEntry {
                    project_id: &project_id,
                    entity_type: "project",
                    entity_id: &project_id,
                    action: "admin_pack_file_updated",
                    actor: &actor,
                    pack_sha256: Some(&after_sha),
                    details_json: &details,
                },
            );
            tx.commit()?;
            Ok(())
        });
    }

    Ok(Json(json!({
        "project_id": project_id,
        "file_name": file_name,
        "updated": !body.dry_run,
        "dry_run": body.dry_run,
        "valid": true,
        "changed": changed,
        "sha256_before": before_sha,
        "sha256_after": after_sha
    })))
}

/// `POST /v1/admin/projects/{project_id}/pack/promote-overlay` : copie un pack `/config/packs:ro`
/// dans `/data/packs/<id>` avec marqueur `.trimtab-overlay` et recharge à chaud (humain, D021 A8=a).
pub async fn promote_pack_overlay(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;

    let Some(pack) = state.packs.get(&project_id) else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "not_found",
                "message": format!("projet introuvable : '{project_id}'")
            })),
        ));
    };
    if pack.source.is_editable() {
        return Ok(Json(json!({
            "promoted": false,
            "already_editable": true,
            "project_id": pack.project_id,
            "source": pack.source.as_str(),
            "sha256": pack.sha256
        })));
    }

    let data_dir = state.config.data_packs_dir();
    let promoted = promote_pack_to_overlay(&pack, &data_dir).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "overlay_error", "message": e.to_string() })),
        )
    })?;
    let _ = reload_merged_into_state(&state, &actor, "admin_pack_overlay_promoted", &project_id)?;

    Ok(Json(json!({
        "promoted": true,
        "project_id": promoted.project_id,
        "source": promoted.source.as_str(),
        "editable": true,
        "sha256": promoted.sha256
    })))
}

/// `DELETE /v1/admin/projects/{project_id}/pack/overlay` : supprime l'overlay `/data/packs/<id>`
/// et revient immédiatement au pack immuable `/config/packs:ro` (humain uniquement, D021 A8=a).
pub async fn remove_pack_overlay(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;

    let Some(pack) = state.packs.get(&project_id) else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "not_found",
                "message": format!("projet introuvable : '{project_id}'")
            })),
        ));
    };
    if pack.source != PackSource::DataOverlay {
        return Err((
            StatusCode::CONFLICT,
            Json(json!({
                "error": "not_an_overlay",
                "message": format!(
                    "le projet '{}' n'est pas un overlay (source={})",
                    project_id,
                    pack.source.as_str()
                )
            })),
        ));
    }

    let overlay_dir = state.config.data_packs_dir().join(&project_id);
    if overlay_dir.is_dir() {
        std::fs::remove_dir_all(&overlay_dir).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "io_error", "message": e.to_string() })),
            )
        })?;
    }
    let reloaded =
        reload_merged_into_state(&state, &actor, "admin_pack_overlay_removed", &project_id)?;
    let restored = reloaded.projects.get(&project_id);

    Ok(Json(json!({
        "removed": true,
        "project_id": project_id,
        "source": restored.map(|p| p.source.as_str()),
        "sha256": restored.map(|p| p.sha256.as_str())
    })))
}

/// `POST /v1/admin/db/checkpoint` : exécute `PRAGMA wal_checkpoint(TRUNCATE)` (humain uniquement, D010).
pub async fn checkpoint_wal(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;

    let report = state
        .db
        .wal_checkpoint_truncate(&state.config.db_path)
        .map_err(map_storage_error)?;

    state.emit_event("*", "system", "wal_checkpoint", None, &actor.actor);

    Ok(Json(json!({
        "checkpoint": report,
        "executed_by": actor.actor
    })))
}

#[derive(Debug, Deserialize)]
pub struct RestoreBackupBody {
    pub snapshot: BackupSnapshot,
    #[serde(default = "default_replace_true")]
    pub replace: bool,
}

const fn default_replace_true() -> bool {
    true
}

/// `GET /v1/admin/backup/export` : exporte un instantané JSON complet (tâches, preuves, attentes,
/// inbox, audit, radar, exec + `/data/packs`) avec empreinte SHA-256 (rôle `human` requis, D010).
/// L'état d'instance (conditions, flags, rapports) n'est joint que pour un administrateur.
pub async fn export_backup_json(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;

    let data_packs = state.config.data_packs_dir();
    let snapshot = state
        .db
        .export_json_snapshot(Some(&data_packs))
        .map_err(map_storage_error)?;
    // L'état d'instance contient le texte des signalements de sécurité : il ne sort que pour
    // un administrateur d'instance.
    let snapshot = if state.licensing.is_admin(&actor) {
        snapshot
    } else {
        snapshot
            .without_instance_state()
            .map_err(map_storage_error)?
    };

    Ok(Json(json!(snapshot)))
}

/// `POST /v1/admin/backup/snapshot` : exécute une sauvegarde atomique à chaud SQLite WAL (`VACUUM INTO`)
/// dans `<db_dir>/backups/trimtab-backup-<ts>.db` vérifiée par `PRAGMA integrity_check` (rôle `human` requis, D010).
pub async fn create_hot_backup_snapshot(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;

    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let base_dir = state
        .config
        .db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let dest = base_dir
        .join("backups")
        .join(format!("trimtab-backup-{ts}.db"));

    let report = state
        .db
        .backup_sqlite_to(&dest)
        .map_err(map_storage_error)?;
    state.emit_event("*", "system", "backup_snapshot_created", None, &actor.actor);

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "backup": report,
            "executed_by": actor.actor
        })),
    ))
}

/// `POST /v1/admin/backup/restore` : restaure atomiquement un `BackupSnapshot` JSON + `/data/packs`
/// et recharge les packs à chaud (rôle `human` requis, D010).
pub async fn restore_backup_json(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RestoreBackupBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;
    // Restaurer l'état d'instance réécrit les surcharges de feature flags et l'acceptation des
    // conditions : même exigence que pour les modifier directement.
    if body.snapshot.instance.is_some() && !state.licensing.is_admin(&actor) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "forbidden",
                "message": format!(
                    "cette sauvegarde contient l'état d'instance (flags, conditions, rapports) : sa restauration est réservée au groupe administrateur '{}'",
                    state.licensing.admin_group()
                )
            })),
        ));
    }

    let data_packs = state.config.data_packs_dir();
    let summary = state
        .db
        .import_json_snapshot(&body.snapshot, Some(&data_packs), body.replace)
        .map_err(map_storage_error)?;

    if summary.data_packs_restored > 0 {
        let _ = reload_merged_into_state(&state, &actor, "admin_backup_restored", "");
    } else {
        state.emit_event("*", "system", "admin_backup_restored", None, &actor.actor);
    }

    Ok(Json(json!({
        "restored": true,
        "summary": summary,
        "executed_by": actor.actor
    })))
}

#[derive(Debug, Deserialize)]
pub struct BootstrapQuery {
    #[serde(default = "default_project_id")]
    pub project_id: String,
    #[serde(default = "default_api_url")]
    pub api_url: String,
}

fn default_project_id() -> String {
    "trimtab".to_string()
}

fn default_api_url() -> String {
    "http://127.0.0.1:7420".to_string()
}

/// `GET /v1/admin/bootstrap` : génère en direct `AGENTS.md`, config MCP, pré-prompt IA
/// d'onboarding, scripts de synchronisation Bash/PowerShell, extrait Compose `git-sync` et
/// prompt de Check Total / Preflight (v1.11.1).
pub async fn admin_bootstrap_kit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<BootstrapQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;
    let api_clean = q.api_url.trim_end_matches('/');
    let project_name = state
        .packs
        .get(&q.project_id)
        .map(|p| p.manifest.name.clone())
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| q.project_id.clone());
    let agents_md = render_bootstrap_markdown(&q.project_id, api_clean);
    let onboarding_prompt = render_onboarding_agent_prompt(&q.project_id, &project_name, api_clean);
    let sync_script_bash = render_sync_setup_script_bash(&q.project_id, api_clean);
    let sync_script_ps1 = render_sync_setup_script_ps1(&q.project_id, api_clean);
    let remote_sync_compose = render_remote_vault_sync_compose(&q.project_id);
    let preflight_check_prompt = render_preflight_check_prompt(&q.project_id, api_clean);
    let mcp_config = json!({
        "mcpServers": {
            "trimtab": {
                "url": format!("{api_clean}/mcp")
            }
        }
    });
    let tools = tools_catalog();
    let tools_count = tools.as_array().map_or(0, Vec::len);

    Ok(Json(json!({
        "project_id": q.project_id,
        "project_name": project_name,
        "api_url": api_clean,
        "agents_md": agents_md,
        "claude_md": agents_md,
        "mcp_config_json": serde_json::to_string_pretty(&mcp_config).unwrap_or_default(),
        "onboarding_prompt": onboarding_prompt,
        "sync_script_bash": sync_script_bash,
        "sync_script_ps1": sync_script_ps1,
        "remote_sync_compose": remote_sync_compose,
        "preflight_check_prompt": preflight_check_prompt,
        "mcp_tools_count": tools_count,
        "mcp_tools": tools
    })))
}

fn profile_summary(p: &crate::pack::ResolvedModelProfile) -> Value {
    json!({
        "role": p.role,
        "preset": p.preset,
        "protocol": p.protocol.as_str(),
        "enabled": p.is_enabled(),
        "base_url": p.base_url,
        "model": p.model,
        "dimensions": p.dimensions,
        "api_key_env": p.api_key_env,
        "timeout_ms": p.timeout_ms,
        "model_fingerprint": p.model_fingerprint(),
        "model_dir": p.model_dir,
        "auto_manage_models": p.auto_manage_models,
        "exclusive_vram": p.exclusive_vram,
        "context_length": p.context_length,
        "flash_attention": p.flash_attention
    })
}

#[derive(Debug, Default, Deserialize)]
pub struct DiscoverModelsQuery {
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SyncInferenceBody {
    pub role: String,
    #[serde(default)]
    pub exclusive_vram: Option<bool>,
}

/// `GET /v1/admin/inference/discover` : découvre en direct les modèles installés/chargés d'un serveur local (LM Studio v1 ou Ollama).
/// Strictement réservé aux administrateurs d'instance ; une variable `api_key_env` n'est résolue
/// que si le couple exact `(base_url, api_key_env)` est déjà déclaré dans un pack chargé (D010).
pub async fn discover_local_models(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<DiscoverModelsQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;
    let preset = q.preset.as_deref().unwrap_or("lmstudio").trim();
    let (kind, default_url) = match preset.to_ascii_lowercase().as_str() {
        "ollama" => (LocalServerKind::Ollama, "http://host.docker.internal:11434"),
        "llamacpp" | "llama.cpp" | "llama-cpp" | "openai_compat" | "vllm" | "localai"
        | "litellm" => (
            LocalServerKind::OpenaiCompat,
            "http://host.docker.internal:8080/v1",
        ),
        "openai" => (LocalServerKind::OpenaiCompat, "https://api.openai.com/v1"),
        "openrouter" => (
            LocalServerKind::OpenaiCompat,
            "https://openrouter.ai/api/v1",
        ),
        _ => (
            LocalServerKind::LmStudio,
            "http://host.docker.internal:1234/v1",
        ),
    };
    let base_url = q
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_url);
    let api_key = match q
        .api_key_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(var) => {
            if !is_declared_inference_secret_for_url(&state, base_url, var) {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": "forbidden",
                        "message": "api_key_env refusée : seule une variable déjà associée à cette exacte base_url dans un pack chargé est autorisée (D010)"
                    })),
                ));
            }
            crate::security::resolve_secret(var).ok().flatten()
        }
        None => None,
    };
    let discovery = discover_server_models(kind, base_url, api_key.as_deref()).await;
    Ok(Json(json!(discovery)))
}

fn is_declared_inference_secret_for_url(
    state: &AppState,
    base_url: &str,
    api_key_env: &str,
) -> bool {
    let target = base_url.trim().trim_end_matches('/');
    let registry = state.packs.snapshot();
    registry.projects.values().any(|pack| {
        [
            &pack.inference.code_embeddings,
            &pack.inference.docs_embeddings,
            &pack.inference.code_summarizer,
            &pack.inference.advisor,
        ]
        .into_iter()
        .any(|prof| {
            prof.api_key_env.as_deref().map(str::trim) == Some(api_key_env)
                && prof
                    .base_url
                    .as_deref()
                    .map(|u| u.trim().trim_end_matches('/'))
                    == Some(target)
        })
    })
}

/// `GET /v1/admin/projects/{project_id}/inference/models` : découverte live des modèles installés/chargés
/// sur les serveurs locaux du projet, avec état de chaque rôle (`installed`, `loaded`, `vram_conflict`).
pub async fn inspect_project_inference_models(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(q): Query<DiscoverModelsQuery>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;

    // Mode découverte directe si `preset` ou `base_url` est passé en query param (pratique depuis l'UI)
    if q.preset.as_deref().is_some_and(|s| !s.trim().is_empty())
        || q.base_url.as_deref().is_some_and(|s| !s.trim().is_empty())
    {
        return discover_local_models(State(state), headers, Query(q)).await;
    }

    let Some(pack) = state.packs.get(&project_id) else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "not_found",
                "message": format!("projet introuvable : '{project_id}'")
            })),
        ));
    };

    let profiles = [
        &pack.inference.code_embeddings,
        &pack.inference.docs_embeddings,
        &pack.inference.code_summarizer,
        &pack.inference.advisor,
    ];

    let mut discovered_by_key: std::collections::BTreeMap<
        String,
        (LocalServerKind, ServerModelsDiscovery),
    > = std::collections::BTreeMap::new();
    let mut role_statuses = Vec::new();

    for prof in profiles {
        let local_kind = detect_local_server(prof).or_else(|| {
            if prof.preset.eq_ignore_ascii_case("lmstudio") {
                Some(LocalServerKind::LmStudio)
            } else if prof.protocol == crate::inference::InferenceProtocol::Ollama {
                Some(LocalServerKind::Ollama)
            } else if matches!(
                prof.protocol,
                crate::inference::InferenceProtocol::OpenaiCompat
                    | crate::inference::InferenceProtocol::OpenaiResponses
            ) {
                Some(LocalServerKind::OpenaiCompat)
            } else {
                None
            }
        });

        let Some(kind) = local_kind else {
            role_statuses.push(json!({
                "role": prof.role.as_str(),
                "enabled": prof.is_enabled(),
                "local_managed": false,
                "preset": prof.preset,
                "protocol": prof.protocol.as_str(),
                "model": prof.model,
                "auto_manage_models": prof.auto_manage_models,
                "exclusive_vram": prof.exclusive_vram
            }));
            continue;
        };

        let Some(url) = prof
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let key = format!("{}:{url}", kind.as_str());
        if !discovered_by_key.contains_key(&key) {
            let api_key = prof
                .api_key_env
                .as_deref()
                .and_then(|v| crate::security::resolve_secret(v).ok().flatten());
            let disc = discover_server_models(kind, url, api_key.as_deref()).await;
            discovered_by_key.insert(key.clone(), (kind, disc));
        }

        if let Some((srv_kind, disc)) = discovered_by_key.get(&key) {
            let declared = prof.model.as_deref().unwrap_or("");
            let matched = disc
                .models
                .iter()
                .find(|m| model_matches(*srv_kind, m, declared));
            let installed = matched.is_some();
            let loaded = matched.is_some_and(|m| m.loaded);
            let other_loaded: Vec<&str> = disc
                .models
                .iter()
                .filter(|m| m.loaded && !model_matches(*srv_kind, m, declared))
                .map(|m| m.id.as_str())
                .collect();
            let vram_conflict = !other_loaded.is_empty() && !prof.exclusive_vram;
            role_statuses.push(json!({
                "role": prof.role.as_str(),
                "enabled": prof.is_enabled(),
                "local_managed": true,
                "server_kind": srv_kind.as_str(),
                "base_url": url,
                "reachable": disc.reachable,
                "model": prof.model,
                "installed": installed,
                "loaded": loaded,
                "other_loaded_models": other_loaded,
                "vram_conflict": vram_conflict,
                "auto_manage_models": prof.auto_manage_models,
                "exclusive_vram": prof.exclusive_vram,
                "context_length": prof.context_length,
                "flash_attention": prof.flash_attention
            }));
        }
    }

    let servers: Vec<&ServerModelsDiscovery> = discovered_by_key.values().map(|(_, d)| d).collect();

    Ok(Json(json!({
        "project_id": project_id,
        "servers": servers,
        "roles": role_statuses
    })))
}

/// `POST /v1/admin/projects/{project_id}/inference/sync` : vérifie et pré-charge explicitement
/// le modèle d'un rôle sur LM Studio / Ollama (humain uniquement, D010).
pub async fn sync_project_inference_model(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Json(body): Json<SyncInferenceBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;

    let Some(pack) = state.packs.get(&project_id) else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "not_found",
                "message": format!("projet introuvable : '{project_id}'")
            })),
        ));
    };

    let Some(role) = InferenceRole::from_str_slug(&body.role) else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_role",
                "message": format!(
                    "rôle d'inférence inconnu '{}' (attendu: code_embeddings, docs_embeddings, code_summarizer, advisor)",
                    body.role
                )
            })),
        ));
    };

    let prof = pack.inference.profile_for_role(role);
    let exclusive = body.exclusive_vram.unwrap_or(prof.exclusive_vram);
    let report = ensure_model_loaded_with_options(prof, exclusive)
        .await
        .map_err(map_inference_lifecycle_error)?;

    let details = json!({
        "role": role.as_str(),
        "model": report.model,
        "server_kind": report.server_kind,
        "already_loaded": report.already_loaded,
        "loaded_now": report.loaded_now,
        "unloaded_instances": report.unloaded_instances
    })
    .to_string();
    let _ = state.db.with_conn::<(), StorageError>(|conn| {
        let tx = conn.transaction()?;
        let _ = insert_audit(
            &tx,
            &AuditEntry {
                project_id: &pack.project_id,
                entity_type: "system",
                entity_id: role.as_str(),
                action: "admin_inference_model_synced",
                actor: &actor,
                pack_sha256: Some(&pack.sha256),
                details_json: &details,
            },
        );
        tx.commit()?;
        Ok(())
    });

    state.emit_event(
        project_id.clone(),
        "system",
        "inference_model_synced",
        Some(role.as_str()),
        &actor.actor,
    );

    Ok(Json(json!({
        "synced": true,
        "project_id": project_id,
        "role": role.as_str(),
        "report": report
    })))
}

fn map_inference_lifecycle_error(err: InferenceError) -> ApiErrorResponse {
    let (status, code) = match &err {
        InferenceError::Disabled
        | InferenceError::InvalidConfig(_)
        | InferenceError::LifecycleUnsupported(_) => {
            (StatusCode::BAD_REQUEST, "inference_config_error")
        }
        InferenceError::ModelNotInstalled { .. } => (StatusCode::NOT_FOUND, "model_not_installed"),
        InferenceError::Http(_) | InferenceError::RemoteStatus { .. } => {
            (StatusCode::BAD_GATEWAY, "inference_server_error")
        }
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "inference_error"),
    };
    (
        status,
        Json(json!({
            "error": code,
            "message": err.to_string()
        })),
    )
}

pub(crate) async fn probe_qdrant(qdrant_url: &str) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_millis(1_200))
        .build()
    else {
        return false;
    };
    let url = format!("{}/collections", qdrant_url.trim_end_matches('/'));
    client
        .get(&url)
        .send()
        .await
        .is_ok_and(|resp| resp.status().is_success())
}

#[derive(Debug, Deserialize)]
pub struct UpdateInstancePreferencesBody {
    #[serde(default)]
    pub default_project_id: Option<String>,
}

/// `GET /v1/system/preferences` : lit les préférences globales de l'instance (ex. projet par défaut).
pub async fn get_instance_preferences(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    let default_project_id = crate::api::resolve_default_project_id(&state);
    Ok(Json(json!({
        "default_project_id": default_project_id
    })))
}

/// `PUT /v1/admin/preferences` : met à jour le projet par défaut de l'instance (rôle `human`, D010).
pub async fn update_instance_preferences(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<UpdateInstancePreferencesBody>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    require_instance_admin(&state, &actor)?;

    let cleaned = body
        .default_project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(pid) = cleaned {
        let registry = state.packs.snapshot();
        if !registry.projects.contains_key(pid) {
            return Err((
                StatusCode::NOT_FOUND,
                Json(json!({
                    "error": "not_found",
                    "message": format!("projet introuvable : '{pid}'")
                })),
            ));
        }
        state
            .db
            .set_instance_setting("default_project_id", pid, &actor.actor)
            .map_err(map_storage_error)?;
        let _ = state.db.with_conn(|conn| -> Result<(), StorageError> {
            let tx = conn.transaction()?;
            crate::storage::protocol::insert_audit(
                &tx,
                &crate::storage::protocol::AuditEntry {
                    project_id: pid,
                    actor: &actor,
                    pack_sha256: None,
                    action: "default_project_updated",
                    entity_type: "instance_setting",
                    entity_id: "default_project_id",
                    details_json: &json!({ "default_project_id": pid }).to_string(),
                },
            )?;
            tx.commit()?;
            Ok(())
        });
        state.emit_event(
            pid.to_string(),
            "packs",
            "default_project_updated",
            Some(pid),
            &actor.actor,
        );
    } else {
        let prev = crate::api::resolve_default_project_id(&state);
        state
            .db
            .delete_instance_setting("default_project_id")
            .map_err(map_storage_error)?;
        if let Some(prev_pid) = prev {
            let _ = state.db.with_conn(|conn| -> Result<(), StorageError> {
                let tx = conn.transaction()?;
                crate::storage::protocol::insert_audit(
                    &tx,
                    &crate::storage::protocol::AuditEntry {
                        project_id: &prev_pid,
                        actor: &actor,
                        pack_sha256: None,
                        action: "default_project_cleared",
                        entity_type: "instance_setting",
                        entity_id: "default_project_id",
                        details_json: "{}",
                    },
                )?;
                tx.commit()?;
                Ok(())
            });
            state.emit_event(
                prev_pid,
                "packs",
                "default_project_cleared",
                None,
                &actor.actor,
            );
        }
    }

    let effective = crate::api::resolve_default_project_id(&state);
    Ok(Json(json!({
        "default_project_id": effective
    })))
}

fn map_storage_error(err: StorageError) -> ApiErrorResponse {
    let (status, code) = match &err {
        StorageError::Backup(_) => (StatusCode::BAD_REQUEST, "backup_error"),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "storage_error"),
    };
    (
        status,
        Json(json!({
            "error": code,
            "message": err.to_string()
        })),
    )
}
