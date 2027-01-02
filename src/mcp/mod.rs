//! Adaptateur MCP mince JSON-RPC 2.0 (`POST /mcp`) branché sur `ProtocolEngine`.

use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::auth::{extract_actor, ApiErrorResponse};
use crate::api::AppState;
use crate::codegraph::ContextEnrichOptions;
use crate::design::{
    DesignApplyCmd, DesignExportCodeCmd, DesignImportFigmaCmd, DesignInspectCmd, DesignLintCmd,
    DesignRawCallCmd, DesignScreenshotCmd,
};
use crate::domain::{
    ActorContext, AmendTaskCmd, CancelTaskCmd, CaptureInboxCmd, ClaimTaskCmd, CloseReason,
    CreateTaskCmd, EvidenceKind, EvidenceSource, EvidenceStatus, OpenWaitCmd, PushUrgentCmd,
    RecordEvidenceCmd, RejectWaitCmd, ReleaseTaskCmd, RigourProfile, TaskDetailLevel, TaskState,
    TransitionTaskCmd, WaitKind, WaitStatus,
};
use crate::exec::{ExecListFilter, ExecRunCmd, ExecRunOutcome, ExecRunStatus};
use crate::licensing::flags;

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

pub async fn handle_mcp_http(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let actor = extract_actor(&headers, &state.oidc).await?;
    let id = req.id.unwrap_or(Value::Null);

    let response = match req.method.as_str() {
        "initialize" => {
            let mut result = json!({
                "protocolVersion": "2025-03-26",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "trimtab",
                    "version": env!("CARGO_PKG_VERSION")
                }
            });
            // Protocole Trimtab obligatoire (v1.11.1) + éventuelles obligations de rapport auto (v1.8.1).
            if let Some(obj) = result.as_object_mut() {
                let mut combined =
                    crate::cli::bootstrap::MCP_PROTOCOL_LOOP_INSTRUCTIONS.to_string();
                if let Some(report_text) = state.reporting.mcp_instructions() {
                    combined.push_str("\n\n");
                    combined.push_str(&report_text);
                }
                if actor.role.is_read_only() {
                    combined.push_str("\n\nSession en lecture seule (rôle OIDC 'viewer', D027) : seuls les outils marqués readOnlyHint=true sont accessibles ; toute mutation est refusée.");
                }
                obj.insert("instructions".to_string(), json!(combined));
            }
            json!({ "jsonrpc": "2.0", "id": id, "result": result })
        }
        "notifications/initialized" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
        "tools/list" => {
            let catalog = if actor.role.is_read_only() {
                filter_read_only_mcp_catalog(tools_catalog())
            } else {
                tools_catalog()
            };
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": catalog }
            })
        }
        "tools/call" => dispatch_tool_call(&state, &actor, id, &req.params).await,
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("méthode MCP inconnue : {}", req.method) }
        }),
    };

    Ok(Json(response))
}

async fn dispatch_tool_call(
    state: &AppState,
    actor: &ActorContext,
    id: Value,
    params: &Value,
) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return rpc_error(id, -32602, "champ 'name' manquant dans tools/call");
    };
    if actor.role.is_read_only() && !is_mcp_tool_read_only(name) {
        return json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "isError": true,
                "content": [{
                    "type": "text",
                    "text": format!(
                        "forbidden: le rôle 'viewer' est en lecture seule stricte (outil MCP '{}' refusé, D027)",
                        name
                    )
                }]
            }
        });
    }
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    match execute_tool(state, actor, name, &args).await {
        Ok(payload) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "isError": false,
                "content": [{ "type": "text", "text": payload.to_string() }]
            }
        }),
        Err(msg) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "isError": true,
                "content": [{ "type": "text", "text": msg }]
            }
        }),
    }
}

/// Filtre le catalogue MCP pour ne conserver que les outils en lecture seule (`readOnlyHint=true`)
/// lorsque l'acteur authentifié porte le rôle `viewer` (D027 / D443).
fn filter_read_only_mcp_catalog(catalog: Value) -> Value {
    let Some(items) = catalog.as_array() else {
        return Value::Array(Vec::new());
    };
    let filtered: Vec<Value> = items
        .iter()
        .filter(|tool| {
            tool.get("annotations")
                .and_then(|a| a.get("readOnlyHint"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
        })
        .cloned()
        .collect();
    Value::Array(filtered)
}

/// Lit `annotations.readOnlyHint` depuis le catalogue MCP canonique (zéro dérive possible).
fn is_mcp_tool_read_only(tool_name: &str) -> bool {
    tools_catalog()
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|t| t.get("name").and_then(Value::as_str) == Some(tool_name))
        })
        .and_then(|t| t.get("annotations"))
        .and_then(|a| a.get("readOnlyHint"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

async fn execute_tool(
    state: &AppState,
    actor: &ActorContext,
    name: &str,
    args: &Value,
) -> Result<Value, String> {
    match name {
        "list_projects" => {
            let registry = state.packs.snapshot();
            let default_project = crate::api::resolve_default_project_id(state);
            let list: Vec<Value> = registry
                .projects
                .values()
                .map(|p| {
                    json!({
                        "project_id": p.project_id,
                        "name": p.manifest.name,
                        "pack_id": p.manifest.id,
                        "qdrant_prefix": p.qdrant_prefix,
                        "is_default": default_project.as_deref() == Some(p.project_id.as_str())
                    })
                })
                .collect();
            Ok(json!({ "projects": list }))
        }
        "list_tasks" => {
            let project_id = req_str(args, "project_id")?;
            let state_filter = args
                .get("state")
                .and_then(Value::as_str)
                .and_then(TaskState::from_str_slug);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(50);
            let include_description = args
                .get("include_description")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let detail =
                TaskDetailLevel::from_options(opt_str(args, "detail"), include_description);
            match detail {
                TaskDetailLevel::Summary => {
                    let tasks = state
                        .engine
                        .list_tasks_summary(project_id, state_filter, limit)
                        .map_err(|e| e.to_string())?;
                    Ok(json!({ "detail": detail.as_str(), "tasks": tasks }))
                }
                TaskDetailLevel::Full => {
                    let tasks = state
                        .engine
                        .list_tasks(project_id, state_filter, limit)
                        .map_err(|e| e.to_string())?;
                    Ok(json!({ "detail": detail.as_str(), "tasks": tasks }))
                }
            }
        }
        "get_task_context" => {
            let project_id = req_str(args, "project_id")?;
            let task_id = req_str(args, "task_id")?;
            let opts = ContextEnrichOptions {
                include_code: args.get("include_code").and_then(Value::as_bool),
                include_vault: args.get("include_vault").and_then(Value::as_bool),
            };
            let mut packet = state
                .engine
                .build_task_context(project_id, task_id)
                .map_err(|e| e.to_string())?;
            state
                .memory
                .enrich_task_context_with(&mut packet, opts)
                .await;
            state.reporting.inject_obligations(&mut packet);
            Ok(json!(packet))
        }
        "create_task" => tool_create_task(state, actor, args),
        "claim_task" => tool_claim_task(state, actor, args),
        "release_task" => tool_release_task(state, actor, args),
        "cancel_task" => tool_cancel_task(state, actor, args),
        "amend_task" => tool_amend_task(state, actor, args),
        "push_urgent_task" => tool_push_urgent(state, actor, args),
        "record_evidence" => tool_record_evidence(state, actor, args),
        "transition_task" => tool_transition_task(state, actor, args),
        "open_wait" => tool_open_wait(state, actor, args),
        "reject_wait" => tool_reject_wait(state, actor, args),
        "list_open_waits" => {
            let project_id = req_str(args, "project_id")?;
            let task_id = args.get("task_id").and_then(Value::as_str);
            let status_filter = match opt_str(args, "status").map(str::trim) {
                None | Some("") => Some(WaitStatus::Open),
                Some(raw) if raw.eq_ignore_ascii_case("all") => None,
                Some(raw) => Some(WaitStatus::from_str_slug(raw).ok_or_else(|| {
                    format!("statut d'attente inconnu : '{raw}' (attendu : open, resolved, rejected, cancelled, all)")
                })?),
            };
            let waits = state
                .engine
                .list_waits(project_id, task_id, status_filter, 50)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "waits": waits }))
        }
        "capture_inbox" => {
            let eff = effective_actor(actor, args);
            let project_id = req_str(args, "project_id")?.to_string();
            let item = state
                .engine
                .capture_inbox(
                    &eff,
                    CaptureInboxCmd {
                        project_id: project_id.clone(),
                        title: req_str(args, "title")?.to_string(),
                        body: opt_str(args, "body").unwrap_or_default().to_string(),
                        source: "mcp".to_string(),
                    },
                )
                .map_err(|e| e.to_string())?;
            state.emit_event(
                project_id,
                "inbox",
                "inbox_captured",
                Some(&item.id),
                &eff.actor,
            );
            Ok(json!(item))
        }
        "list_inbox" => {
            let project_id = req_str(args, "project_id")?;
            let items = state
                .engine
                .list_inbox(project_id, None, 50)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "items": items }))
        }
        "graph_reindex" => {
            // V1.9.0 : réponse immédiate avec un job_id, travail en tâche de fond (le client MCP
            // n'expire plus et le serveur reste disponible).
            let project_id = req_str(args, "project_id")?.to_string();
            let all = args.get("all").and_then(Value::as_bool).unwrap_or(false);
            let repo_id = if all {
                None
            } else {
                Some(req_str(args, "repo_id")?.to_string())
            };
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            let outcome = state
                .reindex
                .start(
                    actor,
                    crate::codegraph::reindex_jobs::StartJobRequest {
                        project_id,
                        repo_id,
                        clone_url: opt_str(args, "clone_url").map(str::to_string),
                        branch: opt_str(args, "branch").map(str::to_string),
                        auth_token_env: opt_str(args, "auth_token_env").map(str::to_string),
                        trigger: crate::codegraph::JobTrigger::from_actor(actor),
                        force,
                    },
                )
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "job_id": outcome.job.job_id,
                "already_running": outcome.already_running,
                "status": outcome.job.status,
                "repo_ids": outcome.job.repo_ids,
                "next": "suivre l'avancement avec graph_reindex_status(job_id) ; annuler avec graph_reindex_cancel(job_id)"
            }))
        }
        "graph_reindex_status" => {
            let job_id = req_str(args, "job_id")?;
            let filter_project = opt_str(args, "project_id")
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let job = state
                .reindex
                .get(job_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("job de réindexation introuvable : '{job_id}'"))?;
            if let Some(pid) = filter_project {
                if job.project_id != pid {
                    return Err(format!(
                        "job de réindexation introuvable pour le projet '{pid}' : '{job_id}'"
                    ));
                }
            }
            let detailed = args
                .get("detailed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Ok(if detailed {
                json!(job)
            } else {
                json!(job.compact())
            })
        }
        "graph_reindex_cancel" => {
            let job_id = req_str(args, "job_id")?;
            let filter_project = opt_str(args, "project_id")
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let job = state
                .reindex
                .get(job_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("job de réindexation introuvable : '{job_id}'"))?;
            if let Some(pid) = filter_project {
                if job.project_id != pid {
                    return Err(format!(
                        "job de réindexation introuvable pour le projet '{pid}' : '{job_id}'"
                    ));
                }
            }
            if job.actor != actor.principal_id()
                && job.actor != actor.actor
                && !state.licensing.is_admin(actor)
            {
                return Err("seul l'auteur du job ou un administrateur peut l'annuler".to_string());
            }
            let snap = state.reindex.cancel(job_id).ok_or_else(|| {
                format!(
                    "le job '{job_id}' n'est plus actif (statut : {})",
                    job.status.as_str()
                )
            })?;
            crate::api::reindex_handlers::audit(
                state,
                actor,
                &snap.project_id,
                job_id,
                "reindex_cancel_requested",
                &json!({ "job_id": job_id, "via": "mcp" }),
            );
            Ok(json!({ "job_id": job_id, "cancel_requested": true, "status": snap.status }))
        }
        "graph_search" => {
            let project_id = req_str(args, "project_id")?;
            let query = req_str(args, "query")?;
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(30);
            let symbols = state
                .codegraph
                .search_symbols_filtered(
                    project_id,
                    query,
                    crate::codegraph::SymbolSearchFilter {
                        repo_id: opt_str(args, "repo_id"),
                        language: opt_str(args, "language"),
                        path_prefix: opt_str(args, "path_prefix"),
                    },
                    limit,
                )
                .map_err(|e| e.to_string())?;
            Ok(json!({ "symbols": symbols }))
        }
        "graph_semantic_search" => {
            let project_id = req_str(args, "project_id")?;
            let query = req_str(args, "query")?;
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(15);
            let res = state
                .memory
                .semantic_code_search(
                    project_id,
                    query,
                    crate::codegraph::SymbolSearchFilter {
                        repo_id: opt_str(args, "repo_id"),
                        language: opt_str(args, "language"),
                        path_prefix: opt_str(args, "path_prefix"),
                    },
                    limit,
                )
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!(res))
        }
        "graph_symbol" => {
            let project_id = req_str(args, "project_id")?;
            let name = req_str(args, "name")?;
            let repo_id = opt_str(args, "repo_id");
            let symbols = state
                .codegraph
                .get_symbol(project_id, name, repo_id, 20)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "symbols": symbols }))
        }
        "graph_callers" => {
            let project_id = req_str(args, "project_id")?;
            let symbol = req_str(args, "symbol")?;
            let callers = state
                .codegraph
                .callers(project_id, symbol, 40)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "callers": callers }))
        }
        "graph_callees" => {
            let project_id = req_str(args, "project_id")?;
            let symbol = req_str(args, "symbol")?;
            let callees = state
                .codegraph
                .callees(project_id, symbol, 40)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "callees": callees }))
        }
        "graph_impact" => {
            let project_id = req_str(args, "project_id")?;
            let target = req_str(args, "target")?;
            let depth = args
                .get("depth")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(2);
            let report = state
                .codegraph
                .impact(project_id, target, depth, 50)
                .map_err(|e| e.to_string())?;
            Ok(json!(report))
        }
        "graph_blast_radius" => {
            let project_id = req_str(args, "project_id")?.to_string();
            let symbol_id = args.get("symbol_id").and_then(Value::as_i64);
            let target = opt_str(args, "target").map(str::to_string);
            let depth = args
                .get("depth")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(2);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(100);
            let cg = state.codegraph.clone();
            let report = tokio::task::spawn_blocking(move || {
                cg.blast_radius(&project_id, symbol_id, target.as_deref(), depth, limit)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            Ok(json!(report))
        }
        "graph_semantic_drift" => {
            let project_id = req_str(args, "project_id")?;
            let report = state
                .memory
                .semantic_drift(project_id)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!(report))
        }
        "graph_bridges" => {
            let project_id = req_str(args, "project_id")?.to_string();
            let repo_id = opt_str(args, "repo_id").map(str::to_string);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(120);
            let cg = state.codegraph.clone();
            let report = tokio::task::spawn_blocking(move || {
                cg.list_cross_repo_bridges(&project_id, repo_id.as_deref(), limit)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            Ok(json!(report))
        }
        "knowledge_timeline" => {
            let project_id = req_str(args, "project_id")?;
            let query = req_str(args, "query")?;
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(20);
            let timeline = state
                .memory
                .build_knowledge_timeline(project_id, query, limit)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!(timeline))
        }
        "memory_search" => {
            let project_id = req_str(args, "project_id")?;
            let query = req_str(args, "query")?;
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(8);
            let filter = crate::codegraph::MemorySearchFilter {
                repo_id: opt_str(args, "repo_id"),
                vault_id: opt_str(args, "vault_id"),
                vault_role: opt_str(args, "vault_role"),
                language: opt_str(args, "language"),
                path_prefix: opt_str(args, "path_prefix"),
                doc_type: opt_str(args, "doc_type"),
                include_superseded: args
                    .get("include_superseded")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            };
            let res = state
                .memory
                .hybrid_search_filtered(project_id, query, &filter, limit)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!(res))
        }
        "vault_list" => {
            let project_id = req_str(args, "project_id")?;
            let vault_id = opt_str(args, "vault_id");
            let prefix = opt_str(args, "prefix");
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(100);
            let refresh = args
                .get("refresh")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let res = state
                .memory
                .list_vault_notes_synced(project_id, vault_id, prefix, limit, refresh)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!(res))
        }
        "vault_read" => {
            let project_id = req_str(args, "project_id")?;
            let vault_id = opt_str(args, "vault_id");
            let path = req_str(args, "path")?;
            let max_bytes = args
                .get("max_bytes")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok());
            let refresh = args
                .get("refresh")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let note = state
                .memory
                .read_vault_note_synced(project_id, vault_id, path, max_bytes, refresh)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!(note))
        }
        "advisor_review" => {
            let project_id = req_str(args, "project_id")?;
            let mode = opt_str(args, "mode").unwrap_or("review");
            let report = match mode {
                "triage_inbox" => state.advisor.triage_inbox(project_id).await,
                "contradictions" => {
                    let task_id = req_str(args, "task_id")?;
                    state
                        .advisor
                        .check_contradictions(project_id, task_id)
                        .await
                }
                "resume_brief" => {
                    let task_id = req_str(args, "task_id")?;
                    state.advisor.resume_brief(project_id, task_id).await
                }
                "jit_tests" => {
                    let task_id = req_str(args, "task_id")?;
                    state
                        .advisor
                        .generate_jit_catching_tests(project_id, task_id)
                        .await
                }
                _ => {
                    let task_id = req_str(args, "task_id")?;
                    state
                        .advisor
                        .devils_advocate_review(project_id, task_id)
                        .await
                }
            }
            .map_err(|e| e.to_string())?;
            Ok(json!(report))
        }
        "resources_list" => {
            require_module(state, flags::MODULE_RADAR)?;
            let project_id = req_str(args, "project_id")?;
            let pack = state
                .packs
                .get(project_id)
                .ok_or_else(|| format!("projet introuvable : '{project_id}'"))?;
            let status =
                opt_str(args, "status").and_then(crate::pack::ResourceStatus::from_str_slug);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(50);
            let list = pack.resources.search(&crate::pack::ResourceFilter {
                query: None,
                category: opt_str(args, "category"),
                status,
                tag: opt_str(args, "tag"),
                limit,
            });
            Ok(json!({
                "project_id": project_id,
                "categories": pack.resources.categories,
                "resources": list
            }))
        }
        "resources_search" => {
            require_module(state, flags::MODULE_RADAR)?;
            let project_id = req_str(args, "project_id")?;
            let query = req_str(args, "query")?;
            let pack = state
                .packs
                .get(project_id)
                .ok_or_else(|| format!("projet introuvable : '{project_id}'"))?;
            let status =
                opt_str(args, "status").and_then(crate::pack::ResourceStatus::from_str_slug);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(30);
            let list = pack.resources.search(&crate::pack::ResourceFilter {
                query: Some(query),
                category: opt_str(args, "category"),
                status,
                tag: opt_str(args, "tag"),
                limit,
            });
            Ok(json!({
                "project_id": project_id,
                "query": query,
                "resources": list
            }))
        }
        "radar_list" => {
            require_module(state, flags::MODULE_RADAR)?;
            let project_id = req_str(args, "project_id")?;
            let status =
                opt_str(args, "status").and_then(crate::radar::RadarFindingStatus::from_str_slug);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(30);
            let findings = state
                .radar
                .list_findings(project_id, status, limit)
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "advisory_only": true,
                "project_id": project_id,
                "findings": findings
            }))
        }
        "radar_scan" => {
            require_module(state, flags::MODULE_RADAR)?;
            if !actor.role.can_modify_config() {
                return Err(
                    "accès refusé (D010) : le déclenchement d'un scan Tech Radar est réservé au rôle 'human'"
                        .to_string(),
                );
            }
            let project_id = req_str(args, "project_id")?;
            let opts = crate::radar::RadarScanOptions {
                queries: opt_str_vec(args, "queries"),
                min_stars: args.get("min_stars").and_then(Value::as_u64).unwrap_or(10),
                max_stars: args
                    .get("max_stars")
                    .and_then(Value::as_u64)
                    .unwrap_or(5_000),
                max_findings: args
                    .get("max_findings")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(15),
                dry_run: args
                    .get("dry_run")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                include_gitlab_discovery: args
                    .get("include_gitlab_discovery")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            };
            let report = state
                .radar
                .scan_project(actor, project_id, &opts)
                .await
                .map_err(|e| e.to_string())?;
            state.emit_event(project_id, "radar", "radar_scanned", None, &actor.actor);
            Ok(json!(report))
        }
        "design_status"
        | "design_list_files"
        | "design_inspect"
        | "design_screenshot"
        | "design_apply"
        | "design_lint"
        | "design_export_code"
        | "design_import_figma"
        | "design_call_raw" => {
            require_module(state, flags::MODULE_DESIGN)?;
            Box::pin(execute_design_tool(state, actor, name, args)).await
        }
        "exec_run" | "exec_status" | "exec_list" => {
            require_module(state, flags::MODULE_EXEC)?;
            Box::pin(execute_exec_tool(state, actor, name, args)).await
        }
        "report_trimtab_issue"
        | "confirm_trimtab_report"
        | "list_trimtab_reports"
        | "resolve_trimtab_report" => Box::pin(execute_report_tool(state, actor, name, args)).await,
        _ => Err(format!("outil MCP inconnu ou non autorisé : '{name}'")),
    }
}

/// Aligne `session_id` entre l'en-tête HTTP `X-Trimtab-Session` et l'argument MCP `session_id`
/// sans jamais modifier le rôle `human`/`agent` ni écraser un `sid` OIDC vérifié (D010 / D013).
fn effective_actor(actor: &ActorContext, args: &Value) -> ActorContext {
    actor
        .clone()
        .with_caller_session(opt_str(args, "session_id"))
}

fn tool_create_task(state: &AppState, actor: &ActorContext, args: &Value) -> Result<Value, String> {
    let eff = effective_actor(actor, args);
    let project_id = req_str(args, "project_id")?.to_string();
    let profile = opt_str(args, "profile")
        .and_then(RigourProfile::from_str_slug)
        .unwrap_or(RigourProfile::Standard);
    let task = state
        .engine
        .create_task(
            &eff,
            CreateTaskCmd {
                project_id: project_id.clone(),
                title: req_str(args, "title")?.to_string(),
                description: opt_str(args, "description").unwrap_or_default().to_string(),
                profile,
                domains: opt_str_vec(args, "domains"),
                parent_task_id: opt_str(args, "parent_task_id").map(str::to_string),
                git_branch: opt_str(args, "git_branch").map(str::to_string),
                base_commit: opt_str(args, "base_commit").map(str::to_string),
                next_action: opt_str(args, "next_action").map(str::to_string),
            },
        )
        .map_err(|e| e.to_string())?;
    state.emit_event(
        project_id,
        "task",
        "task_created",
        Some(&task.id),
        &eff.actor,
    );
    Ok(json!(task))
}

fn tool_claim_task(state: &AppState, actor: &ActorContext, args: &Value) -> Result<Value, String> {
    let project_id = req_str(args, "project_id")?.to_string();
    let eff = effective_actor(actor, args);
    let session_id = eff.session_id.clone().ok_or_else(|| {
        "argument requis manquant ou vide : 'session_id' (ou en-tête X-Trimtab-Session)".to_string()
    })?;
    let takeover = args
        .get("takeover")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let takeover_reason = opt_str(args, "takeover_reason").map(str::to_string);
    let task = state
        .engine
        .claim_task(
            &eff,
            ClaimTaskCmd {
                project_id: project_id.clone(),
                task_id: req_str(args, "task_id")?.to_string(),
                expected_version: req_i64(args, "expected_version")?,
                session_id,
                takeover,
                takeover_reason,
            },
        )
        .map_err(|e| e.to_string())?;
    state.emit_event(
        project_id,
        "task",
        if takeover {
            "task_taken_over"
        } else {
            "task_claimed"
        },
        Some(&task.id),
        &eff.actor,
    );
    Ok(json!(task))
}

fn tool_cancel_task(state: &AppState, actor: &ActorContext, args: &Value) -> Result<Value, String> {
    let eff = effective_actor(actor, args);
    let project_id = req_str(args, "project_id")?.to_string();
    let close_reason = match opt_str(args, "close_reason") {
        Some(raw) => CloseReason::from_str_slug(raw).ok_or_else(|| {
            format!("champ 'close_reason' invalide : '{raw}' (attendu : cancelled, duplicate, obsolete)")
        })?,
        None => {
            if opt_str(args, "duplicate_of")
                .map(str::trim)
                .is_some_and(|s| !s.is_empty())
            {
                CloseReason::Duplicate
            } else {
                CloseReason::Cancelled
            }
        }
    };
    let task = state
        .engine
        .cancel_task(
            &eff,
            CancelTaskCmd {
                project_id: project_id.clone(),
                task_id: req_str(args, "task_id")?.to_string(),
                expected_version: req_i64(args, "expected_version")?,
                close_reason,
                reason: opt_str(args, "reason").unwrap_or_default().to_string(),
                duplicate_of: opt_str(args, "duplicate_of").map(str::to_string),
            },
        )
        .map_err(|e| e.to_string())?;
    state.emit_event(
        project_id,
        "task",
        "task_cancelled",
        Some(&task.id),
        &eff.actor,
    );
    Ok(json!(task))
}

fn tool_reject_wait(state: &AppState, actor: &ActorContext, args: &Value) -> Result<Value, String> {
    let eff = effective_actor(actor, args);
    let project_id = req_str(args, "project_id")?.to_string();
    let wait_id = req_str(args, "wait_id")?.to_string();
    let reason = req_str(args, "reason")?.to_string();
    let linked_exec = state
        .exec
        .find_pending_by_wait_id(&project_id, &wait_id)
        .map_err(|e| e.to_string())?;
    let wait = state
        .engine
        .reject_wait(
            &eff,
            RejectWaitCmd {
                project_id: project_id.clone(),
                wait_id,
                reason: reason.clone(),
            },
        )
        .map_err(|e| e.to_string())?;
    if let Some(pending) = linked_exec {
        if let Ok(rejected_run) =
            state
                .exec
                .reject_run(&eff, &project_id, &pending.id, Some(&reason))
        {
            state.emit_event(
                project_id.clone(),
                "exec",
                "exec.rejected",
                Some(&rejected_run.id),
                &eff.actor,
            );
        }
    }
    state.emit_event(
        project_id,
        "wait",
        "wait_rejected",
        Some(&wait.id),
        &eff.actor,
    );
    Ok(json!(wait))
}

fn tool_release_task(
    state: &AppState,
    actor: &ActorContext,
    args: &Value,
) -> Result<Value, String> {
    let eff = effective_actor(actor, args);
    let project_id = req_str(args, "project_id")?.to_string();
    let task = state
        .engine
        .release_task(
            &eff,
            ReleaseTaskCmd {
                project_id: project_id.clone(),
                task_id: req_str(args, "task_id")?.to_string(),
                expected_version: req_i64(args, "expected_version")?,
            },
        )
        .map_err(|e| e.to_string())?;
    state.emit_event(
        project_id,
        "task",
        "task_released",
        Some(&task.id),
        &eff.actor,
    );
    Ok(json!(task))
}

fn tool_amend_task(state: &AppState, actor: &ActorContext, args: &Value) -> Result<Value, String> {
    let eff = effective_actor(actor, args);
    let project_id = req_str(args, "project_id")?.to_string();
    let domains = args.get("domains").map(|_| opt_str_vec(args, "domains"));
    let task = state
        .engine
        .amend_task(
            &eff,
            AmendTaskCmd {
                project_id: project_id.clone(),
                task_id: req_str(args, "task_id")?.to_string(),
                expected_version: req_i64(args, "expected_version")?,
                title: opt_str(args, "title").map(str::to_string),
                description_append: opt_str(args, "description_append").map(str::to_string),
                domains,
                git_branch: opt_str(args, "git_branch").map(str::to_string),
                base_commit: opt_str(args, "base_commit").map(str::to_string),
                next_action: opt_str(args, "next_action").map(str::to_string),
            },
        )
        .map_err(|e| e.to_string())?;
    state.emit_event(
        project_id,
        "task",
        "task_amended",
        Some(&task.id),
        &eff.actor,
    );
    Ok(json!(task))
}

fn tool_push_urgent(state: &AppState, actor: &ActorContext, args: &Value) -> Result<Value, String> {
    let eff = effective_actor(actor, args);
    let project_id = req_str(args, "project_id")?.to_string();
    let urgent_profile = opt_str(args, "urgent_profile")
        .and_then(RigourProfile::from_str_slug)
        .unwrap_or(RigourProfile::Standard);
    let (parent, urgent) = state
        .engine
        .push_urgent_task(
            &eff,
            PushUrgentCmd {
                project_id: project_id.clone(),
                parent_task_id: req_str(args, "parent_task_id")?.to_string(),
                parent_expected_version: req_i64(args, "parent_expected_version")?,
                parent_git_branch: opt_str(args, "parent_git_branch").map(str::to_string),
                parent_base_commit: opt_str(args, "parent_base_commit").map(str::to_string),
                parent_next_action: opt_str(args, "parent_next_action").map(str::to_string),
                urgent_title: req_str(args, "urgent_title")?.to_string(),
                urgent_description: opt_str(args, "urgent_description")
                    .unwrap_or_default()
                    .to_string(),
                urgent_profile,
                urgent_domains: opt_str_vec(args, "urgent_domains"),
            },
        )
        .map_err(|e| e.to_string())?;
    state.emit_event(
        project_id,
        "task",
        "task_urgent_pushed",
        Some(&urgent.id),
        &eff.actor,
    );
    Ok(json!({ "suspended_parent": parent, "urgent_task": urgent }))
}

fn tool_record_evidence(
    state: &AppState,
    actor: &ActorContext,
    args: &Value,
) -> Result<Value, String> {
    let eff = effective_actor(actor, args);
    let project_id = req_str(args, "project_id")?.to_string();
    let task_id = req_str(args, "task_id")?.to_string();
    let kind = EvidenceKind::from_str_slug(req_str(args, "kind")?)
        .ok_or_else(|| "champ 'kind' invalide".to_string())?;
    let status = EvidenceStatus::from_str_slug(req_str(args, "status")?)
        .ok_or_else(|| "champ 'status' invalide".to_string())?;
    let ev = state
        .engine
        .record_evidence(
            &eff,
            RecordEvidenceCmd {
                project_id: project_id.clone(),
                task_id: task_id.clone(),
                gate_id: req_str(args, "gate_id")?.to_string(),
                kind,
                status,
                summary: opt_str(args, "summary").unwrap_or_default().to_string(),
                payload_json: opt_str(args, "payload_json").unwrap_or("{}").to_string(),
                source: EvidenceSource::Mcp,
            },
        )
        .map_err(|e| e.to_string())?;
    state.emit_event(
        project_id,
        "evidence",
        "evidence_recorded",
        Some(&task_id),
        &eff.actor,
    );
    Ok(json!(ev))
}

fn tool_transition_task(
    state: &AppState,
    actor: &ActorContext,
    args: &Value,
) -> Result<Value, String> {
    let eff = effective_actor(actor, args);
    let project_id = req_str(args, "project_id")?.to_string();
    let target_state = TaskState::from_str_slug(req_str(args, "target_state")?)
        .ok_or_else(|| "champ 'target_state' invalide".to_string())?;
    let task = state
        .engine
        .transition_task(
            &eff,
            TransitionTaskCmd {
                project_id: project_id.clone(),
                task_id: req_str(args, "task_id")?.to_string(),
                expected_version: req_i64(args, "expected_version")?,
                target_state,
                next_action: opt_str(args, "next_action").map(str::to_string),
            },
        )
        .map_err(|e| e.to_string())?;
    state.emit_event(
        project_id,
        "task",
        "task_transitioned",
        Some(&task.id),
        &eff.actor,
    );
    Ok(json!(task))
}

fn tool_open_wait(state: &AppState, actor: &ActorContext, args: &Value) -> Result<Value, String> {
    let eff = effective_actor(actor, args);
    let project_id = req_str(args, "project_id")?.to_string();
    let kind = WaitKind::from_str_slug(req_str(args, "kind")?)
        .ok_or_else(|| "champ 'kind' invalide".to_string())?;
    let blocking = args
        .get("blocking")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let wait = state
        .engine
        .open_wait(
            &eff,
            OpenWaitCmd {
                project_id: project_id.clone(),
                task_id: opt_str(args, "task_id").map(str::to_string),
                kind,
                blocking,
                prompt: req_str(args, "prompt")?.to_string(),
                options_json: opt_str(args, "options_json").map(str::to_string),
            },
        )
        .map_err(|e| e.to_string())?;
    state.emit_event(
        project_id,
        "wait",
        "wait_opened",
        Some(&wait.id),
        &eff.actor,
    );
    Ok(json!(wait))
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("argument requis manquant ou vide : '{key}'"))
}

fn opt_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str)
}

async fn execute_design_tool(
    state: &AppState,
    actor: &ActorContext,
    name: &str,
    args: &Value,
) -> Result<Value, String> {
    let eff = effective_actor(actor, args);
    let project_id = req_str(args, "project_id")?;

    match name {
        "design_status" => {
            let report = state
                .design
                .status(project_id)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!(report))
        }
        "design_list_files" => {
            let prefix = opt_str(args, "prefix");
            let include_fig = args
                .get("include_fig")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok());
            let report = state
                .design
                .list_files(project_id, prefix, include_fig, limit)
                .map_err(|e| e.to_string())?;
            Ok(json!(report))
        }
        "design_inspect" => {
            let out = state
                .design
                .inspect(
                    project_id,
                    DesignInspectCmd {
                        file_path: opt_str(args, "file_path").map(str::to_string),
                        page_id: opt_str(args, "page_id").map(str::to_string),
                        node_ids: opt_str_vec(args, "node_ids"),
                        depth: args.get("depth").and_then(Value::as_i64),
                        include_variables: args
                            .get("include_variables")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!(out))
        }
        "design_screenshot" => {
            let task_id = opt_str(args, "task_id").map(str::to_string);
            let scale = args
                .get("scale")
                .and_then(Value::as_f64)
                .map(|v| v as f32)
                .unwrap_or(1.0);
            let report = state
                .design
                .screenshot(
                    &eff,
                    project_id,
                    DesignScreenshotCmd {
                        file_path: opt_str(args, "file_path").map(str::to_string),
                        node_id: opt_str(args, "node_id").unwrap_or_default().to_string(),
                        format: opt_str(args, "format").unwrap_or("png").to_string(),
                        scale,
                        output_path: opt_str(args, "output_path").map(str::to_string),
                        task_id: task_id.clone(),
                        gate_id: opt_str(args, "gate_id").map(str::to_string),
                        source: EvidenceSource::Mcp,
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
            if report.evidence.is_some() {
                state.emit_event(
                    project_id,
                    "evidence",
                    "design_screenshot_recorded",
                    task_id.as_deref(),
                    &eff.actor,
                );
            }
            Ok(json!(report))
        }
        "design_apply" => {
            let task_id = opt_str(args, "task_id").map(str::to_string);
            let report = state
                .design
                .apply(
                    &eff,
                    project_id,
                    DesignApplyCmd {
                        file_path: opt_str(args, "file_path").map(str::to_string),
                        page_id: opt_str(args, "page_id").map(str::to_string),
                        operations: opt_str(args, "operations").map(str::to_string),
                        script: opt_str(args, "script").map(str::to_string),
                        nodes_json: opt_str(args, "nodes_json").map(str::to_string),
                        finalize: args
                            .get("finalize")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        root_ids: opt_str_vec(args, "root_ids"),
                        task_id: task_id.clone(),
                        gate_id: opt_str(args, "gate_id").map(str::to_string),
                        source: EvidenceSource::Mcp,
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
            state.emit_event(
                project_id,
                "design",
                "design_applied",
                task_id.as_deref(),
                &eff.actor,
            );
            Ok(json!(report))
        }
        "design_lint" => {
            let report = state
                .design
                .lint(
                    project_id,
                    DesignLintCmd {
                        file_path: opt_str(args, "file_path").map(str::to_string),
                        node_id: opt_str(args, "node_id").map(str::to_string),
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!(report))
        }
        "design_export_code" => {
            let task_id = opt_str(args, "task_id").map(str::to_string);
            let report = state
                .design
                .export_code(
                    &eff,
                    project_id,
                    DesignExportCodeCmd {
                        file_path: opt_str(args, "file_path").map(str::to_string),
                        framework: opt_str(args, "framework")
                            .unwrap_or("react-tailwind")
                            .to_string(),
                        node_ids: opt_str_vec(args, "node_ids"),
                        page_id: opt_str(args, "page_id").map(str::to_string),
                        output_dir: opt_str(args, "output_dir").map(str::to_string),
                        task_id: task_id.clone(),
                        gate_id: opt_str(args, "gate_id").map(str::to_string),
                        source: EvidenceSource::Mcp,
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
            if report.evidence.is_some() {
                state.emit_event(
                    project_id,
                    "design",
                    "design_code_exported",
                    task_id.as_deref(),
                    &eff.actor,
                );
            }
            Ok(json!(report))
        }
        "design_import_figma" => {
            let task_id = opt_str(args, "task_id").map(str::to_string);
            let report = state
                .design
                .import_figma(
                    &eff,
                    project_id,
                    DesignImportFigmaCmd {
                        fig_path: req_str(args, "fig_path")?.to_string(),
                        output_path: opt_str(args, "output_path").map(str::to_string),
                        task_id: task_id.clone(),
                        gate_id: opt_str(args, "gate_id").map(str::to_string),
                        source: EvidenceSource::Mcp,
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
            state.emit_event(
                project_id,
                "design",
                "design_figma_imported",
                task_id.as_deref(),
                &eff.actor,
            );
            Ok(json!(report))
        }
        "design_call_raw" => {
            let tool = req_str(args, "tool")?.to_string();
            let arguments = args.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let report = state
                .design
                .call_raw(
                    project_id,
                    DesignRawCallCmd {
                        tool,
                        arguments,
                        file_path: opt_str(args, "file_path").map(str::to_string),
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!(report))
        }
        other => Err(format!("outil design MCP inconnu : '{other}'")),
    }
}

fn req_i64(args: &Value, key: &str) -> Result<i64, String> {
    args.get(key)
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("argument entier requis manquant : '{key}'"))
}

fn opt_str_vec(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

pub fn tools_catalog() -> Value {
    let mut base = json!([
        {
            "name": "list_projects",
            "description": "Liste les projets configurés dans cette instance Trimtab.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "get_task_context",
            "description": "Retourne le paquet JSON Just-In-Time (règles actives du pack, portes suivantes, attentes bloquantes, contexte code/vault filtré selon profil et domaines).",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "task_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "task_id": { "type": "string" },
                    "include_code": { "type": "boolean", "description": "Forcer l'inclusion (true) ou l'exclusion (false) des symboles code (auto par défaut selon profil/domaines)." },
                    "include_vault": { "type": "boolean", "description": "Forcer l'inclusion (true) ou l'exclusion (false) des extraits vault (true par défaut)." }
                }
            }
        },
        {
            "name": "list_tasks",
            "description": "Liste les tâches d'un projet en mode résumé compact par défaut (sans description, avec open_waits_count). Passer detail='full' ou include_description=true pour les descriptions complètes.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "state": { "type": "string" },
                    "limit": { "type": "integer" },
                    "detail": { "type": "string", "enum": ["summary", "full"] },
                    "include_description": { "type": "boolean" }
                }
            }
        },
        {
            "name": "create_task",
            "description": "Crée une tâche dans l'état initial triage.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "title"],
                "properties": {
                    "project_id": { "type": "string" },
                    "title": { "type": "string" },
                    "description": { "type": "string" },
                    "profile": { "type": "string", "description": "Profil de rigueur (ex. leger, standard, critique, doc, pilotage, ou profil personnalisé déclaré dans protocols.yaml)." },
                    "domains": { "type": "array", "items": { "type": "string" } },
                    "session_id": { "type": "string", "description": "Identifiant de session propriétaire optionnel (sinon en-tête X-Trimtab-Session)." }
                }
            }
        },
        {
            "name": "claim_task",
            "description": "Revendique une tâche pour une session agent avec verrou optimiste. Utiliser takeover=true + takeover_reason pour reprendre proprement et avec audit une tâche détenue par une session morte.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "task_id", "expected_version"],
                "properties": {
                    "project_id": { "type": "string" },
                    "task_id": { "type": "string" },
                    "expected_version": { "type": "integer" },
                    "session_id": { "type": "string", "description": "Identifiant de session (optionnel si l'en-tête X-Trimtab-Session est défini)." },
                    "takeover": { "type": "boolean", "description": "Autorise la reprise auditée d'une tâche détenue par une autre session (exige takeover_reason)." },
                    "takeover_reason": { "type": "string", "description": "Motif de la reprise (obligatoire si takeover=true)." }
                }
            }
        },
        {
            "name": "release_task",
            "description": "Libère la propriété owner_session d'une tâche détenue par la session appelante.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "task_id", "expected_version"],
                "properties": {
                    "project_id": { "type": "string" },
                    "task_id": { "type": "string" },
                    "expected_version": { "type": "integer" },
                    "session_id": { "type": "string", "description": "Session propriétaire de la tâche (optionnel si X-Trimtab-Session correspond)." }
                }
            }
        },
        {
            "name": "cancel_task",
            "description": "Annule proprement une tâche ou la marque comme doublon (état terminal 'annulee') sans exiger de portes techniques. Un motif est obligatoire ; un agent reste bloqué si une attente bloquante humaine est ouverte (D010).",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "task_id", "expected_version", "reason"],
                "properties": {
                    "project_id": { "type": "string" },
                    "task_id": { "type": "string" },
                    "expected_version": { "type": "integer" },
                    "close_reason": { "type": "string", "enum": ["cancelled", "duplicate", "obsolete"] },
                    "reason": { "type": "string" },
                    "duplicate_of": { "type": "string", "description": "ID de la tâche canonique si close_reason='duplicate'." },
                    "session_id": { "type": "string" }
                }
            }
        },
        {
            "name": "amend_task",
            "description": "Amende une tâche active (tous champs soumis au même contrôle d'ownership et verrou optimiste).",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "task_id", "expected_version"],
                "properties": {
                    "project_id": { "type": "string" },
                    "task_id": { "type": "string" },
                    "expected_version": { "type": "integer" },
                    "title": { "type": "string" },
                    "description_append": { "type": "string" },
                    "domains": { "type": "array", "items": { "type": "string" } },
                    "git_branch": { "type": "string" },
                    "base_commit": { "type": "string" },
                    "next_action": { "type": "string" },
                    "session_id": { "type": "string", "description": "Session propriétaire de la tâche (optionnel si X-Trimtab-Session correspond)." }
                }
            }
        },
        {
            "name": "push_urgent_task",
            "description": "Suspend la tâche parent avec instantané de reprise et crée une tâche urgente liée.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "parent_task_id", "parent_expected_version", "urgent_title"],
                "properties": {
                    "project_id": { "type": "string" },
                    "parent_task_id": { "type": "string" },
                    "parent_expected_version": { "type": "integer" },
                    "urgent_title": { "type": "string" },
                    "urgent_profile": { "type": "string" },
                    "session_id": { "type": "string", "description": "Session propriétaire de la tâche parent (optionnel si X-Trimtab-Session correspond)." }
                }
            }
        },
        {
            "name": "record_evidence",
            "description": "Enregistre une preuve vérifiée sur une porte du protocole.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "task_id", "gate_id", "kind", "status"],
                "properties": {
                    "project_id": { "type": "string" },
                    "task_id": { "type": "string" },
                    "gate_id": { "type": "string" },
                    "kind": { "type": "string", "enum": ["test", "ci", "diff", "probe", "manual"] },
                    "status": { "type": "string", "enum": ["passed", "failed", "pending"] },
                    "summary": { "type": "string" },
                    "session_id": { "type": "string" }
                }
            }
        },
        {
            "name": "transition_task",
            "description": "Fait évoluer l'état d'une tâche si toutes les portes et attentes sont satisfaites.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "task_id", "expected_version", "target_state"],
                "properties": {
                    "project_id": { "type": "string" },
                    "task_id": { "type": "string" },
                    "expected_version": { "type": "integer" },
                    "target_state": { "type": "string" },
                    "next_action": { "type": "string" },
                    "session_id": { "type": "string", "description": "Session propriétaire de la tâche (optionnel si X-Trimtab-Session correspond)." }
                }
            }
        },
        {
            "name": "open_wait",
            "description": "Ouvre une attente utilisateur bloquante ou informative (seul un humain peut résoudre une attente bloquante).",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "kind", "prompt"],
                "properties": {
                    "project_id": { "type": "string" },
                    "task_id": { "type": "string" },
                    "kind": { "type": "string", "enum": ["validation", "secret", "revue_visuelle", "choix"] },
                    "blocking": { "type": "boolean" },
                    "prompt": { "type": "string" },
                    "session_id": { "type": "string" }
                }
            }
        },
        {
            "name": "reject_wait",
            "description": "Refuse une attente utilisateur (statut 'rejected') avec motif. Rôle human strictement requis si blocking=true (D010).",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "wait_id", "reason"],
                "properties": {
                    "project_id": { "type": "string" },
                    "wait_id": { "type": "string" },
                    "reason": { "type": "string" }
                }
            }
        },
        {
            "name": "list_open_waits",
            "description": "Liste les attentes utilisateur d'un projet (ouvertes par défaut ; passer status='rejected'|'resolved'|'cancelled'|'all' pour l'historique).",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "task_id": { "type": "string" },
                    "status": { "type": "string", "enum": ["open", "resolved", "rejected", "cancelled", "all"] }
                }
            }
        },
        {
            "name": "capture_inbox",
            "description": "Capture rapidement une demande annexe dans l'Inbox sans dériver de la tâche active.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "title"],
                "properties": {
                    "project_id": { "type": "string" },
                    "title": { "type": "string" },
                    "body": { "type": "string" }
                }
            }
        },
        {
            "name": "list_inbox",
            "description": "Liste les éléments de l'Inbox d'un projet.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" }
                }
            }
        }
    ]);
    for extra in [
        knowledge_tools_catalog(),
        design_tools_catalog(),
        exec_tools_catalog(),
        report_tools_catalog(),
    ] {
        if let (Value::Array(base_arr), Value::Array(extra_arr)) = (&mut base, extra) {
            base_arr.extend(extra_arr);
        }
    }
    base
}

fn knowledge_tools_catalog() -> Value {
    json!([
        {
            "name": "graph_reindex",
            "description": "Lance en tâche de fond la ré-indexation du graphe AST (et des vecteurs) d'un dépôt déclaré dans repos.yaml (`repo_id`) ou de tous les dépôts activés (`all: true`). Répond tout de suite avec un job_id ; suivre avec graph_reindex_status.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "repo_id": { "type": "string" },
                    "all": { "type": "boolean" },
                    "clone_url": { "type": "string" },
                    "branch": { "type": "string" },
                    "auth_token_env": { "type": "string" },
                    "force": { "type": "boolean", "description": "Contourne le contrôle HEAD (git ls-remote) pour forcer un recalcul complet." }
                }
            }
        },
        {
            "name": "graph_reindex_status",
            "description": "Avancement d'un job de réindexation : statut, phase et fichiers traités par dépôt, durée, temps restant estimé, erreurs (`detailed: true` ajoute les rapports).",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["job_id"],
                "properties": {
                    "job_id": { "type": "string" },
                    "detailed": { "type": "boolean" }
                }
            }
        },
        {
            "name": "graph_reindex_cancel",
            "description": "Demande l'annulation d'un job de réindexation actif (auteur du job ou administrateur) ; effective au prochain lot.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["job_id"],
                "properties": {
                    "job_id": { "type": "string" }
                }
            }
        },
        {
            "name": "graph_search",
            "description": "Recherche des symboles dans le graphe de code managé par Trimtab (filtrable par repo_id, language et path_prefix).",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "query"],
                "properties": {
                    "project_id": { "type": "string" },
                    "query": { "type": "string" },
                    "repo_id": { "type": "string" },
                    "language": { "type": "string" },
                    "path_prefix": { "type": "string" },
                    "limit": { "type": "integer" }
                }
            }
        },
        {
            "name": "graph_semantic_search",
            "description": "Recherche sémantique vectorielle (Qdrant) sur les symboles du graphe de code avec filtres repo_id/language/path_prefix et repli SQLite si embeddings off.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "query"],
                "properties": {
                    "project_id": { "type": "string" },
                    "query": { "type": "string" },
                    "repo_id": { "type": "string" },
                    "language": { "type": "string" },
                    "path_prefix": { "type": "string" },
                    "limit": { "type": "integer" }
                }
            }
        },
        {
            "name": "graph_symbol",
            "description": "Retourne la définition exacte d'un symbole dans le graphe de code.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "name"],
                "properties": {
                    "project_id": { "type": "string" },
                    "name": { "type": "string" },
                    "repo_id": { "type": "string" }
                }
            }
        },
        {
            "name": "graph_callers",
            "description": "Liste les appelants et tests liés à un symbole.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "symbol"],
                "properties": {
                    "project_id": { "type": "string" },
                    "symbol": { "type": "string" }
                }
            }
        },
        {
            "name": "graph_callees",
            "description": "Liste les symboles appelés par un symbole donné.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "symbol"],
                "properties": {
                    "project_id": { "type": "string" },
                    "symbol": { "type": "string" }
                }
            }
        },
        {
            "name": "graph_impact",
            "description": "Analyse d'impact multi-sauts sur un fichier ou symbole (dépendants et tests à relancer).",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "target"],
                "properties": {
                    "project_id": { "type": "string" },
                    "target": { "type": "string" },
                    "depth": { "type": "integer" }
                }
            }
        },
        {
            "name": "graph_blast_radius",
            "description": "Onde d'impact bidirectionnelle (appelants amont, dépendances aval, tests touchés et résumé par dépôt, incluant les ponts inter-dépôts).",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "symbol_id": { "type": "integer", "description": "Identifiant SQLite exact du symbole racine." },
                    "target": { "type": "string", "description": "Nom ou nom qualifié du symbole racine (si symbol_id est omis)." },
                    "depth": { "type": "integer", "description": "Profondeur de propagation (1 à 4, défaut 2)." },
                    "limit": { "type": "integer", "description": "Plafond de nœuds par direction (défaut 100)." }
                }
            }
        },
        {
            "name": "graph_semantic_drift",
            "description": "Radar de dérive Code <-> Documentation Obsidian : jumeaux sémantiques, îlots de code non documentés, notes orphelines et références backticks périmées.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" }
                }
            }
        },
        {
            "name": "graph_bridges",
            "description": "Liste les ponts inter-dépôts persistés et contrats partagés entre dépôts du projet.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "repo_id": { "type": "string", "description": "Filtrer les ponts impliquant ce dépôt." },
                    "limit": { "type": "integer", "description": "Plafond d'arêtes cross-repo retournées (défaut 120)." }
                }
            }
        },
        {
            "name": "knowledge_timeline",
            "description": "Reconstitue la chronologie complète et vérifiable d'un sujet (décisions actives et supplantées du vault, tâches, preuves, symboles liés) avec citations de lignes exactes et empreinte SHA-256.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "query"],
                "properties": {
                    "project_id": { "type": "string" },
                    "query": { "type": "string", "description": "Sujet, identifiant de décision, pièce ou composant à reconstituer." },
                    "limit": { "type": "integer", "description": "Nombre maximal d'étapes chronologiques (défaut 20)." }
                }
            }
        },
        {
            "name": "memory_search",
            "description": "Recherche hybride RRF (SQLite FTS5/BM25 + Qdrant cosinus + pondération d'autorité) sur les vaults Obsidian et le graphe de code, avec filtres structurés Niveau 6.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "query"],
                "properties": {
                    "project_id": { "type": "string" },
                    "query": { "type": "string" },
                    "limit": { "type": "integer" },
                    "repo_id": { "type": "string", "description": "Filtre les symboles code par dépôt." },
                    "vault_id": { "type": "string", "description": "Filtre les notes par identifiant de vault." },
                    "vault_role": { "type": "string", "description": "Filtre les notes par rôle de vault (ex. docs, decisions)." },
                    "language": { "type": "string", "description": "Filtre les symboles code par langage (ex. rust, typescript)." },
                    "path_prefix": { "type": "string", "description": "Filtre notes et code par préfixe de chemin relatif." },
                    "doc_type": { "type": "string", "description": "Filtre les notes par type frontmatter (ex. decisions, architecture, etude)." },
                    "include_superseded": { "type": "boolean", "description": "Inclut les notes marquées superseded/archived (false par défaut)." }
                }
            }
        },
        {
            "name": "vault_list",
            "description": "Liste les vaults Obsidian déclarés (locaux ou Git natifs) d'un projet et l'arborescence de leurs notes Markdown (filtrable par vault_id et prefix).",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "vault_id": { "type": "string" },
                    "prefix": { "type": "string" },
                    "limit": { "type": "integer" },
                    "refresh": { "type": "boolean", "description": "Vérifie le HEAD distant d'un vault Git natif (clone éphémère uniquement si le commit a changé)." }
                }
            }
        },
        {
            "name": "vault_read",
            "description": "Lit en toute sécurité une note Markdown d'un vault Obsidian déclaré (local ou Git natif, anti-path-traversal).",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "path"],
                "properties": {
                    "project_id": { "type": "string" },
                    "vault_id": { "type": "string" },
                    "path": { "type": "string" },
                    "max_bytes": { "type": "integer" },
                    "refresh": { "type": "boolean", "description": "Vérifie le HEAD distant d'un vault Git natif avant lecture." }
                }
            }
        },
        {
            "name": "advisor_review",
            "description": "Sollicite le conseiller cognitif en lecture seule (advisory_only: true, aucun droit de bypass).",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "task_id": { "type": "string" },
                    "mode": { "type": "string", "enum": ["review", "resume_brief", "contradictions", "triage_inbox", "jit_tests"] }
                }
            }
        },
        {
            "name": "resources_list",
            "description": "Liste le catalogue de ressources techniques approuvées ou suivies d'un projet (resources.yaml).",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "category": { "type": "string" },
                    "status": { "type": "string", "enum": ["radar", "evaluation", "adopte", "archive"] },
                    "tag": { "type": "string" },
                    "limit": { "type": "integer" }
                }
            }
        },
        {
            "name": "resources_search",
            "description": "Recherche dans le catalogue de ressources approuvées d'un projet (état de l'art, tags, pourquoi).",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "query"],
                "properties": {
                    "project_id": { "type": "string" },
                    "query": { "type": "string" },
                    "category": { "type": "string" },
                    "status": { "type": "string", "enum": ["radar", "evaluation", "adopte", "archive"] },
                    "tag": { "type": "string" },
                    "limit": { "type": "integer" }
                }
            }
        },
        {
            "name": "radar_list",
            "description": "Liste les fiches de veille technologique Tech Radar (advisory_only: true).",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "status": { "type": "string", "enum": ["new", "promoted_resource", "promoted_task", "dismissed"] },
                    "limit": { "type": "integer" }
                }
            }
        },
        {
            "name": "radar_scan",
            "description": "Déclenche un scan Tech Radar (releases suivies + découverte émergente, advisory_only: true, rôle human requis).",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "queries": { "type": "array", "items": { "type": "string" } },
                    "min_stars": { "type": "integer" },
                    "max_stars": { "type": "integer" },
                    "dry_run": { "type": "boolean" }
                }
            }
        }
    ])
}

/// Refuse un outil dont le module n'est pas couvert par la licence (feature flag `module.*`).
fn require_module(state: &AppState, flag: &str) -> Result<(), String> {
    state
        .licensing
        .require_module(flag)
        .map_err(|e| e.to_string())
}

async fn execute_report_tool(
    state: &AppState,
    actor: &ActorContext,
    name: &str,
    args: &Value,
) -> Result<Value, String> {
    match name {
        "report_trimtab_issue" => {
            let draft: crate::reporting::ReportDraft = serde_json::from_value(args.clone())
                .map_err(|e| format!("arguments invalides : {e}"))?;
            let outcome = state
                .reporting
                .submit_and_publish(actor, draft)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!(outcome))
        }
        "confirm_trimtab_report" => {
            let report_id = req_str(args, "report_id")?;
            let url = req_str(args, "url")?;
            let report = state
                .reporting
                .confirm_published(actor, report_id, url)
                .map_err(|e| e.to_string())?;
            Ok(json!(report))
        }
        "resolve_trimtab_report" => {
            let report_id = req_str(args, "report_id")?;
            let target = match opt_str(args, "status")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                None => crate::reporting::ReportStatus::Resolved,
                Some(raw) => {
                    crate::reporting::ReportStatus::from_resolution_slug(raw).ok_or_else(|| {
                        format!(
                            "statut de clôture inconnu : '{raw}' (attendu : resolved ou archived)"
                        )
                    })?
                }
            };
            let note = opt_str(args, "note");
            let report = state
                .reporting
                .resolve_or_archive(actor, report_id, target, note)
                .map_err(|e| e.to_string())?;
            Ok(json!(report))
        }
        "list_trimtab_reports" => {
            if let Some(report_id) = opt_str(args, "report_id") {
                let detail = state
                    .reporting
                    .detail(actor, report_id)
                    .map_err(|e| e.to_string())?;
                return Ok(json!(detail));
            }
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(20);
            let reports = state
                .reporting
                .list(actor, limit)
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "bug_reporting_active": state.reporting.is_active(crate::reporting::ReportKind::Bug),
                "security_reporting_active": state.reporting.is_active(crate::reporting::ReportKind::Security),
                "publication_mode": state.reporting.publication_mode(),
                "reports": reports
            }))
        }
        other => Err(format!("outil MCP de rapport inconnu : '{other}'")),
    }
}

fn report_tools_catalog() -> Value {
    json!([
        {
            "name": "report_trimtab_issue",
            "description": "Signale un bug (kind=bug) ou une faille de sécurité (kind=security) dans Trimtab LUI-MÊME, jamais dans le projet suivi. Trimtab audite (secrets, adresses IP, hôtes, e-mails et comptes masqués), vérifie (reproduction, version en service, anti-doublon, quota) et documente le rapport. La réponse porte soit publish (écris publish.input_json dans publish.input_file, lance publish.gh_command, puis confirm_trimtab_report), soit auto_published=true si l'instance a publié avec le jeton GitHub de l'utilisateur. Un bug va en issue publique ; une faille, ou un bug dont le texte évoque une faille, va en GitHub Security Advisory PRIVÉ. Obligatoire en édition personnelle.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["kind", "title", "component", "steps_to_reproduce", "actual"],
                "properties": {
                    "kind": { "type": "string", "enum": ["bug", "security"] },
                    "title": { "type": "string", "description": "Titre factuel sur une ligne (8 à 120 caractères)." },
                    "component": { "type": "string", "description": "Ex. mcp, api, ui, codegraph, forge, exec, design, storage, oidc." },
                    "severity": { "type": "string", "enum": ["low", "medium", "high", "critical"] },
                    "summary": { "type": "string" },
                    "steps_to_reproduce": { "type": "string" },
                    "expected": { "type": "string" },
                    "actual": { "type": "string" },
                    "evidence": { "type": "string", "description": "Traces ou sorties (les secrets sont masqués automatiquement)." },
                    "environment": { "type": "string" },
                    "trimtab_version": { "type": "string", "description": "Version lue sur /healthz ; doit être la version en service." },
                    "project_id": { "type": "string" },
                    "task_id": { "type": "string" },
                    "confirmed_not_security": { "type": "boolean", "description": "true seulement si tu certifies qu'un bug dont le texte évoque une faille n'en est pas une ; sinon il est requalifié en signalement privé." }
                }
            }
        },
        {
            "name": "confirm_trimtab_report",
            "description": "Enregistre l'URL GitHub d'un rapport vérifié que tu viens de publier (issue du dépôt Trimtab pour un bug, advisory privé GHSA pour une faille ; toute autre URL est refusée). Réservé à l'auteur du rapport et aux administrateurs.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["report_id", "url"],
                "properties": {
                    "report_id": { "type": "string" },
                    "url": { "type": "string" }
                }
            }
        },
        {
            "name": "list_trimtab_reports",
            "description": "Liste les rapports automatiques sur Trimtab (statut, empreinte, URL publiée) et indique si le rapport est actif sur l'instance. Avec report_id, renvoie le rapport complet et ses instructions de publication s'il reste à publier. Le contenu d'un signalement de sécurité est réservé à son auteur et aux administrateurs.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer" },
                    "report_id": { "type": "string", "description": "Ex. trimtab-R-0001." }
                }
            }
        },
        {
            "name": "resolve_trimtab_report",
            "description": "Clôt (status=resolved) ou archive (status=archived) un rapport automatique R-XXXX résolu ou obsolète. Strictement réservé aux administrateurs de l'instance.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["report_id"],
                "properties": {
                    "report_id": { "type": "string", "description": "Ex. trimtab-R-0003." },
                    "status": { "type": "string", "enum": ["resolved", "archived"], "description": "Statut cible (défaut : resolved)." },
                    "note": { "type": "string", "description": "Note de clôture optionnelle (ex. version corrective, lien PR/issue ; bornée et purgée de tout secret)." }
                }
            }
        }
    ])
}

async fn execute_exec_tool(
    state: &AppState,
    actor: &ActorContext,
    name: &str,
    args: &Value,
) -> Result<Value, String> {
    match name {
        "exec_run" => {
            let eff = effective_actor(actor, args);
            let project_id = req_str(args, "project_id")?.to_string();
            let task_id = req_str(args, "task_id")?.to_string();
            let target_id = req_str(args, "target_id")?.to_string();
            let command = req_str(args, "command")?.to_string();
            let reason = req_str(args, "reason")?.to_string();
            let cwd = opt_str(args, "cwd").map(str::to_string);
            let become_root = args.get("become").and_then(Value::as_bool).unwrap_or(false);
            let timeout_secs = args.get("timeout_secs").and_then(Value::as_u64);

            let outcome = state
                .exec
                .run_command(
                    &eff,
                    ExecRunCmd {
                        project_id: project_id.clone(),
                        task_id,
                        target_id,
                        command,
                        cwd,
                        become_root,
                        reason,
                        timeout_secs,
                    },
                )
                .await
                .map_err(|e| e.to_string())?;

            match outcome {
                ExecRunOutcome::Executed(run) => {
                    state.emit_event(
                        project_id,
                        "exec",
                        "exec.finished",
                        Some(&run.id),
                        &eff.actor,
                    );
                    let mut val = json!(run);
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("run_id".to_string(), json!(run.id));
                    }
                    Ok(val)
                }
                ExecRunOutcome::PendingApproval(run) => {
                    state.emit_event(
                        project_id.clone(),
                        "exec",
                        "exec.pending",
                        Some(&run.id),
                        &eff.actor,
                    );
                    if let Some(ref wid) = run.wait_id {
                        state.emit_event(project_id, "wait", "wait_opened", Some(wid), &eff.actor);
                    }
                    Ok(json!({
                        "status": "pending_approval",
                        "run_id": run.id,
                        "id": run.id,
                        "wait_id": run.wait_id,
                        "target_id": run.target_id,
                        "classification": run.classification,
                        "become": run.become_root,
                        "command_sha256": run.command_sha256,
                        "expires_at": run.expires_at,
                        "message": "Approbation humaine explicite requise avant toute exécution."
                    }))
                }
            }
        }
        "exec_status" => {
            let project_id = req_str(args, "project_id")?;
            let run_id = req_str(args, "run_id")?;
            let run = state
                .exec
                .get_run(project_id, run_id)
                .map_err(|e| e.to_string())?;
            let mut val = json!(run);
            if let Some(obj) = val.as_object_mut() {
                obj.insert("run_id".to_string(), json!(run.id));
            }
            Ok(val)
        }
        "exec_list" => {
            let project_id = req_str(args, "project_id")?;
            let task_id = opt_str(args, "task_id").map(str::to_string);
            let status = match opt_str(args, "status") {
                Some(raw) => Some(
                    ExecRunStatus::from_str_slug(raw)
                        .ok_or_else(|| format!("statut exec inconnu : '{raw}'"))?,
                ),
                None => None,
            };
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(50);
            let runs = state
                .exec
                .list_runs(
                    project_id,
                    ExecListFilter {
                        task_id,
                        status,
                        limit,
                    },
                )
                .map_err(|e| e.to_string())?;
            Ok(json!({ "runs": runs }))
        }
        other => Err(format!("outil MCP exec inconnu : '{other}'")),
    }
}

fn exec_tools_catalog() -> Value {
    json!([
        {
            "name": "exec_run",
            "description": "Exécute une commande sur une cible distante déclarée dans exec.yaml (Zero Trust). Exécution directe uniquement pour la classe read_only (liée à une task_id active détenue par la session). Toute mutation (write) ou élévation become (sudo) crée une demande pending_approval et ouvre une user_wait bloquante exigeant une validation humaine explicite.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "task_id", "target_id", "command", "reason"],
                "properties": {
                    "project_id": { "type": "string" },
                    "task_id": { "type": "string" },
                    "target_id": { "type": "string" },
                    "command": { "type": "string" },
                    "cwd": { "type": "string" },
                    "become": { "type": "boolean", "description": "Demande d'élévation sudo (exige allow_become: true sur la cible et approbation humaine explicite)." },
                    "reason": { "type": "string", "description": "Motif opérationnel affiché à l'opérateur humain et journalisé." },
                    "timeout_secs": { "type": "integer" },
                    "session_id": { "type": "string" }
                }
            }
        },
        {
            "name": "exec_status",
            "description": "Retourne l'état courant et les sorties stdout/stderr redactées d'une exécution distante par run_id.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "run_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "run_id": { "type": "string" }
                }
            }
        },
        {
            "name": "exec_list",
            "description": "Liste de façon bornée l'historique audité des exécutions distantes d'un projet.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "task_id": { "type": "string" },
                    "status": {
                        "type": "string",
                        "enum": ["pending_approval", "approved", "running", "succeeded", "failed", "rejected", "expired", "denied"]
                    },
                    "limit": { "type": "integer" }
                }
            }
        }
    ])
}

fn design_tools_catalog() -> Value {
    json!([
        {
            "name": "design_status",
            "description": "État du studio de design local-first OpenPencil (disabled/unreachable/live/headless), version, endpoint/binaire et nombre de .op détectés.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" }
                }
            }
        },
        {
            "name": "design_list_files",
            "description": "Liste de façon bornée les fichiers .op (et optionnellement .fig) dans les workspace_roots confinées du projet.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "prefix": { "type": "string" },
                    "include_fig": { "type": "boolean" },
                    "limit": { "type": "integer" }
                }
            }
        },
        {
            "name": "design_inspect",
            "description": "Inspecte pages, arbre de nœuds et variables/tokens d'un fichier .op confiné ou du canvas OpenPencil live.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "file_path": { "type": "string" },
                    "page_id": { "type": "string" },
                    "node_ids": { "type": "array", "items": { "type": "string" } },
                    "depth": { "type": "integer" },
                    "include_variables": { "type": "boolean" }
                }
            }
        },
        {
            "name": "design_screenshot",
            "description": "Génère un rendu visuel OpenPencil (PNG/JPEG/WebP/PDF) d'une page ou d'un nœud, avec enregistrement automatique optionnel via record_evidence si task_id est fourni.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "file_path": { "type": "string" },
                    "node_id": { "type": "string", "description": "Identifiant de nœud à capturer (défaut : premier nœud de premier niveau de la page active)." },
                    "format": { "type": "string", "enum": ["png", "jpeg", "webp", "pdf"] },
                    "scale": { "type": "number" },
                    "output_path": { "type": "string" },
                    "task_id": { "type": "string" },
                    "gate_id": { "type": "string" },
                    "session_id": { "type": "string" }
                }
            }
        },
        {
            "name": "design_apply",
            "description": "Applique un lot transactionnel batch_design (operations DSL, script JS ou nodes_json) sur un .op ou le canvas live (bloqué si read_only=true).",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "file_path": { "type": "string" },
                    "page_id": { "type": "string" },
                    "operations": { "type": "string" },
                    "script": { "type": "string" },
                    "nodes_json": { "type": "string" },
                    "finalize": { "type": "boolean" },
                    "root_ids": { "type": "array", "items": { "type": "string" } },
                    "task_id": { "type": "string" },
                    "gate_id": { "type": "string" },
                    "session_id": { "type": "string" }
                }
            }
        },
        {
            "name": "design_lint",
            "description": "Exécute le linter design OpenPencil (lint_document) sur le document ou un nœud ciblé.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "file_path": { "type": "string" },
                    "node_id": { "type": "string" }
                }
            }
        },
        {
            "name": "design_export_code",
            "description": "Exporte un écran/composant vers la stack cible via codegen_export (react-tailwind, react, vue, svelte, html, flutter, swiftui, compose, react-native, css-variables).",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id"],
                "properties": {
                    "project_id": { "type": "string" },
                    "file_path": { "type": "string" },
                    "framework": { "type": "string", "enum": ["react-tailwind", "react", "vue", "svelte", "html", "flutter", "swiftui", "compose", "react-native", "css-variables"] },
                    "node_ids": { "type": "array", "items": { "type": "string" } },
                    "page_id": { "type": "string" },
                    "output_dir": { "type": "string" },
                    "task_id": { "type": "string" },
                    "gate_id": { "type": "string" },
                    "session_id": { "type": "string" }
                }
            }
        },
        {
            "name": "design_import_figma",
            "description": "Convertit un fichier .fig local confiné vers un .op Git-friendly via `op import:figma` (bloqué si read_only=true).",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "fig_path"],
                "properties": {
                    "project_id": { "type": "string" },
                    "fig_path": { "type": "string" },
                    "output_path": { "type": "string" },
                    "task_id": { "type": "string" },
                    "gate_id": { "type": "string" },
                    "session_id": { "type": "string" }
                }
            }
        },
        {
            "name": "design_call_raw",
            "description": "Échappatoire contrôlée vers un outil op-mcp spécifique (gardée par allowlist/denylist et mode read_only).",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["project_id", "tool"],
                "properties": {
                    "project_id": { "type": "string" },
                    "tool": { "type": "string" },
                    "arguments": { "type": "object" },
                    "file_path": { "type": "string" }
                }
            }
        }
    ])
}

#[cfg(test)]
mod tests {
    use super::tools_catalog;
    use std::collections::HashSet;

    #[test]
    fn every_mcp_tool_declares_all_four_boolean_annotations_consistently() {
        let catalog = tools_catalog();
        let tools = catalog.as_array().expect("catalogue MCP en tableau JSON");
        assert!(!tools.is_empty(), "le catalogue MCP ne doit pas être vide");

        let mut seen = HashSet::with_capacity(tools.len());
        for tool in tools {
            let name = tool
                .get("name")
                .and_then(|v| v.as_str())
                .expect("chaque outil MCP doit déclarer un nom");
            assert!(seen.insert(name), "outil MCP en doublon : '{name}'");

            let annotations = tool
                .get("annotations")
                .and_then(|v| v.as_object())
                .unwrap_or_else(|| panic!("outil MCP '{name}' sans objet 'annotations'"));

            assert_eq!(
                annotations.len(),
                4,
                "outil MCP '{name}' doit déclarer exactement les 4 hints standards"
            );

            let read_only = annotations
                .get("readOnlyHint")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| panic!("outil '{name}' : readOnlyHint manquant ou non booléen"));
            let destructive = annotations
                .get("destructiveHint")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| {
                    panic!("outil '{name}' : destructiveHint manquant ou non booléen")
                });
            let idempotent = annotations
                .get("idempotentHint")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| {
                    panic!("outil '{name}' : idempotentHint manquant ou non booléen")
                });
            let _open_world = annotations
                .get("openWorldHint")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| {
                    panic!("outil '{name}' : openWorldHint manquant ou non booléen")
                });

            if read_only {
                assert!(
                    !destructive,
                    "outil '{name}' : readOnlyHint=true est incompatible avec destructiveHint=true"
                );
                assert!(
                    idempotent,
                    "outil '{name}' : readOnlyHint=true doit déclarer idempotentHint=true"
                );
            }
        }
    }
}
