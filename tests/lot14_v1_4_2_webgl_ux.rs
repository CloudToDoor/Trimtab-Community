use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::tempdir;
use tower::ServiceExt;

use trimtab::api::{router, AppState};
use trimtab::config::AppConfig;
use trimtab::pack::PackRegistry;
use trimtab::security::OidcConfig;
use trimtab::storage::Database;

fn setup_app(dir: &Path) -> Result<Router, Box<dyn std::error::Error>> {
    let db_path = dir.join("trimtab.db");
    let data_packs_dir = dir.join("packs");
    let packs_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs");

    let db = Database::open(&db_path)?;
    let packs = Arc::new(PackRegistry::load_merged(
        &packs_dir,
        Some(&data_packs_dir),
    )?);
    db.sync_projects(&packs)?;

    let config = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7420),
        db_path,
        packs_dir,
        work_dir: dir.join("work"),
        qdrant_url: "http://127.0.0.1:6333".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let state = AppState::new(config, db, packs)?;
    Ok(router(state))
}

async fn get_text(
    app: &Router,
    uri: &str,
) -> Result<(StatusCode, String), Box<dyn std::error::Error>> {
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Body::empty())?;
    let resp = app.clone().oneshot(req).await?;
    let status = resp.status();
    let bytes = resp.into_body().collect().await?.to_bytes();
    let text = String::from_utf8(bytes.to_vec())?;
    Ok((status, text))
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Result<(StatusCode, Value), Box<dyn std::error::Error>> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = match body {
        Some(v) => builder
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))?,
        None => builder.body(Body::empty())?,
    };
    let resp = app.clone().oneshot(req).await?;
    let status = resp.status();
    let bytes = resp.into_body().collect().await?.to_bytes();
    let parsed = serde_json::from_slice(&bytes)?;
    Ok((status, parsed))
}

#[tokio::test]
async fn v142_ui_assets_expose_webgl_clip_focus_edges_and_guided_human_gates(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let app = setup_app(dir.path())?;

    let (st_idx, html) = get_text(&app, "/").await?;
    assert_eq!(st_idx, StatusCode::OK);
    assert!(html.contains("/assets/tokens.css"));
    assert!(html.contains("/assets/components.css"));
    assert!(html.contains("/assets/app.js"));

    let (st_tok, tokens_css) = get_text(&app, "/assets/tokens.css").await?;
    assert_eq!(st_tok, StatusCode::OK);
    assert!(tokens_css.contains("@layer"));
    assert!(tokens_css.contains("--z-sticky"));
    assert!(tokens_css.contains("oklch("));

    let (st_cmp, comp_css) = get_text(&app, "/assets/components.css").await?;
    assert_eq!(st_cmp, StatusCode::OK);
    assert!(comp_css.contains("stage-track"));
    assert!(comp_css.contains("gate-row"));
    assert!(comp_css.contains("blocker-box"));
    assert!(comp_css.contains("corner-shape: squircle"));
    assert!(comp_css.contains("@container"));
    assert!(comp_css.contains("pointer: coarse"));
    assert!(comp_css.contains("44px"));
    assert!(comp_css.contains("-webkit-text-security: disc"));

    let (st_app, app_js) = get_text(&app, "/assets/app.js").await?;
    assert_eq!(st_app, StatusCode::OK);
    assert!(app_js.contains("renderTaskTrajectoryHtml"));
    assert!(app_js.contains("data-quick-validate-gate"));
    assert!(app_js.contains("btnValidateAndTransition"));
    assert!(app_js.contains("FilterableCombobox"));
    assert!(app_js.contains("showModal"));

    let (st_re, re_js) = get_text(&app, "/assets/render-engine.js").await?;
    assert_eq!(st_re, StatusCode::OK);
    assert!(re_js.contains("u_edgeAlphaScale"));
    assert!(re_js.contains("setFocusEdges"));
    assert!(re_js.contains("updateNodeVisuals"));
    assert!(re_js.contains("clipZ"));
    assert!(!re_js.contains("max(22.0, z2"));

    let (st_ge, ge_js) = get_text(&app, "/assets/graph-explorer.js").await?;
    assert_eq!(st_ge, StatusCode::OK);
    assert!(ge_js.contains("rebuildFocusEdgeGpuBuffer"));
    assert!(ge_js.contains("updateFocusGpuBuffers"));
    assert!(ge_js.contains("refreshGroupCentroids"));
    assert!(ge_js.contains("computeClusterWaypoints3d"));

    let (st_mv, mv_js) = get_text(&app, "/assets/math-viz.js").await?;
    assert_eq!(st_mv, StatusCode::OK);
    assert!(mv_js.contains("computeClusterWaypoints3d"));
    assert!(mv_js.contains("forcePlace"));

    let (st_vm, vm_js) = get_text(&app, "/assets/vector-map.js").await?;
    assert_eq!(st_vm, StatusCode::OK);
    assert!(vm_js.contains("baseEdgeAlphaScale"));

    // UI autonome : aucune ressource chargée depuis un CDN tiers (fonctionne hors ligne).
    let all_ui =
        format!("{html}\n{tokens_css}\n{comp_css}\n{app_js}\n{re_js}\n{ge_js}\n{mv_js}\n{vm_js}")
            .to_ascii_lowercase();
    assert!(!all_ui.contains("cdn.jsdelivr.net"));
    assert!(!all_ui.contains("unpkg.com"));

    // V1.5.1 : Top Layer natif (<dialog> + [popover]), switches, champ secret anti-Bitwarden, tri aria-sort, combobox
    assert!(html.contains("<dialog class=\"tt-dialog inspector-sheet\""));
    assert!(html.contains("<dialog class=\"tt-dialog spotlight-dialog\""));
    assert!(html.contains("<dialog class=\"tt-dialog modal-dialog\""));
    assert!(html.contains("popover=\"auto\""));
    assert!(html.contains("role=\"switch\""));
    assert!(html.contains("data-bwignore=\"true\""));
    assert!(html.contains("aria-sort=\"descending\""));
    assert!(html.contains("data-combobox="));
    assert!(html.contains("taskViewToggle"));
    assert!(html.contains("taskProfilePills"));
    assert!(html.contains("wizPresetCards"));

    // V1.5.2 : Responsive fluide (ultrawide -> mobile), sidebar backdrop & résolution profil OIDC
    assert!(html.contains("id=\"sidebarBackdrop\""));
    assert!(html.contains("search-pill-input"));
    assert!(html.contains("oidc-user-badge"));
    assert!(html.contains(concat!("?v=", env!("CARGO_PKG_VERSION"))));
    assert!(tokens_css.contains("--content-max"));
    assert!(tokens_css.contains("--z-sidebar-backdrop"));
    assert!(comp_css.contains("100dvh"));
    assert!(comp_css.contains("#view-tasks.view, #view-graph.view"));
    assert!(comp_css.contains(".task-owner-chip"));
    assert!(comp_css.contains(".sidebar-backdrop"));
    assert!(app_js.contains("resolveOidcIdentity"));
    assert!(app_js.contains("isOpaqueIdentifier"));
    assert!(app_js.contains("TextDecoder"));

    Ok(())
}

#[tokio::test]
async fn v142_critique_task_human_one_click_validation_and_closure_flow(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let app = setup_app(dir.path())?;

    let agent_hdrs = [
        ("x-trimtab-actor", "agent-code"),
        ("x-trimtab-role", "agent"),
        ("x-trimtab-session", "agent-session-1"),
    ];
    let human_hdrs = [
        ("x-trimtab-actor", "thibaut"),
        ("x-trimtab-role", "human"),
        ("x-trimtab-session", "ui-thibaut"),
    ];

    // 1. Un agent crée une tâche critique et la passe en `plan`
    let (st, created) = send_json(
        &app,
        Method::POST,
        "/v1/projects/default/tasks",
        &agent_hdrs,
        Some(json!({
            "title": "Migration critique base",
            "profile": "critique"
        })),
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);
    let task_id = created["id"]
        .as_str()
        .ok_or("task id manquant")?
        .to_string();

    let (st, t_plan) = send_json(
        &app,
        Method::POST,
        &format!("/v1/projects/default/tasks/{task_id}/transition"),
        &agent_hdrs,
        Some(json!({ "expected_version": 1, "target_state": "plan" })),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(t_plan["state"], "plan");

    // 2. L'agent enregistre `plan_valide` mais ne peut pas auto-valider `validation_humaine_plan`
    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("/v1/projects/default/tasks/{task_id}/evidences"),
        &agent_hdrs,
        Some(json!({
            "gate_id": "plan_valide",
            "kind": "manual",
            "status": "passed",
            "summary": "Plan détaillé",
            "source": "mcp"
        })),
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("/v1/projects/default/tasks/{task_id}/evidences"),
        &agent_hdrs,
        Some(json!({
            "gate_id": "validation_humaine_plan",
            "kind": "manual",
            "status": "passed",
            "summary": "Tentative agent",
            "source": "ui"
        })),
    )
    .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. L'humain valide en 1 clic `validation_humaine_plan` et fait passer en `execution` malgré owner_session agent
    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("/v1/projects/default/tasks/{task_id}/evidences"),
        &human_hdrs,
        Some(json!({
            "gate_id": "validation_humaine_plan",
            "kind": "manual",
            "status": "passed",
            "summary": "Validation humaine 1-clic depuis l'UI Trimtab par thibaut",
            "source": "ui"
        })),
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let (st, t_exec) = send_json(
        &app,
        Method::POST,
        &format!("/v1/projects/default/tasks/{task_id}/transition"),
        &human_hdrs,
        Some(json!({ "expected_version": 2, "target_state": "execution" })),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(t_exec["state"], "execution");

    // 4. Preuves techniques + passage en `verification`
    for gate in ["tests_unitaires", "lint_zero_warning"] {
        let (st, _) = send_json(
            &app,
            Method::POST,
            &format!("/v1/projects/default/tasks/{task_id}/evidences"),
            &agent_hdrs,
            Some(json!({
                "gate_id": gate,
                "kind": "test",
                "status": "passed",
                "summary": "Vert",
                "source": "mcp"
            })),
        )
        .await?;
        assert_eq!(st, StatusCode::CREATED);
    }

    let (st, t_verif) = send_json(
        &app,
        Method::POST,
        &format!("/v1/projects/default/tasks/{task_id}/transition"),
        &agent_hdrs,
        Some(json!({ "expected_version": 3, "target_state": "verification" })),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(t_verif["state"], "verification");

    // 5. CI verte + validation humaine 1-clic de clôture + transition vers `clos`
    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("/v1/projects/default/tasks/{task_id}/evidences"),
        &agent_hdrs,
        Some(json!({
            "gate_id": "ci_locale_verte",
            "kind": "ci",
            "status": "passed",
            "summary": "CI verte",
            "source": "mcp"
        })),
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("/v1/projects/default/tasks/{task_id}/evidences"),
        &human_hdrs,
        Some(json!({
            "gate_id": "validation_humaine_cloture",
            "kind": "manual",
            "status": "passed",
            "summary": "Validation humaine 1-clic depuis l'UI Trimtab par thibaut",
            "source": "ui"
        })),
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let (st, t_clos) = send_json(
        &app,
        Method::POST,
        &format!("/v1/projects/default/tasks/{task_id}/transition"),
        &human_hdrs,
        Some(json!({ "expected_version": 4, "target_state": "clos" })),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(t_clos["state"], "clos");

    Ok(())
}
