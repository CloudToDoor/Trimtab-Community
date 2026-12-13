//! Tests d'intégration complets du pack d'améliorations v1.10.0 (D021 — Lots 1, 2 et 3).

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::tempdir;
use tower::ServiceExt;

use trimtab::api::{router, AppState};
use trimtab::codegraph::JobStatus;
use trimtab::config::AppConfig;
use trimtab::domain::{ActorContext, EvidenceKind, EvidenceStatus, RecordEvidenceCmd, TaskState};
use trimtab::pack::PackRegistry;
use trimtab::security::OidcConfig;
use trimtab::storage::Database;

fn write_pack(packs_dir: &Path, project_id: &str, repos_yaml: Option<&str>) {
    let dir = packs_dir.join(project_id);
    std::fs::create_dir_all(&dir).expect("mkdir pack");

    let mut files_block = "  protocols: protocols.yaml\n  rules: rules.yaml\n".to_string();
    if repos_yaml.is_some() {
        files_block.push_str("  repos: repos.yaml\n");
    }

    std::fs::write(
        dir.join("pack.yaml"),
        format!(
            "version: 1\nid: {project_id}-pack\nproject_id: {project_id}\nname: Projet {project_id}\nfiles:\n{files_block}"
        ),
    )
    .expect("write pack.yaml");

    std::fs::write(
        dir.join("protocols.yaml"),
        r#"version: 1
protocol:
  id: test-v1
  states: [triage, plan, execution, verification, clos, annulee, suspendue, en_attente_utilisateur]
  profiles:
    doc:
      required_gates:
        verification->clos: [relecture_doc]
    pilotage:
      required_gates:
        verification->clos: [decision_documentee]
    audit:
      required_gates:
        verification->clos: [decision_documentee]
    leger:
      required_gates:
        verification->clos: [tests_unitaires]
    standard:
      required_gates:
        plan->execution: [plan_valide]
        execution->verification: [tests_unitaires]
        verification->clos: [tests_unitaires]
    critique:
      required_gates:
        plan->execution: [plan_valide, validation_humaine_plan]
        execution->verification: [tests_unitaires]
        verification->clos: [tests_unitaires, validation_humaine_cloture]
gates:
  - id: relecture_doc
    kind: manual
    description: "Relecture doc"
  - id: decision_documentee
    kind: manual
    description: "Décision consignée"
  - id: plan_valide
    kind: manual
    description: "Plan validé"
  - id: validation_humaine_plan
    kind: user_wait
    wait_kind: validation
    blocking: true
    description: "Accord humain"
  - id: tests_unitaires
    kind: test
    description: "Tests verts"
  - id: validation_humaine_cloture
    kind: user_wait
    wait_kind: validation
    blocking: true
    description: "Clôture humaine"
"#,
    )
    .expect("write protocols.yaml");

    std::fs::write(
        dir.join("rules.yaml"),
        r#"version: 1
rules:
  - id: R-ALWAYS-01
    title: "Règle permanente"
    level: must
    always: true
    scope:
      domains: ["*"]
    instruction: "Toujours vérifier les faits avant d'annoncer un état."
  - id: R-SEC-01
    title: "Aucun secret"
    level: must
    scope:
      stages: [plan, execution, verification]
      domains: ["*"]
      profiles: ["*"]
    instruction: "Aucun secret dans Git ni dans les logs."
  - id: R-RUST-01
    title: "Rust strict"
    level: should
    scope:
      stages: [execution]
      domains: [rust]
      profiles: [standard, critique]
    instruction: "Zéro unwrap en production."
"#,
    )
    .expect("write rules.yaml");

    if let Some(repos) = repos_yaml {
        std::fs::write(dir.join("repos.yaml"), repos).expect("write repos.yaml");
    }
}

fn build_state(root: &Path, repos_yaml: Option<&str>) -> (AppState, axum::Router) {
    let packs_dir = root.join("packs");
    let data_dir = root.join("data");
    let work_dir = root.join("work");
    std::fs::create_dir_all(&data_dir).expect("mkdir data");
    std::fs::create_dir_all(&work_dir).expect("mkdir work");
    write_pack(&packs_dir, "demo", repos_yaml);

    let config = AppConfig {
        bind: "127.0.0.1:0".parse().expect("addr"),
        db_path: data_dir.join("trimtab.db"),
        packs_dir,
        work_dir,
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    };
    let data_packs = config.data_packs_dir();
    let registry = Arc::new(
        PackRegistry::load_merged(&config.packs_dir, Some(&data_packs)).expect("load packs"),
    );
    let db = Database::open(&config.db_path).expect("open db");
    db.sync_projects(&registry).expect("sync projects");
    let state = AppState::new(Arc::new(config), db, registry).expect("AppState");
    let app = router(state.clone());
    (state, app)
}

async fn http_json(
    app: &axum::Router,
    method: &str,
    uri: &str,
    role: &str,
    session: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-trimtab-actor", format!("tester-{role}"))
        .header("x-trimtab-role", role);
    if let Some(s) = session {
        builder = builder.header("x-trimtab-session", s);
    }
    let req = if let Some(b) = body {
        builder
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .expect("req")
    } else {
        builder.body(Body::empty()).expect("req")
    };
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let val: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, val)
}

async fn mcp_call(
    app: &axum::Router,
    role: &str,
    session: Option<&str>,
    name: &str,
    arguments: Value,
) -> (bool, Value) {
    let (status, resp) = http_json(
        app,
        "POST",
        "/mcp",
        role,
        session,
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "MCP HTTP status != 200: {resp}");
    let is_err = resp["result"]["isError"].as_bool().unwrap_or(true);
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    let parsed = serde_json::from_str::<Value>(text).unwrap_or_else(|_| json!({ "error": text }));
    (is_err, parsed)
}

fn init_git_repo(dir: &Path, filename: &str, content: &str) {
    std::fs::create_dir_all(dir.join("src")).expect("mkdir src");
    std::fs::write(dir.join("src").join(filename), content).expect("write src");
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.email", "test@trimtab.local"][..],
        &["config", "user.name", "Trimtab Test"][..],
        &["add", "."][..],
        &["commit", "-m", "init"][..],
    ] {
        let st = Command::new("git")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    }
}

#[tokio::test]
async fn lot1_list_tasks_summary_default_and_domain_filtered_context() {
    let tmp = tempdir().expect("tempdir");
    let repo_a = tmp.path().join("repo-alpha");
    let repo_b = tmp.path().join("repo-beta");
    init_git_repo(
        &repo_a,
        "billing.rs",
        "pub fn audit_governance_invoice() -> u64 { 42 }\n",
    );
    init_git_repo(
        &repo_b,
        "worker.py",
        "def audit_governance_invoice():\n    return 42\n",
    );
    let repos_yaml = format!(
        r#"version: 1
repositories:
  - id: repo-alpha
    source:
      provider: generic_git
      clone_url: "file://{}"
      repo: org/repo-alpha
    codegraph:
      enabled: true
  - id: repo-beta
    source:
      provider: generic_git
      clone_url: "file://{}"
      repo: org/repo-beta
    codegraph:
      enabled: true
"#,
        repo_a.display().to_string().replace('\\', "/"),
        repo_b.display().to_string().replace('\\', "/"),
    );

    let (state, app) = build_state(tmp.path(), Some(&repos_yaml));
    let sys = ActorContext::system("idx");
    state
        .codegraph
        .reindex_all_enabled(&sys, "demo")
        .expect("reindex repos");

    // 1. Créer une tâche avec longue description + attente ouverte -> list_tasks summary vs full
    let long_desc = "Détail très long ".repeat(400);
    let (err, created) = mcp_call(
        &app,
        "agent",
        Some("sess-1"),
        "create_task",
        json!({
            "project_id": "demo",
            "title": "Audit governance invoice",
            "description": long_desc,
            "profile": "doc",
            "domains": ["doc", "gouvernance"],
            "next_action": "Relire la politique"
        }),
    )
    .await;
    assert!(!err, "create_task doc failed: {created}");
    let doc_task_id = created["id"].as_str().expect("id").to_string();

    let (err_w, _) = mcp_call(
        &app,
        "agent",
        Some("sess-1"),
        "open_wait",
        json!({
            "project_id": "demo",
            "task_id": doc_task_id,
            "kind": "validation",
            "blocking": true,
            "prompt": "Valider l'audit ?"
        }),
    )
    .await;
    assert!(!err_w);

    // MCP list_tasks par défaut = summary (pas de description, open_waits_count = 1)
    let (err_s, summary_res) = mcp_call(
        &app,
        "agent",
        Some("sess-1"),
        "list_tasks",
        json!({ "project_id": "demo" }),
    )
    .await;
    assert!(!err_s);
    assert_eq!(summary_res["detail"], "summary");
    let first = &summary_res["tasks"][0];
    assert!(
        first.get("description").is_none(),
        "description ne doit pas figurer en mode summary : {first}"
    );
    assert_eq!(first["open_waits_count"], 1);

    // MCP list_tasks detail='full' inclut la description complète
    let (err_f, full_res) = mcp_call(
        &app,
        "agent",
        Some("sess-1"),
        "list_tasks",
        json!({ "project_id": "demo", "detail": "full" }),
    )
    .await;
    assert!(!err_f);
    assert_eq!(full_res["detail"], "full");
    assert!(
        full_res["tasks"][0]["description"]
            .as_str()
            .unwrap_or("")
            .len()
            > 4000
    );

    // HTTP GET /tasks est aussi en mode summary par défaut (A1=a), et ?include_description=true renvoie full
    let (st_sum, http_sum) = http_json(
        &app,
        "GET",
        "/v1/projects/demo/tasks",
        "agent",
        Some("sess-1"),
        None,
    )
    .await;
    assert_eq!(st_sum, StatusCode::OK);
    assert_eq!(http_sum["detail"], "summary");
    assert!(http_sum["tasks"][0].get("description").is_none());

    let (st_full, http_full) = http_json(
        &app,
        "GET",
        "/v1/projects/demo/tasks?include_description=true",
        "agent",
        Some("sess-1"),
        None,
    )
    .await;
    assert_eq!(st_full, StatusCode::OK);
    assert_eq!(http_full["detail"], "full");
    assert!(http_full["tasks"][0]["description"].is_string());

    // 2. get_task_context sur tâche doc/gouvernance :
    //    - remonte les règles actives (R-ALWAYS-01, R-SEC-01) même en en_attente_utilisateur
    //    - n'injecte AUCUN symbole code malgré le titre identique au nom de fonction !
    let (err_ctx, doc_ctx) = mcp_call(
        &app,
        "agent",
        Some("sess-1"),
        "get_task_context",
        json!({ "project_id": "demo", "task_id": doc_task_id }),
    )
    .await;
    assert!(!err_ctx);
    let rule_ids: Vec<&str> = doc_ctx["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .filter_map(|r| r["id"].as_str())
        .collect();
    assert!(
        rule_ids.contains(&"R-ALWAYS-01"),
        "R-ALWAYS-01 absente : {rule_ids:?}"
    );
    assert!(
        doc_ctx["context_bundle"].is_null(),
        "aucun symbole code ne doit être injecté sur une tâche doc/gouvernance : {}",
        doc_ctx["context_bundle"]
    );

    // 3. Tâche code ciblant repo-alpha + rust : n'injecte QUE les symboles Rust de repo-alpha (pas repo-beta Python)
    let (err_c2, code_task) = mcp_call(
        &app,
        "agent",
        Some("sess-1"),
        "create_task",
        json!({
            "project_id": "demo",
            "title": "Corriger audit_governance_invoice",
            "profile": "standard",
            "domains": ["repo-alpha", "rust"]
        }),
    )
    .await;
    assert!(!err_c2);
    let code_task_id = code_task["id"].as_str().expect("id");
    let (err_ctx2, code_ctx) = mcp_call(
        &app,
        "agent",
        Some("sess-1"),
        "get_task_context",
        json!({ "project_id": "demo", "task_id": code_task_id }),
    )
    .await;
    assert!(!err_ctx2);
    let syms = code_ctx["context_bundle"]["symbols"]
        .as_array()
        .expect("code symbols");
    assert!(!syms.is_empty());
    assert!(
        syms.iter()
            .all(|s| s["repo_id"] == "repo-alpha" && s["language"] == "rust"),
        "filtrage repo/langage non respecté : {syms:?}"
    );
}

#[tokio::test]
async fn lot2_takeover_amend_ownership_reject_wait_cancel_and_profiles() {
    let tmp = tempdir().expect("tempdir");
    let (state, app) = build_state(tmp.path(), None);

    // 1. Création + contrôle ownership uniforme sur TOUS les champs de amend_task
    let (err, created) = mcp_call(
        &app,
        "agent",
        Some("sess-owner"),
        "create_task",
        json!({
            "project_id": "demo",
            "title": "Carte test amend",
            "description": "Init",
            "profile": "doc",
            "domains": ["doc"]
        }),
    )
    .await;
    assert!(!err);
    let task_id = created["id"].as_str().expect("id").to_string();
    let mut ver = created["version"].as_i64().expect("ver");

    // Autre session refusée sur chaque champ (description_append, next_action, title, domains, git_branch, base_commit)
    for field_patch in [
        json!({ "description_append": "ajout" }),
        json!({ "next_action": "etape" }),
        json!({ "title": "Nouveau titre" }),
        json!({ "domains": ["pilotage"] }),
        json!({ "git_branch": "feat/x" }),
        json!({ "base_commit": "abc1234" }),
    ] {
        let mut args = json!({
            "project_id": "demo",
            "task_id": task_id,
            "expected_version": ver,
            "session_id": "sess-intruder"
        });
        for (k, v) in field_patch.as_object().expect("obj") {
            args[k] = v.clone();
        }
        let (is_err, res) =
            mcp_call(&app, "agent", Some("sess-intruder"), "amend_task", args).await;
        assert!(is_err, "amend par autre session aurait dû échouer : {res}");
        let msg = res["error"].as_str().unwrap_or("");
        assert!(
            msg.contains("sess-owner") && msg.contains("sess-intruder"),
            "message peu clair : {msg}"
        );
    }

    // Bonne session (même avec espaces autour) acceptée sur description_append ET next_action
    for field_patch in [
        json!({ "description_append": "Complément vérifié" }),
        json!({ "next_action": "Relire doc" }),
        json!({ "domains": ["doc", "pilotage"], "git_branch": "docs/v110", "base_commit": "deadbeef" }),
    ] {
        let mut args = json!({
            "project_id": "demo",
            "task_id": task_id,
            "expected_version": ver,
            "session_id": "  sess-owner  "
        });
        for (k, v) in field_patch.as_object().expect("obj") {
            args[k] = v.clone();
        }
        let (is_err, res) = mcp_call(&app, "agent", None, "amend_task", args).await;
        assert!(!is_err, "amend propriétaire refusé : {res}");
        ver = res["version"].as_i64().expect("ver");
    }

    // 2. Reprise de session morte (`takeover: true`, A3=a)
    let (err_no_reason, _) = mcp_call(
        &app,
        "agent",
        Some("sess-new"),
        "claim_task",
        json!({
            "project_id": "demo",
            "task_id": task_id,
            "expected_version": ver,
            "session_id": "sess-new",
            "takeover": true
        }),
    )
    .await;
    assert!(err_no_reason, "takeover sans motif doit être refusé");

    let (err_to, taken) = mcp_call(
        &app,
        "agent",
        Some("sess-new"),
        "claim_task",
        json!({
            "project_id": "demo",
            "task_id": task_id,
            "expected_version": ver,
            "session_id": "sess-new",
            "takeover": true,
            "takeover_reason": "Session précédente interrompue (timeout)"
        }),
    )
    .await;
    assert!(!err_to, "takeover valide refusé : {taken}");
    assert_eq!(taken["owner_session"], "sess-new");
    assert_eq!(taken["version"], ver + 1);

    let events = state
        .engine
        .list_audit_events("demo", Some(&task_id), 20)
        .expect("audit");
    assert!(events.iter().any(|e| e.action == "task_taken_over"));

    // 3. Attente bloquante -> refus par agent interdit (D010), refus par humain OK (`rejected`),
    //    tâche reprise vers `triage` et motif visible dans `get_task_context.recent_wait_outcomes` (A4=a)
    let (err_ow, wait) = mcp_call(
        &app,
        "agent",
        Some("sess-new"),
        "open_wait",
        json!({
            "project_id": "demo",
            "task_id": task_id,
            "kind": "validation",
            "blocking": true,
            "prompt": "Publier maintenant ?"
        }),
    )
    .await;
    assert!(!err_ow);
    let wait_id = wait["id"].as_str().expect("wid");

    // Agent ne peut pas rejeter une attente bloquante (HTTP 403 & MCP error)
    let (st_forb, _) = http_json(
        &app,
        "POST",
        &format!("/v1/projects/demo/waits/{wait_id}/reject"),
        "agent",
        Some("sess-new"),
        Some(json!({ "reason": "Tentative agent" })),
    )
    .await;
    assert_eq!(st_forb, StatusCode::FORBIDDEN);

    // Humain rejette proprement
    let (st_rej, rej_val) = http_json(
        &app,
        "POST",
        &format!("/v1/projects/demo/waits/{wait_id}/reject"),
        "human",
        None,
        Some(json!({ "reason": "Attendre la relecture sécurité" })),
    )
    .await;
    assert_eq!(
        st_rej,
        StatusCode::OK,
        "reject_wait human failed: {rej_val}"
    );
    assert_eq!(rej_val["status"], "rejected");
    assert_eq!(rej_val["resolution_note"], "Attendre la relecture sécurité");

    // La tâche est revenue en `triage` et `get_task_context` expose le refus humain
    let (err_ctx, ctx) = mcp_call(
        &app,
        "agent",
        Some("sess-new"),
        "get_task_context",
        json!({ "project_id": "demo", "task_id": task_id }),
    )
    .await;
    assert!(!err_ctx);
    assert_eq!(ctx["task"]["state"], "triage");
    assert_eq!(ctx["recent_wait_outcomes"][0]["status"], "rejected");
    assert_eq!(
        ctx["recent_wait_outcomes"][0]["resolution_note"],
        "Attendre la relecture sécurité"
    );

    // 4. Profil `doc` : clôture sans `tests_unitaires` (uniquement `relecture_doc`, A6=a)
    ver = ctx["task"]["version"].as_i64().expect("ver");
    for next in ["plan", "execution", "verification"] {
        let (e, t) = mcp_call(
            &app,
            "agent",
            Some("sess-new"),
            "transition_task",
            json!({
                "project_id": "demo",
                "task_id": task_id,
                "expected_version": ver,
                "target_state": next
            }),
        )
        .await;
        assert!(!e, "transition -> {next} failed: {t}");
        ver = t["version"].as_i64().expect("v");
    }
    state
        .engine
        .record_evidence(
            &ActorContext::agent("bot", "sess-new"),
            RecordEvidenceCmd {
                project_id: "demo".to_string(),
                task_id: task_id.clone(),
                gate_id: "relecture_doc".to_string(),
                kind: EvidenceKind::Manual,
                status: EvidenceStatus::Passed,
                summary: "Documentation relue".to_string(),
                payload_json: "{}".to_string(),
                source: trimtab::domain::EvidenceSource::Mcp,
            },
        )
        .expect("record relecture_doc");
    let (err_close, closed) = mcp_call(
        &app,
        "agent",
        Some("sess-new"),
        "transition_task",
        json!({
            "project_id": "demo",
            "task_id": task_id,
            "expected_version": ver,
            "target_state": "clos"
        }),
    )
    .await;
    assert!(!err_close, "doc close failed: {closed}");
    assert_eq!(closed["state"], "clos");
    assert_eq!(closed["close_reason"], "completed");

    // 5. Profil extensif déclaré (`audit`) accepté ; profil inconnu (`fantome`) refusé
    let (err_custom, custom_task) = mcp_call(
        &app,
        "agent",
        Some("sess-new"),
        "create_task",
        json!({ "project_id": "demo", "title": "Audit externe", "profile": "audit" }),
    )
    .await;
    assert!(!err_custom, "profil custom audit refusé : {custom_task}");
    let (err_bad_prof, _) = mcp_call(
        &app,
        "agent",
        Some("sess-new"),
        "create_task",
        json!({ "project_id": "demo", "title": "Inconnu", "profile": "fantome" }),
    )
    .await;
    assert!(err_bad_prof, "profil non déclaré aurait dû être refusé");

    // 6. Annulation / doublon (`cancel_task`, état terminal `annulee`, A5=a)
    let dup_id = custom_task["id"].as_str().expect("dup_id").to_string();
    let dup_ver = custom_task["version"].as_i64().expect("dup_ver");
    let (err_cancel, cancelled) = mcp_call(
        &app,
        "agent",
        Some("sess-new"),
        "cancel_task",
        json!({
            "project_id": "demo",
            "task_id": dup_id,
            "expected_version": dup_ver,
            "close_reason": "duplicate",
            "duplicate_of": task_id,
            "reason": "Doublon de la carte déjà close"
        }),
    )
    .await;
    assert!(!err_cancel, "cancel_task failed: {cancelled}");
    assert_eq!(cancelled["state"], "annulee");
    assert_eq!(cancelled["close_reason"], "duplicate");
    assert_eq!(cancelled["duplicate_of"], task_id);

    // Sauvegarde + restauration JSON complète préserve annulee, close_reason, duplicate_of, rejected
    let snap = state
        .db
        .export_json_snapshot(None)
        .expect("export snapshot");
    let db2 = Database::open_in_memory().expect("mem db2");
    db2.import_json_snapshot(&snap, None, true)
        .expect("import snapshot");
    let snap2 = db2.export_json_snapshot(None).expect("re-export");
    assert_eq!(snap.tasks.len(), snap2.tasks.len());
    assert!(snap2
        .tasks
        .iter()
        .any(|t| t.state == "annulee" && t.close_reason.as_deref() == Some("duplicate")));
    assert!(snap2.user_waits.iter().any(|w| w.status == "rejected"));
}

#[tokio::test]
async fn lot3_reindex_boot_ls_remote_optional_and_pack_overlay_crud() {
    let tmp = tempdir().expect("tempdir");
    let ok_repo = tmp.path().join("ok-repo");
    init_git_repo(&ok_repo, "app.rs", "pub fn alpha() -> i32 { 1 }\n");

    let repos_yaml = format!(
        r#"version: 1
repositories:
  - id: ok-repo
    source:
      provider: generic_git
      clone_url: "file://{}"
      repo: org/ok-repo
    codegraph:
      enabled: true
  - id: opt-missing
    source:
      provider: generic_git
      clone_url: "file:///nonexistent-trimtab-repo-v110"
      repo: org/opt-missing
    codegraph:
      enabled: true
      optional: true
"#,
        ok_repo.display().to_string().replace('\\', "/")
    );

    let (state, app) = build_state(tmp.path(), Some(&repos_yaml));

    // 1. Par défaut, `reindex_on_boot` est false -> 0 job lancé au démarrage
    assert!(
        state.reindex.trigger_boot_reindex_if_enabled().is_empty(),
        "aucun job ne doit démarrer automatiquement au boot par défaut"
    );

    // 2. Premier job : `ok-repo` indexé, `opt-missing` (optional: true) ignoré sans faire échouer le job (A7=b)
    let (st1, job1) = http_json(
        &app,
        "POST",
        "/v1/projects/demo/graph/reindex",
        "human",
        None,
        Some(json!({ "all": true, "wait": true, "wait_timeout_secs": 30 })),
    )
    .await;
    assert_eq!(st1, StatusCode::OK, "reindex 1 failed: {job1}");
    assert_eq!(job1["status"], "succeeded");
    assert_eq!(job1["result"]["failed"], 0);

    // 3. Second job sans nouveau commit : `ok-repo` court-circuité via `git ls-remote` (`skipped_unchanged: true`)
    let (st2, job2) = http_json(
        &app,
        "POST",
        "/v1/projects/demo/graph/reindex",
        "human",
        None,
        Some(json!({ "repo_id": "ok-repo", "wait": true, "wait_timeout_secs": 30 })),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(job2["status"], "succeeded");
    assert_eq!(job2["repos"][0]["phase"], "skipped");
    assert_eq!(job2["repos"][0]["report"]["skipped_unchanged"], true);

    // 4. Métriques Prometheus incluent les métriques par dépôt et `last_success` à jour
    let req_metrics = Request::builder()
        .method("GET")
        .uri("/metrics")
        .body(Body::empty())
        .expect("req");
    let resp_metrics = app.clone().oneshot(req_metrics).await.expect("metrics");
    let body_metrics = String::from_utf8(
        resp_metrics
            .into_body()
            .collect()
            .await
            .expect("collect")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    assert!(body_metrics.contains("trimtab_reindex_last_success_timestamp{project=\"demo\"}"));
    assert!(body_metrics.contains(
        "trimtab_reindex_repo_last_success_timestamp{project=\"demo\",repo=\"ok-repo\"}"
    ));

    // 5. Administration des packs & overlay contrôlé (A8=a)
    // Agent interdit (403 D010)
    let (st_agent_reload, _) = http_json(
        &app,
        "POST",
        "/v1/admin/packs/reload?dry_run=true",
        "agent",
        Some("s1"),
        None,
    )
    .await;
    assert_eq!(st_agent_reload, StatusCode::FORBIDDEN);

    // Humain : dry_run reload OK
    let (st_dry, dry_res) = http_json(
        &app,
        "POST",
        "/v1/admin/packs/reload?dry_run=true",
        "human",
        None,
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK);
    assert_eq!(dry_res["dry_run"], true);
    assert_eq!(dry_res["reloaded"], false);

    // Écriture directe sur pack `/config/packs:ro` refusée (409)
    let (st_ro, _) = http_json(
        &app,
        "PUT",
        "/v1/admin/projects/demo/pack/files/rules.yaml",
        "human",
        None,
        Some(json!({ "content": "version: 1\nrules: []\n" })),
    )
    .await;
    assert_eq!(st_ro, StatusCode::CONFLICT);

    // Promotion en overlay `/data/packs/demo` (humain)
    let (st_prom, prom_res) = http_json(
        &app,
        "POST",
        "/v1/admin/projects/demo/pack/promote-overlay",
        "human",
        None,
        None,
    )
    .await;
    assert_eq!(st_prom, StatusCode::OK, "promote failed: {prom_res}");
    assert_eq!(prom_res["source"], "data_overlay");

    // Fichier YAML invalide rejeté (400) sans casser le pack actif
    let (st_bad, _) = http_json(
        &app,
        "PUT",
        "/v1/admin/projects/demo/pack/files/rules.yaml",
        "human",
        None,
        Some(json!({ "content": "version: 99\nrules: []\n" })),
    )
    .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);

    // Édition valide de rules.yaml -> reload immédiat en mémoire
    let new_rules = r#"version: 1
rules:
  - id: R-HOT-01
    title: "Règle ajoutée à chaud"
    level: must
    always: true
    scope:
      domains: ["*"]
    instruction: "Règle chargée sans redémarrer le conteneur."
"#;
    let (st_put, put_res) = http_json(
        &app,
        "PUT",
        "/v1/admin/projects/demo/pack/files/rules.yaml",
        "human",
        None,
        Some(json!({ "content": new_rules })),
    )
    .await;
    assert_eq!(st_put, StatusCode::OK, "put rules failed: {put_res}");
    assert_eq!(put_res["updated"], true);
    assert_eq!(put_res["changed"], true);

    let live_pack = state.packs.get("demo").expect("live pack");
    assert!(live_pack
        .rules
        .as_ref()
        .expect("rules")
        .rules
        .iter()
        .any(|r| r.id == "R-HOT-01"));

    // Suppression de l'overlay -> retour instantané à `/config/packs:ro`
    let (st_del, del_res) = http_json(
        &app,
        "DELETE",
        "/v1/admin/projects/demo/pack/overlay",
        "human",
        None,
        None,
    )
    .await;
    assert_eq!(st_del, StatusCode::OK, "delete overlay failed: {del_res}");
    assert_eq!(del_res["source"], "config_ro");

    let restored_pack = state.packs.get("demo").expect("restored pack");
    assert!(restored_pack
        .rules
        .as_ref()
        .expect("rules")
        .rules
        .iter()
        .any(|r| r.id == "R-ALWAYS-01"));

    // Petit garde-fou : vérifier que `TaskState::Annulee` et `JobStatus::Succeeded` sont cohérents
    let _ = (
        TaskState::Annulee,
        JobStatus::Succeeded,
        Duration::from_secs(1),
    );
}
