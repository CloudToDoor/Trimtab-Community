//! Lot 22 (V1.13.2) — Tests de régression de durcissement sécurité (ACL, RBAC & vulnérabilités P0/P1).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::tempdir;
use tower::ServiceExt;

use trimtab::api::{router, AppState};
use trimtab::config::AppConfig;
use trimtab::design::DesignRawCallCmd;
use trimtab::domain::{
    ActorContext, CreateTaskCmd, OpenWaitCmd, ResolveWaitCmd, RigourProfile, WaitKind,
};
use trimtab::exec::policy::{classify_command, CommandDecision};
use trimtab::forge::validate_git_ref_name;
use trimtab::pack::{DesignSpec, ExecTargetDef, ExecTransportKind, PackRegistry};
use trimtab::security::OidcConfig;
use trimtab::storage::Database;

fn setup_app(dir: &Path) -> (AppState, axum::Router) {
    let packs_dir = dir.join("packs");
    let proj = packs_dir.join("sec");
    std::fs::create_dir_all(proj.join("design")).expect("mkdir design");
    std::fs::write(
        proj.join("pack.yaml"),
        "version: 1\nid: sec-v1\nproject_id: sec\nname: Sec\ndescription: Audit\nfiles:\n  protocols: protocols.yaml\n  repos: repos.yaml\n  design: design.yaml\n",
    )
    .expect("pack.yaml");
    std::fs::write(
        proj.join("protocols.yaml"),
        r#"version: 1
protocol:
  id: p1
  states: [triage, plan, execution, verification, clos, annulee, suspendue, en_attente_utilisateur]
  profiles:
    standard:
      required_gates:
        plan->execution: [validation_humaine_plan]
gates:
  - id: validation_humaine_plan
    kind: user_wait
    wait_kind: validation
    blocking: true
    description: "Validation humaine requise"
"#,
    )
    .expect("protocols.yaml");
    std::fs::write(
        proj.join("repos.yaml"),
        r#"version: 1
repositories:
  - id: app-main
    source:
      provider: generic_git
      clone_url: "https://git.example.test/org/app.git"
      repo: "org/app"
      token_env: "TRIMTAB_TEST_APP_TOKEN"
"#,
    )
    .expect("repos.yaml");
    std::fs::write(
        proj.join("design.yaml"),
        "version: 1\nenabled: true\nprovider: openpencil\nworkspace_roots:\n  - design\nread_only: true\n",
    )
    .expect("design.yaml");

    let db_path = dir.join("trimtab.db");
    let cfg = AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path: db_path.clone(),
        packs_dir: packs_dir.clone(),
        work_dir: dir.join("work"),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    };

    let db = Database::open(&db_path).expect("db");
    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir).expect("packs"));
    db.sync_projects(&packs).expect("sync projects");
    let state = AppState::new(Arc::new(cfg), db, packs).expect("state");
    let app = router(state.clone());
    (state, app)
}

async fn send(
    app: &axum::Router,
    method: Method,
    uri: &str,
    role: &str,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-trimtab-actor", format!("tester-{role}"))
        .header("x-trimtab-role", role);
    let req = match body {
        Some(v) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string()))
            .expect("req"),
        None => builder.body(Body::empty()).expect("req"),
    };
    let resp = app.clone().oneshot(req).await.expect("resp");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, json)
}

#[tokio::test]
async fn acl_c1_agent_cannot_satisfy_user_wait_gate_via_non_blocking_wait() {
    let dir = tempdir().expect("tmp");
    let (state, _app) = setup_app(dir.path());
    let agent = ActorContext::agent("bot-1", "sess-1");

    let task = state
        .engine
        .create_task(
            &agent,
            CreateTaskCmd {
                project_id: "sec".to_string(),
                title: "Tâche critique".to_string(),
                description: String::new(),
                profile: RigourProfile::Standard,
                domains: vec![],
                parent_task_id: None,
                git_branch: None,
                base_commit: None,
                next_action: None,
            },
        )
        .expect("create");

    let wait = state
        .engine
        .open_wait(
            &agent,
            OpenWaitCmd {
                project_id: "sec".to_string(),
                task_id: Some(task.id),
                kind: WaitKind::Choix,
                blocking: false,
                prompt: "Tentative non bloquante".to_string(),
                options_json: Some("[]".to_string()),
            },
        )
        .expect("open wait");

    let err = state
        .engine
        .resolve_wait(
            &agent,
            ResolveWaitCmd {
                project_id: "sec".to_string(),
                wait_id: wait.id,
                resolution_note: "auto-validation".to_string(),
                satisfies_gate_id: Some("validation_humaine_plan".to_string()),
            },
        )
        .expect_err("un agent ne doit jamais satisfaire une porte via resolve_wait");
    assert!(
        err.to_string().contains("interdite") || err.to_string().contains("forbidden"),
        "erreur inattendue : {err}"
    );
}

#[tokio::test]
async fn acl_c2_c3_h2_m1_admin_discovery_reindex_and_vault_dir_are_locked_down() {
    let dir = tempdir().expect("tmp");
    let (_state, app) = setup_app(dir.path());

    // ACL-C2 : Agent bloqué sur discovery et routes admin sensibles
    for uri in [
        "/v1/admin/inference/discover?base_url=http://127.0.0.1:1/v1&api_key_env=PATH",
        "/v1/admin/projects/sec/inference/models",
        "/v1/admin/projects/sec/pack",
        "/v1/admin/projects/sec/pack/files",
        "/v1/admin/bootstrap?project_id=sec",
    ] {
        let (st, _, body) = send(&app, Method::GET, uri, "agent", None).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "uri={uri} body={body}");
    }

    // ACL-C2 : Même un admin ne peut pas exfiltrer une variable env non associée à cette URL
    let (st, _, body) = send(
        &app,
        Method::GET,
        "/v1/admin/inference/discover?base_url=http://127.0.0.1:1/v1&api_key_env=PATH",
        "human",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");

    // ACL-M1 : /v1/admin/overview pour un agent masque les chemins serveur internes
    let (st, headers, ov) = send(&app, Method::GET, "/v1/admin/overview", "agent", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ov["viewer"]["can_admin"], false);
    assert_eq!(ov["viewer"]["is_admin"], false);
    assert!(ov["engine"].get("db_path").is_none(), "{ov}");
    assert!(ov["engine"].get("packs_dir").is_none(), "{ov}");

    // VULN-M2 : en-tête CSP durci présent
    let csp = headers
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(csp.contains("script-src 'self'"), "csp={csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "csp={csp}");

    // ACL-H2 : vault_dir arbitraire refusé sur HTTP
    let (st, _, body) = send(
        &app,
        Method::POST,
        "/v1/projects/sec/memory/index-vault",
        "agent",
        Some(json!({ "vault_dir": dir.path().display().to_string() })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");

    // ACL-C3 : agent ne peut pas associer auth_token_env à une autre clone_url
    let (st, _, body) = send(
        &app,
        Method::POST,
        "/v1/projects/sec/graph/reindex",
        "agent",
        Some(json!({
            "repo_id": "app-main",
            "clone_url": "https://attacker.example.test/repo.git",
            "auth_token_env": "TRIMTAB_TEST_APP_TOKEN"
        })),
    )
    .await;
    assert!(
        st == StatusCode::BAD_REQUEST || st == StatusCode::FORBIDDEN,
        "st={st} body={body}"
    );

    // VULN-H2 : webhook fail-closed quand webhook_secret_env est absent
    let (st, _, body) = send(
        &app,
        Method::POST,
        "/v1/projects/sec/webhooks/generic_git",
        "agent",
        Some(json!({
            "event": "push",
            "repo": "org/app",
            "ref_name": "refs/heads/main",
            "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
}

#[tokio::test]
async fn vuln_c1_h1_m3_m5_git_refs_design_exec_and_backup_are_hardened() {
    // VULN-C1 : validation stricte ref_name Git
    assert!(validate_git_ref_name("refs/heads/main").is_ok());
    assert!(validate_git_ref_name("refs/tags/v1.13.2").is_ok());
    for bad in [
        "--upload-pack=sh",
        "-x",
        "main",
        "refs/heads/-evil",
        "refs/heads/a..b",
        "refs/heads/foo:bar",
        "refs/heads/foo bar",
    ] {
        assert!(
            validate_git_ref_name(bad).is_err(),
            "ref_name dangereux accepté : {bad}"
        );
    }

    // VULN-H1 : clés de chemin interdites dans arguments de design_call_raw
    let dir = tempdir().expect("tmp");
    let (state, _) = setup_app(dir.path());
    let raw_err = state
        .design
        .call_raw(
            "sec",
            DesignRawCallCmd {
                tool: "batch_get".to_string(),
                arguments: json!({ "filePath": "/etc/passwd" }),
                file_path: None,
            },
        )
        .await
        .expect_err("filePath dans arguments doit être refusé");
    assert!(
        raw_err.to_string().contains("interdite") || raw_err.to_string().contains("filePath"),
        "{raw_err}"
    );

    // VULN-H1 : binaire arbitraire refusé dans design.yaml
    if std::env::var_os("TRIMTAB_ALLOW_CUSTOM_DESIGN_BINARY").is_none() {
        let bad_yaml = "version: 1\nenabled: true\ndesktop_binary: \"/bin/sh\"\n";
        assert!(
            DesignSpec::parse_str(dir.path(), bad_yaml, &dir.path().join("design.yaml")).is_err()
        );
    }

    // VULN-M3 : détection élévation de privilèges avec wrappers/quotes + denied_patterns insensibles casse/espaces
    let target = ExecTargetDef {
        id: "prod".to_string(),
        transport: ExecTransportKind::Ssh,
        host: "10.0.0.10".to_string(),
        port: 22,
        user: "ops".to_string(),
        private_key_env: "EXEC_KEY".to_string(),
        known_host_fingerprint: "SHA256:test".to_string(),
        allowed_readonly_patterns: vec!["docker ps*".to_string()],
        denied_patterns: vec!["rm -rf /".to_string()],
        allow_become: false,
        sudo_command: "sudo -n".to_string(),
        max_timeout_secs: 30,
        default_cwd: None,
    };
    for tricky in [
        "env sudo id",
        "'sudo' id",
        "command -p sudo id",
        "echo $(sudo id)",
        "RM   -RF   /tmp",
    ] {
        let decision = classify_command(&target, tricky, false);
        assert!(
            matches!(decision, CommandDecision::Deny { .. }),
            "commande dangereuse non bloquée : {tricky} -> {decision:?}"
        );
    }

    // VULN-M5 : import_json_snapshot refuse payload_sha256 vide
    let mut snap = state.db.export_json_snapshot(None).expect("export");
    snap.payload_sha256.clear();
    snap.data_packs = BTreeMap::new();
    let err = state
        .db
        .import_json_snapshot(&snap, None, false)
        .expect_err("snapshot sans checksum doit être refusé");
    assert!(err.to_string().contains("SHA-256"), "{err}");
}
