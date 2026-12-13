use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::tempdir;
use tower::ServiceExt;

use trimtab::api::{router, AppState};
use trimtab::config::AppConfig;
use trimtab::domain::{ActorContext, ClaimTaskCmd, CreateTaskCmd, RigourProfile};
use trimtab::exec::transport::{ExecTransport, TransportOutput, TransportRequest};
use trimtab::exec::ExecError;
use trimtab::pack::PackRegistry;
use trimtab::security::OidcConfig;
use trimtab::storage::Database;

#[derive(Debug, Clone)]
struct RecordedCall {
    target_id: String,
    command: String,
    cwd: Option<String>,
    become_root: bool,
}

#[derive(Default)]
struct MockExecTransport {
    calls: Mutex<Vec<RecordedCall>>,
    next_stdout: Mutex<String>,
    next_stderr: Mutex<String>,
    next_exit_code: Mutex<i32>,
}

impl MockExecTransport {
    fn new(stdout: &str, stderr: &str, exit_code: i32) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            next_stdout: Mutex::new(stdout.to_string()),
            next_stderr: Mutex::new(stderr.to_string()),
            next_exit_code: Mutex::new(exit_code),
        }
    }

    fn set_response(&self, stdout: &str, stderr: &str, exit_code: i32) {
        *self.next_stdout.lock().expect("lock stdout") = stdout.to_string();
        *self.next_stderr.lock().expect("lock stderr") = stderr.to_string();
        *self.next_exit_code.lock().expect("lock exit") = exit_code;
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().expect("lock calls").clone()
    }
}

impl ExecTransport for MockExecTransport {
    fn execute<'a>(
        &'a self,
        req: &'a TransportRequest,
    ) -> Pin<Box<dyn Future<Output = Result<TransportOutput, ExecError>> + Send + 'a>> {
        Box::pin(async move {
            self.calls.lock().expect("lock calls").push(RecordedCall {
                target_id: req.target.id.clone(),
                command: req.command.clone(),
                cwd: req.cwd.clone(),
                become_root: req.become_root,
            });
            let stdout = self.next_stdout.lock().expect("lock stdout").clone();
            let stderr = self.next_stderr.lock().expect("lock stderr").clone();
            let exit_code = *self.next_exit_code.lock().expect("lock exit");
            Ok(TransportOutput {
                exit_code,
                stdout,
                stderr,
                duration_ms: 42,
                timed_out: false,
            })
        })
    }

    fn kind(&self) -> &'static str {
        "mock"
    }
}

fn write_test_pack(
    packs_root: &Path,
    project_id: &str,
    exec_yaml: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = packs_root.join(project_id);
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join("pack.yaml"),
        format!(
            "version: 1\nid: {project_id}-v1\nproject_id: {project_id}\nname: \"Projet {project_id}\"\nfiles:\n  protocols: protocols.yaml\n  rules: rules.yaml\n"
        ),
    )?;
    std::fs::write(
        dir.join("protocols.yaml"),
        include_str!("../packs/default/protocols.yaml"),
    )?;
    std::fs::write(
        dir.join("rules.yaml"),
        include_str!("../packs/default/rules.yaml"),
    )?;
    if let Some(yaml) = exec_yaml {
        std::fs::write(dir.join("exec.yaml"), yaml)?;
    }
    Ok(())
}

fn sample_exec_yaml(allow_become: bool, ttl_secs: u64) -> String {
    format!(
        r#"version: 1
enabled: true
default_timeout_secs: 30
approval_ttl_secs: {ttl_secs}
max_output_bytes: 65536
targets:
  - id: node-mgmt
    transport: ssh
    host: "192.0.2.10"
    port: 22
    user: "trimtab-exec"
    known_host_fingerprint: "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
    private_key_env: "TRIMTAB_EXEC_SSH_KEY"
    allow_become: {allow_become}
    sudo_command: "sudo -n"
    max_timeout_secs: 120
    allowed_readonly_patterns:
      - "uptime"
      - "df -h"
      - "systemctl status *"
    denied_patterns:
      - "rm -rf /"
      - "mkfs*"
"#
    )
}

fn build_state(
    packs_root: &Path,
    db_path: &Path,
    work_dir: &Path,
    mock: Arc<MockExecTransport>,
) -> Result<AppState, Box<dyn std::error::Error>> {
    let packs = Arc::new(PackRegistry::load_from_path(packs_root)?);
    let db = Database::open(db_path)?;
    db.sync_projects(&packs)?;
    let cfg = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path: db_path.to_path_buf(),
        packs_dir: packs_root.to_path_buf(),
        work_dir: work_dir.to_path_buf(),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    let state = AppState::new(cfg, db, packs)?.with_exec_transport(mock);
    Ok(state)
}

struct TestActor<'a> {
    actor: &'a str,
    role: &'a str,
    session: Option<&'a str>,
}

async fn send_as(
    app: &Router,
    method: Method,
    uri: &str,
    who: TestActor<'_>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-trimtab-actor", who.actor)
        .header("x-trimtab-role", who.role);
    if let Some(sess) = who.session {
        builder = builder.header("x-trimtab-session", sess);
    }
    let req = match body {
        Some(v) => builder
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))
            .expect("req"),
        None => builder.body(Body::empty()).expect("req"),
    };
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let parsed = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).to_string() }));
    (status, parsed)
}

async fn mcp_call(
    app: &Router,
    actor: &str,
    role: &str,
    session: &str,
    tool: &str,
    arguments: Value,
) -> (bool, Value) {
    let (status, resp) = send_as(
        app,
        Method::POST,
        "/mcp",
        TestActor {
            actor,
            role,
            session: Some(session),
        },
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": tool,
                "arguments": arguments
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let is_err = resp["result"]["isError"].as_bool().unwrap_or(true);
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let payload = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({ "error": text }));
    (is_err, payload)
}

fn create_and_claim_task(
    state: &AppState,
    project_id: &str,
    session_id: &str,
) -> trimtab::domain::Task {
    let agent = ActorContext::agent("agent-ops", session_id);
    let task = state
        .engine
        .create_task(
            &agent,
            CreateTaskCmd {
                project_id: project_id.to_string(),
                title: "Opération distante test".to_string(),
                description: "Vérification Zero Trust".to_string(),
                profile: RigourProfile::Standard,
                domains: vec!["ops".to_string()],
                parent_task_id: None,
                git_branch: None,
                base_commit: None,
                next_action: None,
            },
        )
        .expect("create task");
    state
        .engine
        .claim_task(
            &agent,
            ClaimTaskCmd {
                project_id: project_id.to_string(),
                task_id: task.id,
                expected_version: task.version,
                session_id: session_id.to_string(),
                takeover: false,
                takeover_reason: None,
            },
        )
        .expect("claim task")
}

#[tokio::test]
async fn exec_disabled_when_exec_yaml_absent_and_mcp_catalog_exposes_tools() {
    let tmp = tempdir().expect("tempdir");
    let packs_root = tmp.path().join("packs");
    write_test_pack(&packs_root, "no_exec", None).expect("pack");

    let mock = Arc::new(MockExecTransport::new("ok", "", 0));
    let state = build_state(
        &packs_root,
        &tmp.path().join("trimtab.db"),
        &tmp.path().join("work"),
        Arc::clone(&mock),
    )
    .expect("state");
    let task = create_and_claim_task(&state, "no_exec", "sess-1");
    let app = router(state);

    // 1. Catalogue MCP expose bien exec_run, exec_status, exec_list
    let (st, list_resp) = send_as(
        &app,
        Method::POST,
        "/mcp",
        TestActor {
            actor: "agent-1",
            role: "agent",
            session: Some("sess-1"),
        },
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let names: Vec<&str> = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"exec_run"));
    assert!(names.contains(&"exec_status"));
    assert!(names.contains(&"exec_list"));

    // 2. MCP exec_run refusé (fail-closed)
    let (is_err, payload) = mcp_call(
        &app,
        "agent-1",
        "agent",
        "sess-1",
        "exec_run",
        json!({
            "project_id": "no_exec",
            "task_id": task.id,
            "target_id": "node-mgmt",
            "command": "uptime",
            "reason": "diagnostic"
        }),
    )
    .await;
    assert!(is_err);
    assert!(payload["error"]
        .as_str()
        .unwrap_or("")
        .contains("désactivée"));

    // 3. REST POST /api/projects/no_exec/exec retourne 503 exec_disabled
    let (st, body) = send_as(
        &app,
        Method::POST,
        "/api/projects/no_exec/exec",
        TestActor {
            actor: "agent-1",
            role: "agent",
            session: Some("sess-1"),
        },
        Some(json!({
            "task_id": task.id,
            "target_id": "node-mgmt",
            "command": "uptime",
            "reason": "diagnostic"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "exec_disabled");
    assert!(mock.calls().is_empty());
}

#[tokio::test]
async fn exec_readonly_runs_directly_and_redacts_secrets_while_metachars_and_denied_are_gated() {
    let tmp = tempdir().expect("tempdir");
    let packs_root = tmp.path().join("packs");
    write_test_pack(&packs_root, "ops_proj", Some(&sample_exec_yaml(true, 600))).expect("pack");

    let leaky_stdout = "\
status=active\n\
Authorization: Bearer secret_jwt_token_value_12345\n\
jwt=__JWT__\n\
gh=ghp_0123456789abcdef0123456789\n\
gh_fine=github_pat_11ABCDEFGH0123456789_secretXYZ\n\
scw=SCWABCDEF0123456789\n\
bao=hvs.CAESIJ0123456789abcdef\n\
bao_s=s.AbCdEfGhIjKlMnOpQrStUvWx\n\
DB_PASSWORD=ultra_secret_pwd\n\
API_SECRET=my_hidden_secret\n\
-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAA=\n\
-----END OPENSSH PRIVATE KEY-----\n";
    // Jeton factice assemblé à l'exécution pour ne pas déclencher les scanners de secrets.
    let leaky_stdout = leaky_stdout.replace(
        "__JWT__",
        &[
            "eyJhbGciOiJIUzI1NiJ9",
            "eyJyb2xlIjoiYWRtaW4ifQ",
            "superSecretSig999",
        ]
        .join("."),
    );
    let leaky_stderr = "warning: VAULT_TOKEN=hvs.SecretStderrToken12345\n";

    let mock = Arc::new(MockExecTransport::new(&leaky_stdout, leaky_stderr, 0));
    let state = build_state(
        &packs_root,
        &tmp.path().join("trimtab.db"),
        &tmp.path().join("work"),
        Arc::clone(&mock),
    )
    .expect("state");
    let task = create_and_claim_task(&state, "ops_proj", "sess-ro");
    let mut sse_rx = state.events.subscribe();
    let app = router(state.clone());

    // 1. Autre session agent ne peut pas exécuter sur cette tâche -> refusé
    let (is_err, err_body) = mcp_call(
        &app,
        "agent-intruder",
        "agent",
        "sess-other",
        "exec_run",
        json!({
            "project_id": "ops_proj",
            "task_id": task.id,
            "target_id": "node-mgmt",
            "command": "uptime",
            "reason": "test propriété session"
        }),
    )
    .await;
    assert!(is_err);
    assert!(err_body["error"]
        .as_str()
        .unwrap_or("")
        .contains("autre session"));
    assert!(mock.calls().is_empty());

    // 2. Commande read_only autorisée -> exécution directe + redaction stricte
    let (is_err, res) = mcp_call(
        &app,
        "agent-ops",
        "agent",
        "sess-ro",
        "exec_run",
        json!({
            "project_id": "ops_proj",
            "task_id": task.id,
            "target_id": "node-mgmt",
            "command": "systemctl status app",
            "reason": "vérification santé service"
        }),
    )
    .await;
    assert!(!is_err, "unexpected error: {res}");
    assert_eq!(res["status"], "succeeded");
    assert_eq!(res["classification"], "read_only");
    assert_eq!(res["exit_code"], 0);
    let run_id = res["run_id"].as_str().expect("run_id").to_string();
    assert_eq!(mock.calls().len(), 1);
    assert_eq!(mock.calls()[0].target_id, "node-mgmt");
    assert_eq!(mock.calls()[0].cwd, None);
    assert!(!mock.calls()[0].become_root);

    let stdout_clean = res["stdout_redacted"].as_str().expect("stdout");
    let stderr_clean = res["stderr_redacted"].as_str().expect("stderr");
    for secret in [
        "secret_jwt_token_value_12345",
        "superSecretSig999",
        "ghp_0123456789abcdef0123456789",
        "github_pat_11ABCDEFGH0123456789_secretXYZ",
        "SCWABCDEF0123456789",
        "hvs.CAESIJ0123456789abcdef",
        "s.AbCdEfGhIjKlMnOpQrStUvWx",
        "ultra_secret_pwd",
        "my_hidden_secret",
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAA=",
        "hvs.SecretStderrToken12345",
    ] {
        assert!(!stdout_clean.contains(secret), "fuite stdout : {secret}");
        assert!(!stderr_clean.contains(secret), "fuite stderr : {secret}");
    }
    assert!(stdout_clean.contains("[REDACTED]"));
    assert!(stderr_clean.contains("[REDACTED]"));
    assert!(stdout_clean.contains("status=active"));

    // 3. Vérifie que SQLite (via exec_status + REST GET) ne contient aucun secret
    let (is_err, status_res) = mcp_call(
        &app,
        "agent-ops",
        "agent",
        "sess-ro",
        "exec_status",
        json!({ "project_id": "ops_proj", "run_id": run_id }),
    )
    .await;
    assert!(!is_err);
    assert!(!status_res["stdout_redacted"]
        .as_str()
        .unwrap_or("")
        .contains("ultra_secret_pwd"));

    let (st, rest_get) = send_as(
        &app,
        Method::GET,
        &format!("/api/projects/ops_proj/exec/{run_id}"),
        TestActor {
            actor: "agent-ops",
            role: "agent",
            session: Some("sess-ro"),
        },
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rest_get["id"], run_id);
    assert!(!rest_get["stdout_redacted"]
        .as_str()
        .unwrap_or("")
        .contains("ghp_"));

    // 4. Événement SSE `exec.finished` publié
    let ev = sse_rx.try_recv().expect("sse event");
    assert_eq!(ev.action, "exec.finished");
    assert_eq!(ev.entity_id.as_deref(), Some(run_id.as_str()));

    // 5. Commande dans denied_patterns -> refusée 403 sans jamais exécuter
    let (st, _) = send_as(
        &app,
        Method::POST,
        "/api/projects/ops_proj/exec",
        TestActor {
            actor: "agent-ops",
            role: "agent",
            session: Some("sess-ro"),
        },
        Some(json!({
            "task_id": task.id,
            "target_id": "node-mgmt",
            "command": "rm -rf /",
            "reason": "test blocage"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(mock.calls().len(), 1);

    // 6. Chaînage shell sur commande read_only -> bloqué en pending_approval (write)
    let (is_err, chain_res) = mcp_call(
        &app,
        "agent-ops",
        "agent",
        "sess-ro",
        "exec_run",
        json!({
            "project_id": "ops_proj",
            "task_id": task.id,
            "target_id": "node-mgmt",
            "command": "uptime && touch /tmp/pwned",
            "reason": "test métacaractères"
        }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(chain_res["status"], "pending_approval");
    assert_eq!(chain_res["classification"], "write");
    assert_eq!(mock.calls().len(), 1);
}

#[tokio::test]
async fn exec_become_and_write_require_human_approval_prevent_agent_self_approval_replay_tamper_and_ttl(
) {
    let tmp = tempdir().expect("tempdir");
    let packs_root = tmp.path().join("packs");
    write_test_pack(&packs_root, "sec_proj", Some(&sample_exec_yaml(true, 600))).expect("pack");

    let mock = Arc::new(MockExecTransport::new("restarted ok", "", 0));
    let state = build_state(
        &packs_root,
        &tmp.path().join("trimtab.db"),
        &tmp.path().join("work"),
        Arc::clone(&mock),
    )
    .expect("state");
    let task = create_and_claim_task(&state, "sec_proj", "sess-priv");
    let mut sse_rx = state.events.subscribe();
    let app = router(state.clone());

    // 1. Agent demande `become: true` -> pending_approval + user_wait bloquante, ZERO exécution !
    let (is_err, priv_req) = mcp_call(
        &app,
        "agent-ops",
        "agent",
        "sess-priv",
        "exec_run",
        json!({
            "project_id": "sec_proj",
            "task_id": task.id,
            "target_id": "node-mgmt",
            "command": "systemctl restart app",
            "become": true,
            "reason": "appliquer la configuration TLS"
        }),
    )
    .await;
    assert!(!is_err, "unexpected error: {priv_req}");
    assert_eq!(priv_req["status"], "pending_approval");
    assert_eq!(priv_req["classification"], "privileged");
    assert_eq!(priv_req["become"], true);
    let priv_run_id = priv_req["run_id"].as_str().expect("run_id").to_string();
    let priv_wait_id = priv_req["wait_id"].as_str().expect("wait_id").to_string();
    assert_eq!(priv_req["command_sha256"].as_str().map(str::len), Some(64));
    assert!(priv_req["expires_at"].as_str().is_some());
    assert!(
        mock.calls().is_empty(),
        "jamais d'exécution avant approbation humaine"
    );

    // 2. Tentative d'auto-approbation par l'agent via /api/projects/.../approve -> 403 FORBIDDEN
    let (st, _) = send_as(
        &app,
        Method::POST,
        &format!("/api/projects/sec_proj/exec/{priv_run_id}/approve"),
        TestActor {
            actor: "agent-ops",
            role: "agent",
            session: Some("sess-priv"),
        },
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(mock.calls().is_empty());

    // 3. Tentative de contournement en résolvant directement la user_wait par l'agent -> 403 FORBIDDEN
    let (st, _) = send_as(
        &app,
        Method::POST,
        &format!("/v1/projects/sec_proj/waits/{priv_wait_id}/resolve"),
        TestActor {
            actor: "agent-ops",
            role: "agent",
            session: Some("sess-priv"),
        },
        Some(json!({ "resolution_note": "auto-validation interdite" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(mock.calls().is_empty());

    // 4. Tentative de rejet par l'agent -> 403 FORBIDDEN
    let (st, _) = send_as(
        &app,
        Method::POST,
        &format!("/api/projects/sec_proj/exec/{priv_run_id}/reject"),
        TestActor {
            actor: "agent-ops",
            role: "agent",
            session: Some("sess-priv"),
        },
        Some(json!({ "reason": "agent reject" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 5. Approbation valide par l'humain -> exécution effective avec become_root = true !
    let (st, approved) = send_as(
        &app,
        Method::POST,
        &format!("/api/projects/sec_proj/exec/{priv_run_id}/approve"),
        TestActor {
            actor: "thibaut",
            role: "human",
            session: None,
        },
        Some(json!({ "note": "Approuvé après revue" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "approve failed: {approved}");
    assert_eq!(approved["status"], "succeeded");
    assert_eq!(approved["approved_by"], "thibaut");
    assert_eq!(approved["approved_by_role"], "human");
    assert!(approved["consumed_at"].as_str().is_some());
    assert_eq!(approved["stdout_redacted"], "restarted ok");
    assert_eq!(mock.calls().len(), 1);
    assert!(mock.calls()[0].become_root);
    assert_eq!(mock.calls()[0].command, "systemctl restart app");

    // 6. Anti-rejeu strict (usage unique) : ré-approuver le même run_id -> 409 CONFLICT
    let (st, replay_body) = send_as(
        &app,
        Method::POST,
        &format!("/api/projects/sec_proj/exec/{priv_run_id}/approve"),
        TestActor {
            actor: "thibaut",
            role: "human",
            session: None,
        },
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "replay body: {replay_body}");
    assert_eq!(mock.calls().len(), 1);

    // 7. Approbation alternative via résolution de la user_wait associée (flux Boîte d'attentes)
    mock.set_response("written ok", "", 0);
    let (is_err, write_req) = mcp_call(
        &app,
        "agent-ops",
        "agent",
        "sess-priv",
        "exec_run",
        json!({
            "project_id": "sec_proj",
            "task_id": task.id,
            "target_id": "node-mgmt",
            "command": "touch /tmp/deploy.marker",
            "reason": "marqueur de déploiement"
        }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(write_req["status"], "pending_approval");
    let write_run_id = write_req["run_id"].as_str().expect("run_id").to_string();
    let write_wait_id = write_req["wait_id"].as_str().expect("wait_id").to_string();

    let (st, wait_res) = send_as(
        &app,
        Method::POST,
        &format!("/v1/projects/sec_proj/waits/{write_wait_id}/resolve"),
        TestActor {
            actor: "thibaut",
            role: "human",
            session: None,
        },
        Some(json!({ "resolution_note": "OK via boîte d'attentes" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "wait resolve failed: {wait_res}");
    assert_eq!(wait_res["status"], "resolved");
    assert_eq!(wait_res["exec_run"]["id"], write_run_id);
    assert_eq!(wait_res["exec_run"]["status"], "succeeded");
    assert_eq!(mock.calls().len(), 2);

    // 8. Rejet humain d'une commande en attente -> status = rejected, 0 exécution
    let (is_err, rej_req) = mcp_call(
        &app,
        "agent-ops",
        "agent",
        "sess-priv",
        "exec_run",
        json!({
            "project_id": "sec_proj",
            "task_id": task.id,
            "target_id": "node-mgmt",
            "command": "systemctl stop app",
            "become": true,
            "reason": "test refus"
        }),
    )
    .await;
    assert!(!is_err);
    let rej_run_id = rej_req["run_id"].as_str().expect("run_id").to_string();

    let (st, rej_body) = send_as(
        &app,
        Method::POST,
        &format!("/api/projects/sec_proj/exec/{rej_run_id}/reject"),
        TestActor {
            actor: "thibaut",
            role: "human",
            session: None,
        },
        Some(json!({ "reason": "fenêtre de maintenance fermée" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rej_body["status"], "rejected");
    assert_eq!(mock.calls().len(), 2);

    // 9. Expiration TTL : une approbation dont expires_at est dépassé est refusée (410 Gone)
    let (is_err, exp_req) = mcp_call(
        &app,
        "agent-ops",
        "agent",
        "sess-priv",
        "exec_run",
        json!({
            "project_id": "sec_proj",
            "task_id": task.id,
            "target_id": "node-mgmt",
            "command": "touch /tmp/late",
            "reason": "test expiration TTL"
        }),
    )
    .await;
    assert!(!is_err);
    let exp_run_id = exp_req["run_id"].as_str().expect("run_id").to_string();

    // Force expires_at dans le passé directement en SQLite pour tester le contrôle TTL déterministe.
    {
        let conn = rusqlite::Connection::open(tmp.path().join("trimtab.db")).expect("sqlite");
        conn.execute(
            "UPDATE exec_runs SET expires_at = '2000-01-01T00:00:00.000Z' WHERE id = ?1",
            [&exp_run_id],
        )
        .expect("update expires_at");
    }

    let (st, exp_body) = send_as(
        &app,
        Method::POST,
        &format!("/api/projects/sec_proj/exec/{exp_run_id}/approve"),
        TestActor {
            actor: "thibaut",
            role: "human",
            session: None,
        },
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::GONE, "expected 410 Gone: {exp_body}");
    assert_eq!(exp_body["error"], "exec_expired");
    assert_eq!(mock.calls().len(), 2);

    // 10. Vérification d'intégrité command_sha256 (détection d'altération en base)
    let (is_err, tamper_req) = mcp_call(
        &app,
        "agent-ops",
        "agent",
        "sess-priv",
        "exec_run",
        json!({
            "project_id": "sec_proj",
            "task_id": task.id,
            "target_id": "node-mgmt",
            "command": "touch /tmp/legit",
            "reason": "test intégrité sha256"
        }),
    )
    .await;
    assert!(!is_err);
    let tamper_run_id = tamper_req["run_id"].as_str().expect("run_id").to_string();
    {
        let conn = rusqlite::Connection::open(tmp.path().join("trimtab.db")).expect("sqlite");
        conn.execute(
            "UPDATE exec_runs SET command = 'touch /tmp/tampered' WHERE id = ?1",
            [&tamper_run_id],
        )
        .expect("tamper command");
    }
    let (st, tamper_body) = send_as(
        &app,
        Method::POST,
        &format!("/api/projects/sec_proj/exec/{tamper_run_id}/approve"),
        TestActor {
            actor: "thibaut",
            role: "human",
            session: None,
        },
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "tamper must fail: {tamper_body}");
    assert_eq!(mock.calls().len(), 2);

    // 11. Vérification SSE (exec.pending, exec.approved, exec.finished, exec.rejected)
    let mut actions = Vec::new();
    while let Ok(ev) = sse_rx.try_recv() {
        if ev.kind == "exec" {
            actions.push(ev.action);
        }
    }
    assert!(actions.iter().any(|a| a == "exec.pending"));
    assert!(actions.iter().any(|a| a == "exec.approved"));
    assert!(actions.iter().any(|a| a == "exec.finished"));
    assert!(actions.iter().any(|a| a == "exec.rejected"));

    // 12. Vérification métriques Prometheus /metrics
    let req = Request::builder()
        .method(Method::GET)
        .uri("/metrics")
        .body(Body::empty())
        .expect("metrics req");
    let resp = app.clone().oneshot(req).await.expect("metrics resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let metrics_text = String::from_utf8_lossy(
        &resp
            .into_body()
            .collect()
            .await
            .expect("collect")
            .to_bytes(),
    )
    .into_owned();
    assert!(metrics_text.contains("trimtab_exec_runs_total{"));
    assert!(metrics_text.contains("trimtab_exec_pending_approvals{project=\"sec_proj\"}"));
    assert!(metrics_text
        .contains("trimtab_exec_duration_seconds_sum{project=\"sec_proj\",target=\"node-mgmt\"}"));

    // 13. Vérification backup / restore JSON inclut `exec_runs`
    let snap = state.db.export_json_snapshot(None).expect("export");
    assert!(snap.counts.exec_runs >= 5);
    assert_eq!(snap.exec_runs.len(), snap.counts.exec_runs);
    let fresh_db = Database::open(&tmp.path().join("restored.db")).expect("fresh db");
    let restored = fresh_db
        .import_json_snapshot(&snap, None, true)
        .expect("restore");
    assert_eq!(restored.counts.exec_runs, snap.counts.exec_runs);

    // 14. MCP exec_list retourne l'historique audité
    let (is_err, list_res) = mcp_call(
        &app,
        "agent-ops",
        "agent",
        "sess-priv",
        "exec_list",
        json!({ "project_id": "sec_proj", "limit": 20 }),
    )
    .await;
    assert!(!is_err);
    let runs = list_res["runs"].as_array().expect("runs");
    assert!(runs.len() >= 5);

    // 15. UI embarquée expose le panneau Exécutions et les marqueurs BECOME / SUDO
    let ui_req = Request::builder()
        .method(Method::GET)
        .uri("/")
        .body(Body::empty())
        .expect("ui req");
    let ui_resp = app.clone().oneshot(ui_req).await.expect("ui resp");
    assert_eq!(ui_resp.status(), StatusCode::OK);
    let html = String::from_utf8_lossy(
        &ui_resp
            .into_body()
            .collect()
            .await
            .expect("collect html")
            .to_bytes(),
    )
    .into_owned();
    assert!(html.contains("id=\"view-exec\""));
    assert!(html.contains("id=\"execPendingList\""));
    assert!(html.contains("id=\"execHistoryList\""));

    let js_req = Request::builder()
        .method(Method::GET)
        .uri("/assets/app.js")
        .body(Body::empty())
        .expect("js req");
    let js_resp = app.clone().oneshot(js_req).await.expect("js resp");
    assert_eq!(js_resp.status(), StatusCode::OK);
    let js = String::from_utf8_lossy(
        &js_resp
            .into_body()
            .collect()
            .await
            .expect("collect js")
            .to_bytes(),
    )
    .into_owned();
    assert!(js.contains("BECOME / SUDO"));
    assert!(js.contains("data-exec-approve"));
    assert!(js.contains("data-exec-reject"));
}
