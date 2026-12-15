use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::tempdir;
use tower::ServiceExt;

use trimtab::api::{router, AppState};
use trimtab::config::AppConfig;
use trimtab::domain::{
    ActorContext, CreateTaskCmd, EvidenceKind, EvidenceSource, EvidenceStatus, RecordEvidenceCmd,
    RigourProfile, TaskState, TransitionTaskCmd,
};
use trimtab::forge::compute_hmac_sha256_hex;
use trimtab::pack::PackRegistry;
use trimtab::security::OidcConfig;
use trimtab::storage::Database;

/// URL `file://` portable : sous Windows, `C:\…` devient `file:///C:/…`. Les barres inverses
/// seraient lues comme des échappements dans un scalaire YAML entre guillemets.
fn file_url(path: &Path) -> String {
    let unix_like = path.display().to_string().replace('\\', "/");
    format!("file:///{}", unix_like.trim_start_matches('/'))
}

fn run_git(repo: &Path, args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} échoué : {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn create_bare_repo_with_commit(
    parent: &Path,
    name: &str,
    file_rel: &str,
    content: &str,
) -> Result<(std::path::PathBuf, String), Box<dyn std::error::Error>> {
    let bare = parent.join(format!("{name}.git"));
    let work = parent.join(format!("{name}-work"));
    std::fs::create_dir_all(&bare)?;
    std::fs::create_dir_all(&work)?;

    run_git(&bare, &["init", "--bare"])?;
    run_git(&work, &["init", "-b", "main"])?;
    run_git(&work, &["config", "user.email", "test@trimtab.local"])?;
    run_git(&work, &["config", "user.name", "Trimtab Test"])?;

    let target_file = work.join(file_rel);
    if let Some(p) = target_file.parent() {
        std::fs::create_dir_all(p)?;
    }
    std::fs::write(&target_file, content)?;
    run_git(&work, &["add", "."])?;
    run_git(&work, &["commit", "-m", "initial commit"])?;
    let sha = run_git(&work, &["rev-parse", "HEAD"])?;
    run_git(&work, &["remote", "add", "origin", &bare.to_string_lossy()])?;
    run_git(&work, &["push", "origin", "main"])?;
    std::fs::remove_dir_all(&work)?;
    Ok((bare, sha))
}

fn build_pack_and_state(
    root: &Path,
    repos_yaml: &str,
) -> Result<AppState, Box<dyn std::error::Error>> {
    let packs_dir = root.join("packs");
    let proj_dir = packs_dir.join("forgeproj");
    std::fs::create_dir_all(&proj_dir)?;
    let default_proto = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs/default/protocols.yaml");
    let default_rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs/default/rules.yaml");
    std::fs::copy(default_proto, proj_dir.join("protocols.yaml"))?;
    std::fs::copy(default_rules, proj_dir.join("rules.yaml"))?;
    std::fs::write(
        proj_dir.join("pack.yaml"),
        "version: 1\nid: forgeproj-v1\nproject_id: forgeproj\nname: Forge Demo\nfiles:\n  protocols: protocols.yaml\n  rules: rules.yaml\n  repos: repos.yaml\n",
    )?;
    std::fs::write(proj_dir.join("repos.yaml"), repos_yaml)?;

    let db_path = root.join("trimtab.db");
    let db = Database::open(&db_path)?;
    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir)?);
    db.sync_projects(&packs)?;

    let config = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7420),
        db_path,
        packs_dir,
        work_dir: root.join("ephemeral-work"),
        qdrant_url: "http://qdrant:6333".to_string(),
        llm_mode: "off".to_string(),
        oidc: OidcConfig::default(),
    });
    Ok(AppState::new(config, db, packs)?)
}

#[tokio::test]
async fn forgejo_signed_ci_webhook_replicates_ephemerally_and_feeds_protocol_gate() {
    let tmp = tempdir().expect("tempdir");
    let (source_bare, source_sha) = create_bare_repo_with_commit(
        tmp.path(),
        "source",
        "src/lib.rs",
        "pub fn replicated_fn() -> u32 { 7 }\n",
    )
    .expect("create source");
    let mirror_bare = tmp.path().join("mirror.git");
    std::fs::create_dir_all(&mirror_bare).expect("mkdir mirror");
    run_git(&mirror_bare, &["init", "--bare"]).expect("init mirror");

    // Secret webhook via fichier *_FILE (D010)
    let secret_file = tmp.path().join("hook.secret");
    let secret_val = "super-secret-forgejo-lot4a";
    std::fs::write(&secret_file, format!("{secret_val}\n")).expect("write secret");
    let env_name = "TRIMTAB_LOT4A_TEST_HOOK_SECRET";
    std::env::set_var(format!("{env_name}_FILE"), &secret_file);

    let repos_yaml = format!(
        r#"
version: 1
repositories:
  - id: app-core
    source:
      provider: forgejo
      clone_url: "{}"
      repo: "org/app-core"
      webhook_secret_env: "{env_name}"
    mirrors:
      - id: backup-mirror
        provider: generic_git
        clone_url: "{}"
        repo: "backup/app-core"
        triggers: [ci_green]
        branches: ["main"]
        tags: ["v*"]
    codegraph:
      enabled: true
"#,
        file_url(&source_bare),
        file_url(&mirror_bare)
    );

    let state = build_pack_and_state(tmp.path(), &repos_yaml).expect("state");
    let actor = ActorContext::agent("coder", "s1");

    // Prépare une tâche en `verification` sur la branche `main` attendant la porte `ci_locale_verte`
    let task = state
        .engine
        .create_task(
            &actor,
            CreateTaskCmd {
                project_id: "forgeproj".to_string(),
                title: "Livrer app-core".to_string(),
                description: String::new(),
                profile: RigourProfile::Standard,
                domains: vec!["rust".to_string()],
                parent_task_id: None,
                git_branch: Some("main".to_string()),
                base_commit: None,
                next_action: None,
            },
        )
        .expect("create task");
    let task = state
        .engine
        .transition_task(
            &actor,
            TransitionTaskCmd {
                project_id: "forgeproj".to_string(),
                task_id: task.id,
                expected_version: task.version,
                target_state: TaskState::Plan,
                next_action: None,
            },
        )
        .expect("to plan");
    for (gate, kind) in [
        ("plan_valide", EvidenceKind::Manual),
        ("tests_unitaires", EvidenceKind::Test),
        ("lint_zero_warning", EvidenceKind::Test),
    ] {
        state
            .engine
            .record_evidence(
                &actor,
                RecordEvidenceCmd {
                    project_id: "forgeproj".to_string(),
                    task_id: task.id.clone(),
                    gate_id: gate.to_string(),
                    kind,
                    status: EvidenceStatus::Passed,
                    summary: "ok".to_string(),
                    payload_json: "{}".to_string(),
                    source: EvidenceSource::Cli,
                },
            )
            .expect("ev");
    }
    let task = state
        .engine
        .transition_task(
            &actor,
            TransitionTaskCmd {
                project_id: "forgeproj".to_string(),
                task_id: task.id,
                expected_version: task.version,
                target_state: TaskState::Execution,
                next_action: None,
            },
        )
        .expect("to exec");
    let task = state
        .engine
        .transition_task(
            &actor,
            TransitionTaskCmd {
                project_id: "forgeproj".to_string(),
                task_id: task.id,
                expected_version: task.version,
                target_state: TaskState::Verification,
                next_action: None,
            },
        )
        .expect("to verif");

    let payload = json!({
        "repository": { "full_name": "org/app-core" },
        "state": "success",
        "sha": source_sha,
        "branches": [{ "name": "main" }]
    })
    .to_string();

    let app = router(state.clone());

    // 1. Mauvaise signature HMAC -> 401 Unauthorized
    let bad_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/projects/forgeproj/webhooks/forgejo")
                .header("x-forgejo-event", "status")
                .header("x-forgejo-signature", "0000")
                .body(Body::from(payload.clone()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Signature HMAC valide -> réplication réelle + preuve CI enregistrée
    let valid_sig = compute_hmac_sha256_hex(secret_val, payload.as_bytes()).expect("hmac");
    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/projects/forgeproj/webhooks/forgejo")
                .header("x-forgejo-event", "status")
                .header("x-forgejo-delivery", "deliv-1001")
                .header("x-forgejo-signature", &valid_sig)
                .body(Body::from(payload.clone()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let body_bytes = ok_resp.into_body().collect().await.expect("b").to_bytes();
    let res_json: Value = serde_json::from_slice(&body_bytes).expect("json");
    assert_eq!(res_json["ingest"]["jobs_enqueued"], 1);
    assert_eq!(res_json["ingest"]["ci_evidences_recorded"], 1);
    assert_eq!(res_json["process"]["succeeded"], 1);

    // Vérifie que `mirror.git` a bien reçu le commit exact et que `work_dir` est vide (D012)
    let mirror_head =
        run_git(&mirror_bare, &["rev-parse", "refs/heads/main"]).expect("mirror head");
    assert_eq!(mirror_head, source_sha);
    let leftover = std::fs::read_dir(&state.config.work_dir)
        .expect("read work_dir")
        .count();
    assert_eq!(
        leftover, 0,
        "le workspace éphémère doit être nettoyé (D012)"
    );

    // La preuve CI injectée par le webhook permet désormais la clôture de la tâche !
    let closed = state
        .engine
        .transition_task(
            &actor,
            TransitionTaskCmd {
                project_id: "forgeproj".to_string(),
                task_id: task.id,
                expected_version: task.version,
                target_state: TaskState::Clos,
                next_action: None,
            },
        )
        .expect("close after webhook CI");
    assert_eq!(closed.state, TaskState::Clos);

    // 3. Rejeu du même delivery_id -> déduplication idempotente (`jobs_enqueued == 0`)
    let dup_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/projects/forgeproj/webhooks/forgejo")
                .header("x-forgejo-event", "status")
                .header("x-forgejo-delivery", "deliv-1001")
                .header("x-forgejo-signature", &valid_sig)
                .body(Body::from(payload))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(dup_resp.status(), StatusCode::OK);
    let dup_bytes = dup_resp.into_body().collect().await.expect("b").to_bytes();
    let dup_json: Value = serde_json::from_slice(&dup_bytes).expect("json");
    assert_eq!(dup_json["ingest"]["jobs_enqueued"], 0);

    std::env::remove_var(format!("{env_name}_FILE"));
}

#[tokio::test]
async fn mirror_divergence_blocks_without_force_push_and_opens_blocking_user_wait() {
    let tmp = tempdir().expect("tempdir");
    let (source_bare, source_sha) = create_bare_repo_with_commit(
        tmp.path(),
        "src_div",
        "src/a.rs",
        "pub fn from_source() {}\n",
    )
    .expect("src");
    // Miroir avec un historique indépendant divergent !
    let (mirror_bare, mirror_sha) = create_bare_repo_with_commit(
        tmp.path(),
        "mir_div",
        "src/b.rs",
        "pub fn from_mirror() {}\n",
    )
    .expect("mir");
    assert_ne!(source_sha, mirror_sha);

    let div_secret = "div-generic-webhook-secret-v1132";
    let div_secret_env = "TRIMTAB_TEST_DIV_GENERIC_WEBHOOK_SECRET";
    let div_secret_file = tmp.path().join("div_webhook_secret.txt");
    std::fs::write(&div_secret_file, div_secret).expect("write div secret");
    std::env::set_var(
        format!("{div_secret_env}_FILE"),
        div_secret_file.to_string_lossy().as_ref(),
    );

    let repos_yaml = format!(
        r#"
version: 1
repositories:
  - id: div-repo
    source:
      provider: generic_git
      clone_url: "{}"
      repo: "org/div-repo"
      webhook_secret_env: "{}"
    mirrors:
      - id: distant-mirror
        provider: generic_git
        clone_url: "{}"
        repo: "remote/div-repo"
        triggers: [push]
        branches: ["main"]
    codegraph:
      enabled: true
"#,
        file_url(&source_bare),
        div_secret_env,
        file_url(&mirror_bare)
    );

    let state = build_pack_and_state(tmp.path(), &repos_yaml).expect("state");
    let app = router(state.clone());

    let push_payload = json!({
        "event": "push",
        "repo": "org/div-repo",
        "ref_name": "refs/heads/main",
        "commit_sha": source_sha
    })
    .to_string();

    let div_sig = trimtab::forge::compute_hmac_sha256_hex(div_secret, push_payload.as_bytes())
        .expect("sign div");

    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/projects/forgeproj/webhooks/generic_git")
                .header("x-trimtab-signature-256", format!("sha256={div_sig}"))
                .body(Body::from(push_payload))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.expect("b").to_bytes();
    let res: Value = serde_json::from_slice(&bytes).expect("json");

    // Pont Pilier 2 : le webhook `push` a déclenché la ré-indexation du graphe de code !
    assert_eq!(res["ingest"]["codegraph_reindexed"], true);
    let found = state
        .codegraph
        .search_symbols("forgeproj", "from_source", None, 10)
        .expect("search");
    assert!(found.iter().any(|s| s.name == "from_source"));

    // Garde-fou D013 : divergence bloquée, aucun force-push, user_wait bloquante ouverte !
    assert_eq!(res["process"]["blocked_diverged"], 1);
    let opened_waits = res["process"]["opened_wait_ids"]
        .as_array()
        .expect("wait ids");
    assert_eq!(opened_waits.len(), 1);

    // Le commit divergent du miroir est préservé intact (zéro force-push)
    let mirror_head_after =
        run_git(&mirror_bare, &["rev-parse", "refs/heads/main"]).expect("mirror head");
    assert_eq!(mirror_head_after, mirror_sha);

    let sync_states = state
        .forge
        .list_sync_states("forgeproj", 10)
        .expect("states");
    assert_eq!(sync_states.len(), 1);
    assert_eq!(sync_states[0].sync_status, "diverged");
    assert_eq!(
        sync_states[0].blocking_wait_id.as_deref(),
        opened_waits[0].as_str()
    );

    let waits = state
        .engine
        .list_open_waits("forgeproj", None, 10)
        .expect("waits");
    assert_eq!(waits.len(), 1);
    assert!(waits[0].blocking);
}
