use std::path::Path;
use std::sync::Arc;

use tempfile::tempdir;

use trimtab::domain::{
    ActorContext, ClaimTaskCmd, CreateTaskCmd, DomainError, EvidenceKind, EvidenceSource,
    EvidenceStatus, OpenWaitCmd, ProtocolEngine, RecordEvidenceCmd, ReleaseTaskCmd, ResolveWaitCmd,
    RigourProfile, TaskState, TransitionTaskCmd, WaitKind, WaitStatus,
};
use trimtab::pack::PackRegistry;
use trimtab::security::ActorRole;
use trimtab::storage::Database;

fn setup_default_engine() -> Result<(tempfile::TempDir, ProtocolEngine), Box<dyn std::error::Error>>
{
    let dir = tempdir()?;
    let db = Database::open(&dir.path().join("trimtab.db"))?;
    let packs_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs");
    let packs = Arc::new(PackRegistry::load_from_path(&packs_dir)?);
    db.sync_projects(&packs)?;
    Ok((dir, ProtocolEngine::new(db, packs)))
}

#[test]
fn standard_lifecycle_enforces_gates_and_latest_evidence_status() {
    let (_dir, engine) = setup_default_engine().expect("setup");
    let agent = ActorContext::agent("coder-1", "sess-a");

    let task = engine
        .create_task(
            &agent,
            CreateTaskCmd {
                project_id: "default".to_string(),
                title: "Implémenter le noyau protocole".to_string(),
                description: "Cycle complet avec portes.".to_string(),
                profile: RigourProfile::Standard,
                domains: vec!["rust".to_string()],
                parent_task_id: None,
                git_branch: Some("feat/lot1".to_string()),
                base_commit: Some("a7aab03".to_string()),
                next_action: Some("Rédiger le plan".to_string()),
            },
        )
        .expect("create task");
    assert_eq!(task.state, TaskState::Triage);
    assert_eq!(task.version, 1);

    // Triage -> Plan (aucune porte requise)
    let task = engine
        .transition_task(
            &agent,
            TransitionTaskCmd {
                project_id: "default".to_string(),
                task_id: task.id.clone(),
                expected_version: task.version,
                target_state: TaskState::Plan,
                next_action: None,
            },
        )
        .expect("triage -> plan");
    assert_eq!(task.state, TaskState::Plan);
    assert_eq!(task.version, 2);

    // Plan -> Execution refusé tant que `plan_valide` manque
    let err = engine
        .transition_task(
            &agent,
            TransitionTaskCmd {
                project_id: "default".to_string(),
                task_id: task.id.clone(),
                expected_version: task.version,
                target_state: TaskState::Execution,
                next_action: None,
            },
        )
        .expect_err("must reject missing plan_valide");
    assert!(matches!(
        err,
        DomainError::MissingGates { ref missing, .. } if missing == &vec!["plan_valide".to_string()]
    ));

    // Enregistrement de `plan_valide` puis passage Execution
    engine
        .record_evidence(
            &agent,
            RecordEvidenceCmd {
                project_id: "default".to_string(),
                task_id: task.id.clone(),
                gate_id: "plan_valide".to_string(),
                kind: EvidenceKind::Manual,
                status: EvidenceStatus::Passed,
                summary: "Plan validé".to_string(),
                payload_json: "{}".to_string(),
                source: EvidenceSource::Cli,
            },
        )
        .expect("record plan_valide");

    let task = engine
        .transition_task(
            &agent,
            TransitionTaskCmd {
                project_id: "default".to_string(),
                task_id: task.id.clone(),
                expected_version: task.version,
                target_state: TaskState::Execution,
                next_action: None,
            },
        )
        .expect("plan -> execution");

    // Vérification des règles JIT en phase execution
    let jit_rules = engine.matching_rules_for_task(&task).expect("jit rules");
    let rule_ids: Vec<&str> = jit_rules.iter().map(|r| r.id.as_str()).collect();
    assert!(rule_ids.contains(&"R-SEC-01"));
    assert!(rule_ids.contains(&"R-QUAL-01"));

    // Preuve passed puis échec plus récent -> la dernière preuve `failed` doit bloquer la transition !
    for (gate, status) in [
        ("tests_unitaires", EvidenceStatus::Passed),
        ("lint_zero_warning", EvidenceStatus::Passed),
        ("tests_unitaires", EvidenceStatus::Failed),
    ] {
        engine
            .record_evidence(
                &agent,
                RecordEvidenceCmd {
                    project_id: "default".to_string(),
                    task_id: task.id.clone(),
                    gate_id: gate.to_string(),
                    kind: EvidenceKind::Test,
                    status,
                    summary: "run".to_string(),
                    payload_json: "{}".to_string(),
                    source: EvidenceSource::Cli,
                },
            )
            .expect("record evidence");
    }

    let readiness = engine
        .evaluate_transition("default", &task.id, TaskState::Verification)
        .expect("eval");
    assert!(!readiness.ready);

    // Re-passe tests_unitaires au vert
    engine
        .record_evidence(
            &agent,
            RecordEvidenceCmd {
                project_id: "default".to_string(),
                task_id: task.id.clone(),
                gate_id: "tests_unitaires".to_string(),
                kind: EvidenceKind::Test,
                status: EvidenceStatus::Passed,
                summary: "12 passed".to_string(),
                payload_json: "{}".to_string(),
                source: EvidenceSource::Cli,
            },
        )
        .expect("record tests ok");

    let task = engine
        .transition_task(
            &agent,
            TransitionTaskCmd {
                project_id: "default".to_string(),
                task_id: task.id.clone(),
                expected_version: task.version,
                target_state: TaskState::Verification,
                next_action: None,
            },
        )
        .expect("execution -> verification");

    engine
        .record_evidence(
            &agent,
            RecordEvidenceCmd {
                project_id: "default".to_string(),
                task_id: task.id.clone(),
                gate_id: "ci_locale_verte".to_string(),
                kind: EvidenceKind::Ci,
                status: EvidenceStatus::Passed,
                summary: "CI verte".to_string(),
                payload_json: "{}".to_string(),
                source: EvidenceSource::Webhook,
            },
        )
        .expect("record ci");

    let closed = engine
        .transition_task(
            &agent,
            TransitionTaskCmd {
                project_id: "default".to_string(),
                task_id: task.id.clone(),
                expected_version: task.version,
                target_state: TaskState::Clos,
                next_action: None,
            },
        )
        .expect("verification -> clos");
    assert_eq!(closed.state, TaskState::Clos);
    assert!(closed.closed_at.is_some());

    let audit = engine
        .list_audit_events("default", Some(&closed.id), 100)
        .expect("audit");
    assert!(audit.len() >= 9);
    assert!(audit.iter().all(|e| e.pack_sha256.is_some()));
}

#[test]
fn blocking_wait_prevents_closure_and_agent_cannot_self_resolve() {
    let (_dir, engine) = setup_default_engine().expect("setup");
    let agent = ActorContext::agent("agent-x", "sess-1");
    let human = ActorContext::human("thibaut");

    let task = engine
        .create_task(
            &agent,
            CreateTaskCmd {
                project_id: "default".to_string(),
                title: "Migration critique".to_string(),
                description: String::new(),
                profile: RigourProfile::Critique,
                domains: vec!["security".to_string()],
                parent_task_id: None,
                git_branch: None,
                base_commit: None,
                next_action: None,
            },
        )
        .expect("create");

    // Triage -> Plan
    let task = engine
        .transition_task(
            &agent,
            TransitionTaskCmd {
                project_id: "default".to_string(),
                task_id: task.id.clone(),
                expected_version: task.version,
                target_state: TaskState::Plan,
                next_action: None,
            },
        )
        .expect("to plan");

    // Un agent ne peut pas falsifier une preuve de porte `user_wait` (D010)
    let forged = engine.record_evidence(
        &agent,
        RecordEvidenceCmd {
            project_id: "default".to_string(),
            task_id: task.id.clone(),
            gate_id: "validation_humaine_plan".to_string(),
            kind: EvidenceKind::Manual,
            status: EvidenceStatus::Passed,
            summary: "auto-validation interdite".to_string(),
            payload_json: "{}".to_string(),
            source: EvidenceSource::Cli,
        },
    );
    // Note : on vérifie simplement le refus ForbiddenRole.
    assert!(matches!(
        forged,
        Err(DomainError::ForbiddenRole {
            role: ActorRole::Agent,
            ..
        })
    ));

    // Ouvre une attente bloquante -> la tâche passe en `en_attente_utilisateur`
    let wait = engine
        .open_wait(
            &agent,
            OpenWaitCmd {
                project_id: "default".to_string(),
                task_id: Some(task.id.clone()),
                kind: WaitKind::Validation,
                blocking: true,
                prompt: "Valides-tu le plan de migration critique ?".to_string(),
                options_json: None,
            },
        )
        .expect("open wait");
    assert_eq!(wait.status, WaitStatus::Open);

    let paused = engine.get_task("default", &task.id).expect("get paused");
    assert_eq!(paused.state, TaskState::EnAttenteUtilisateur);
    assert_eq!(paused.previous_state, Some(TaskState::Plan));

    // L'agent ne peut pas résoudre lui-même une user_wait bloquante (D010)
    let agent_resolve = engine.resolve_wait(
        &agent,
        ResolveWaitCmd {
            project_id: "default".to_string(),
            wait_id: wait.id.clone(),
            resolution_note: "tentative agent".to_string(),
            satisfies_gate_id: Some("validation_humaine_plan".to_string()),
        },
    );
    assert!(matches!(
        agent_resolve,
        Err(DomainError::ForbiddenRole {
            role: ActorRole::Agent,
            ..
        })
    ));

    // Reprise directe refusée tant que l'attente bloquante est ouverte
    let early_resume = engine.transition_task(
        &agent,
        TransitionTaskCmd {
            project_id: "default".to_string(),
            task_id: paused.id.clone(),
            expected_version: paused.version,
            target_state: TaskState::Plan,
            next_action: None,
        },
    );
    assert!(matches!(
        early_resume,
        Err(DomainError::BlockingWaitsOpen { .. })
    ));

    // Résolution par l'humain -> reprise automatique de `plan` + validation de `validation_humaine_plan`
    let resolved = engine
        .resolve_wait(
            &human,
            ResolveWaitCmd {
                project_id: "default".to_string(),
                wait_id: wait.id,
                resolution_note: "Plan approuvé".to_string(),
                satisfies_gate_id: Some("validation_humaine_plan".to_string()),
            },
        )
        .expect("human resolve");
    assert_eq!(resolved.status, WaitStatus::Resolved);
    assert_eq!(resolved.resolved_by_role, Some(ActorRole::Human));

    let resumed = engine.get_task("default", &task.id).expect("get resumed");
    assert_eq!(resumed.state, TaskState::Plan);
    assert_eq!(resumed.previous_state, None);
}

#[test]
fn multi_agent_optimistic_lock_and_owner_session_prevent_conflicts() {
    let (_dir, engine) = setup_default_engine().expect("setup");
    let human = ActorContext::human("thibaut");
    let agent_a = ActorContext::agent("agent-a", "sess-a");
    let agent_b = ActorContext::agent("agent-b", "sess-b");

    let task = engine
        .create_task(
            &human,
            CreateTaskCmd {
                project_id: "default".to_string(),
                title: "Tâche concurrente".to_string(),
                description: String::new(),
                profile: RigourProfile::Leger,
                domains: vec![],
                parent_task_id: None,
                git_branch: None,
                base_commit: None,
                next_action: None,
            },
        )
        .expect("create");
    assert_eq!(task.owner_session, None);

    // Agent A revendique la tâche (v1 -> v2)
    let claimed = engine
        .claim_task(
            &agent_a,
            ClaimTaskCmd {
                project_id: "default".to_string(),
                task_id: task.id.clone(),
                expected_version: 1,
                session_id: "sess-a".to_string(),
                takeover: false,
                takeover_reason: None,
            },
        )
        .expect("claim a");
    assert_eq!(claimed.version, 2);
    assert_eq!(claimed.owner_session.as_deref(), Some("sess-a"));

    // Agent B avec ancienne version (v1) -> conflit de verrou optimiste
    let stale = engine.claim_task(
        &agent_b,
        ClaimTaskCmd {
            project_id: "default".to_string(),
            task_id: task.id.clone(),
            expected_version: 1,
            session_id: "sess-b".to_string(),
            takeover: false,
            takeover_reason: None,
        },
    );
    assert!(matches!(
        stale,
        Err(DomainError::OptimisticLockConflict {
            expected_version: 1,
            actual_version: 2,
            ..
        })
    ));

    // Agent B avec bonne version (v2) mais tâche détenue par sess-a -> refusé
    let stolen = engine.transition_task(
        &agent_b,
        TransitionTaskCmd {
            project_id: "default".to_string(),
            task_id: task.id.clone(),
            expected_version: 2,
            target_state: TaskState::Plan,
            next_action: None,
        },
    );
    assert!(matches!(
        stolen,
        Err(DomainError::TaskOwnedByAnotherSession { ref current_owner, .. }) if current_owner == "sess-a"
    ));

    // Agent A libère (v2 -> v3), Agent B peut ensuite prendre la main (v3 -> v4)
    let released = engine
        .release_task(
            &agent_a,
            ReleaseTaskCmd {
                project_id: "default".to_string(),
                task_id: task.id.clone(),
                expected_version: 2,
            },
        )
        .expect("release a");
    assert_eq!(released.owner_session, None);

    let claimed_b = engine
        .claim_task(
            &agent_b,
            ClaimTaskCmd {
                project_id: "default".to_string(),
                task_id: task.id,
                expected_version: released.version,
                session_id: "sess-b".to_string(),
                takeover: false,
                takeover_reason: None,
            },
        )
        .expect("claim b");
    assert_eq!(claimed_b.owner_session.as_deref(), Some("sess-b"));
}

#[test]
fn isolates_tasks_waits_and_audit_strictly_by_project_id() {
    let dir = tempdir().expect("tempdir");
    let packs_root = dir.path().join("packs");
    let proto_src = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs/default/protocols.yaml");
    let proto_bytes = std::fs::read(&proto_src).expect("read default protocols");

    for project in ["alpha", "beta"] {
        let pdir = packs_root.join(project);
        std::fs::create_dir_all(&pdir).expect("mkdir");
        std::fs::write(
            pdir.join("pack.yaml"),
            format!(
                "version: 1\nid: {project}-v1\nproject_id: {project}\nname: Projet {project}\nfiles:\n  protocols: protocols.yaml\n"
            ),
        )
        .expect("write pack.yaml");
        std::fs::write(pdir.join("protocols.yaml"), &proto_bytes).expect("write protocols.yaml");
    }

    let db = Database::open(&dir.path().join("trimtab.db")).expect("open db");
    let packs = Arc::new(PackRegistry::load_from_path(&packs_root).expect("load packs"));
    db.sync_projects(&packs).expect("sync projects");
    let engine = ProtocolEngine::new(db, packs);

    let human = ActorContext::human("thibaut");
    let alpha_task = engine
        .create_task(
            &human,
            CreateTaskCmd {
                project_id: "alpha".to_string(),
                title: "Tâche Alpha".to_string(),
                description: String::new(),
                profile: RigourProfile::Leger,
                domains: vec![],
                parent_task_id: None,
                git_branch: None,
                base_commit: None,
                next_action: None,
            },
        )
        .expect("create alpha");

    assert!(engine.get_task("beta", &alpha_task.id).is_err());
    assert!(engine
        .list_tasks("beta", None, 50)
        .expect("beta list")
        .is_empty());
    assert_eq!(
        engine
            .list_tasks("alpha", None, 50)
            .expect("alpha list")
            .len(),
        1
    );
    assert!(engine
        .list_audit_events("beta", None, 50)
        .expect("beta audit")
        .is_empty());
}

#[test]
fn project_audit_journal_returns_the_most_recent_events_first() {
    let (_dir, engine) = setup_default_engine().expect("setup");
    let agent = ActorContext::agent("coder-1", "sess-a");

    let mut ids = Vec::new();
    for n in 1..=7 {
        let task = engine
            .create_task(
                &agent,
                CreateTaskCmd {
                    project_id: "default".to_string(),
                    title: format!("Tâche {n}"),
                    description: String::new(),
                    profile: RigourProfile::Leger,
                    domains: Vec::new(),
                    parent_task_id: None,
                    git_branch: None,
                    base_commit: None,
                    next_action: None,
                },
            )
            .expect("create task");
        ids.push(task.id);
    }

    // Journal du projet borné à 3 : les trois dernières créations, la plus récente en tête.
    let recent = engine
        .list_audit_events("default", None, 3)
        .expect("journal du projet");
    let entities: Vec<&str> = recent.iter().map(|e| e.entity_id.as_str()).collect();
    assert_eq!(entities, [&ids[6], &ids[5], &ids[4]]);
    assert!(recent.windows(2).all(|w| w[0].id > w[1].id));

    // Historique d'une entité : toujours chronologique.
    let claimed = engine
        .claim_task(
            &agent,
            ClaimTaskCmd {
                project_id: "default".to_string(),
                task_id: ids[0].clone(),
                expected_version: 1,
                session_id: "sess-a".to_string(),
                takeover: false,
                takeover_reason: None,
            },
        )
        .expect("claim");
    assert_eq!(claimed.version, 2);
    let history = engine
        .list_audit_events("default", Some(&ids[0]), 10)
        .expect("historique de la tâche");
    let actions: Vec<&str> = history.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(actions, ["task_created", "task_claimed"]);
}
