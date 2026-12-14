use std::path::PathBuf;

use clap::Subcommand;

use crate::cli::bootstrap::{render_bootstrap_markdown, write_bootstrap_files, BootstrapTarget};
use crate::codegraph::CodeGraphEngine;
use crate::domain::{
    ActorContext, AmendTaskCmd, CancelTaskCmd, CaptureInboxCmd, ClaimTaskCmd, CloseReason,
    CreateTaskCmd, EvidenceKind, EvidenceSource, EvidenceStatus, InboxStatus, OpenWaitCmd,
    PromoteInboxCmd, ProtocolEngine, PushUrgentCmd, RecordEvidenceCmd, RejectWaitCmd,
    ReleaseTaskCmd, ResolveWaitCmd, RigourProfile, TaskState, TransitionTaskCmd, WaitKind,
};

#[derive(Debug, Subcommand)]
pub enum TaskSubcommand {
    /// Crée une nouvelle tâche dans l'état `triage`.
    Create {
        #[arg(long, default_value = "default")]
        project: String,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long, default_value = "standard")]
        profile: String,
        #[arg(long = "domain")]
        domains: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Liste les tâches d'un projet (mode résumé par défaut, `--full` pour les descriptions).
    List {
        #[arg(long, default_value = "default")]
        project: String,
        #[arg(long)]
        state: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        full: bool,
        #[arg(long)]
        json: bool,
    },
    /// Affiche le paquet JSON Just-In-Time d'une tâche.
    Context {
        #[arg(long, default_value = "default")]
        project: String,
        task_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Revendique une tâche pour une session (`--takeover --reason` pour reprendre une session morte).
    Claim {
        #[arg(long, default_value = "default")]
        project: String,
        task_id: String,
        #[arg(long)]
        version: i64,
        #[arg(long)]
        session: String,
        #[arg(long)]
        takeover: bool,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Libère la session propriétaire d'une tâche.
    Release {
        #[arg(long, default_value = "default")]
        project: String,
        task_id: String,
        #[arg(long)]
        version: i64,
        #[arg(long)]
        json: bool,
    },
    /// Annule une tâche ou la marque comme doublon (état terminal `annulee`, D021).
    Cancel {
        #[arg(long, default_value = "default")]
        project: String,
        task_id: String,
        #[arg(long)]
        version: i64,
        #[arg(long, default_value = "cancelled")]
        close_reason: String,
        #[arg(long, default_value = "")]
        reason: String,
        #[arg(long)]
        duplicate_of: Option<String>,
        #[arg(long)]
        as_human: bool,
        #[arg(long)]
        json: bool,
    },
    /// Amende une tâche active.
    Amend {
        #[arg(long, default_value = "default")]
        project: String,
        task_id: String,
        #[arg(long)]
        version: i64,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        next_action: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Urgence Push : suspend la tâche parent et crée une tâche urgente liée.
    Urgent {
        #[arg(long, default_value = "default")]
        project: String,
        parent_task_id: String,
        #[arg(long)]
        version: i64,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "standard")]
        profile: String,
        #[arg(long)]
        next_action: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Enregistre une preuve sur une porte.
    Evidence {
        #[arg(long, default_value = "default")]
        project: String,
        task_id: String,
        #[arg(long)]
        gate: String,
        #[arg(long, default_value = "test")]
        kind: String,
        #[arg(long, default_value = "passed")]
        status: String,
        #[arg(long, default_value = "")]
        summary: String,
        #[arg(long)]
        as_human: bool,
        #[arg(long)]
        json: bool,
    },
    /// Fait évoluer l'état d'une tâche (vérification des portes et attentes).
    Transition {
        #[arg(long, default_value = "default")]
        project: String,
        task_id: String,
        #[arg(long)]
        version: i64,
        #[arg(long)]
        to: String,
        #[arg(long)]
        next_action: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum WaitSubcommand {
    /// Ouvre une attente utilisateur.
    Open {
        #[arg(long, default_value = "default")]
        project: String,
        #[arg(long)]
        task: Option<String>,
        #[arg(long, default_value = "validation")]
        kind: String,
        #[arg(long, default_value_t = true)]
        blocking: bool,
        #[arg(long)]
        prompt: String,
        #[arg(long)]
        json: bool,
    },
    /// Liste les attentes ouvertes d'un projet.
    List {
        #[arg(long, default_value = "default")]
        project: String,
        #[arg(long)]
        task: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Résout une attente utilisateur (`--as-human` requis si bloquante, D010).
    Resolve {
        #[arg(long, default_value = "default")]
        project: String,
        wait_id: String,
        #[arg(long, default_value = "")]
        note: String,
        #[arg(long)]
        satisfies_gate: Option<String>,
        #[arg(long)]
        as_human: bool,
        #[arg(long)]
        json: bool,
    },
    /// Refuse une attente utilisateur avec motif (`--as-human` requis si bloquante, D010/D021).
    Reject {
        #[arg(long, default_value = "default")]
        project: String,
        wait_id: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        as_human: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum InboxSubcommand {
    /// Capture rapidement une idée ou demande annexe.
    Add {
        #[arg(long, default_value = "default")]
        project: String,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        body: String,
        #[arg(long)]
        json: bool,
    },
    /// Liste l'Inbox d'un projet.
    List {
        #[arg(long, default_value = "default")]
        project: String,
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Promeut un élément Inbox en nouvelle tâche.
    Promote {
        #[arg(long, default_value = "default")]
        project: String,
        item_id: String,
        #[arg(long, default_value = "standard")]
        profile: String,
        #[arg(long)]
        json: bool,
    },
    /// Écarte un élément Inbox.
    Dismiss {
        #[arg(long, default_value = "default")]
        project: String,
        item_id: String,
        #[arg(long)]
        json: bool,
    },
}

/// Garde-fou D010 : lorsque OIDC est actif (`TRIMTAB_OIDC_ISSUER`), l'option `--as-human`
/// en écriture SQLite directe est strictement refusée afin d'imposer l'API HTTP avec jeton OIDC vérifié.
pub fn reject_cli_human_bypass_if_oidc(oidc_enabled: bool, as_human: bool) -> Result<(), String> {
    if oidc_enabled && as_human {
        return Err(
            "action refusée (D010) : --as-human en accès SQLite direct est interdit lorsque TRIMTAB_OIDC_ISSUER est actif ; utilisez l'API HTTP avec un jeton Bearer OIDC vérifié".to_string(),
        );
    }
    Ok(())
}

pub fn handle_task_cmd(
    engine: &ProtocolEngine,
    codegraph: &CodeGraphEngine,
    actor: &ActorContext,
    oidc_enabled: bool,
    sub: TaskSubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match sub {
        TaskSubcommand::Create {
            project,
            title,
            description,
            profile,
            domains,
            json,
        } => {
            let profile = parse_profile(&profile)?;
            let task = engine.create_task(
                actor,
                CreateTaskCmd {
                    project_id: project,
                    title,
                    description,
                    profile,
                    domains,
                    parent_task_id: None,
                    git_branch: None,
                    base_commit: None,
                    next_action: None,
                },
            )?;
            print_val(&task, json, |t| {
                format!(
                    "Tâche créée : {} [{} | {} | v{}] {}",
                    t.id,
                    t.profile.as_str(),
                    t.state.as_str(),
                    t.version,
                    t.title
                )
            })
        }
        TaskSubcommand::List {
            project,
            state,
            limit,
            full,
            json,
        } => {
            let state_filter = match state {
                Some(raw) => Some(parse_state(&raw)?),
                None => None,
            };
            if full {
                let tasks = engine.list_tasks(&project, state_filter, limit)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&tasks)?);
                } else if tasks.is_empty() {
                    println!("Aucune tâche dans le projet '{project}'.");
                } else {
                    for t in tasks {
                        println!(
                            "{} [{} | {} | v{}] {}",
                            t.id,
                            t.state.as_str(),
                            t.profile.as_str(),
                            t.version,
                            t.title
                        );
                    }
                }
            } else {
                let tasks = engine.list_tasks_summary(&project, state_filter, limit)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&tasks)?);
                } else if tasks.is_empty() {
                    println!("Aucune tâche dans le projet '{project}'.");
                } else {
                    for t in tasks {
                        let waits_tag = if t.open_waits_count > 0 {
                            format!(" | {} attente(s)", t.open_waits_count)
                        } else {
                            String::new()
                        };
                        println!(
                            "{} [{} | {} | v{}{}] {}",
                            t.id,
                            t.state.as_str(),
                            t.profile.as_str(),
                            t.version,
                            waits_tag,
                            t.title
                        );
                    }
                }
            }
            Ok(())
        }
        TaskSubcommand::Context {
            project,
            task_id,
            json,
        } => {
            let mut packet = engine.build_task_context(&project, &task_id)?;
            codegraph.enrich_task_context(&mut packet);
            if json {
                println!("{}", serde_json::to_string_pretty(&packet)?);
            } else {
                println!(
                    "Contexte JIT {} [{} | v{}] — {} règle(s), {} attente(s) bloquante(s)",
                    packet.task.id,
                    packet.task.state.as_str(),
                    packet.task.version,
                    packet.rules.len(),
                    packet.blocking_waits.len()
                );
            }
            Ok(())
        }
        TaskSubcommand::Claim {
            project,
            task_id,
            version,
            session,
            takeover,
            reason,
            json,
        } => {
            let task = engine.claim_task(
                actor,
                ClaimTaskCmd {
                    project_id: project,
                    task_id,
                    expected_version: version,
                    session_id: session,
                    takeover,
                    takeover_reason: reason,
                },
            )?;
            print_val(&task, json, |t| {
                format!(
                    "Tâche revendiquée : {} (v{}, session={:?})",
                    t.id, t.version, t.owner_session
                )
            })
        }
        TaskSubcommand::Release {
            project,
            task_id,
            version,
            json,
        } => {
            let task = engine.release_task(
                actor,
                ReleaseTaskCmd {
                    project_id: project,
                    task_id,
                    expected_version: version,
                },
            )?;
            print_val(&task, json, |t| {
                format!("Tâche libérée : {} (v{})", t.id, t.version)
            })
        }
        TaskSubcommand::Cancel {
            project,
            task_id,
            version,
            close_reason,
            reason,
            duplicate_of,
            as_human,
            json,
        } => {
            reject_cli_human_bypass_if_oidc(oidc_enabled, as_human)?;
            let eff = if as_human {
                ActorContext::human(&actor.actor)
            } else {
                actor.clone()
            };
            let parsed_reason = CloseReason::from_str_slug(&close_reason).ok_or_else(|| {
                format!("close_reason inconnu : '{close_reason}' (cancelled, duplicate, obsolete)")
            })?;
            let task = engine.cancel_task(
                &eff,
                CancelTaskCmd {
                    project_id: project,
                    task_id,
                    expected_version: version,
                    close_reason: parsed_reason,
                    reason,
                    duplicate_of,
                },
            )?;
            print_val(&task, json, |t| {
                format!(
                    "Tâche annulée : {} [{} | {:?} | v{}]",
                    t.id,
                    t.state.as_str(),
                    t.close_reason,
                    t.version
                )
            })
        }
        TaskSubcommand::Amend {
            project,
            task_id,
            version,
            title,
            note,
            next_action,
            json,
        } => {
            let task = engine.amend_task(
                actor,
                AmendTaskCmd {
                    project_id: project,
                    task_id,
                    expected_version: version,
                    title,
                    description_append: note,
                    domains: None,
                    git_branch: None,
                    base_commit: None,
                    next_action,
                },
            )?;
            print_val(&task, json, |t| {
                format!("Tâche amendée : {} (v{})", t.id, t.version)
            })
        }
        TaskSubcommand::Urgent {
            project,
            parent_task_id,
            version,
            title,
            profile,
            next_action,
            json,
        } => {
            let urgent_profile = parse_profile(&profile)?;
            let (parent, urgent) = engine.push_urgent_task(
                actor,
                PushUrgentCmd {
                    project_id: project,
                    parent_task_id,
                    parent_expected_version: version,
                    parent_git_branch: None,
                    parent_base_commit: None,
                    parent_next_action: next_action,
                    urgent_title: title,
                    urgent_description: String::new(),
                    urgent_profile,
                    urgent_domains: vec![],
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "suspended_parent": parent,
                        "urgent_task": urgent
                    }))?
                );
            } else {
                println!(
                    "Parent {} suspendue (v{}) -> urgence {} créée.",
                    parent.id, parent.version, urgent.id
                );
            }
            Ok(())
        }
        TaskSubcommand::Evidence {
            project,
            task_id,
            gate,
            kind,
            status,
            summary,
            as_human,
            json,
        } => {
            reject_cli_human_bypass_if_oidc(oidc_enabled, as_human)?;
            let effective = if as_human {
                ActorContext::human(&actor.actor)
            } else {
                actor.clone()
            };
            let ev_kind = EvidenceKind::from_str_slug(&kind)
                .ok_or_else(|| format!("type de preuve invalide : '{kind}'"))?;
            let ev_status = EvidenceStatus::from_str_slug(&status)
                .ok_or_else(|| format!("statut de preuve invalide : '{status}'"))?;
            let ev = engine.record_evidence(
                &effective,
                RecordEvidenceCmd {
                    project_id: project,
                    task_id,
                    gate_id: gate,
                    kind: ev_kind,
                    status: ev_status,
                    summary,
                    payload_json: "{}".to_string(),
                    source: EvidenceSource::Cli,
                },
            )?;
            print_val(&ev, json, |e| {
                format!(
                    "Preuve #{} enregistrée : porte={} statut={}",
                    e.id,
                    e.gate_id,
                    e.status.as_str()
                )
            })
        }
        TaskSubcommand::Transition {
            project,
            task_id,
            version,
            to,
            next_action,
            json,
        } => {
            let target_state = parse_state(&to)?;
            let task = engine.transition_task(
                actor,
                TransitionTaskCmd {
                    project_id: project,
                    task_id,
                    expected_version: version,
                    target_state,
                    next_action,
                },
            )?;
            print_val(&task, json, |t| {
                format!(
                    "Transition OK : {} -> {} (v{})",
                    t.id,
                    t.state.as_str(),
                    t.version
                )
            })
        }
    }
}

pub fn handle_wait_cmd(
    engine: &ProtocolEngine,
    actor: &ActorContext,
    oidc_enabled: bool,
    sub: WaitSubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match sub {
        WaitSubcommand::Open {
            project,
            task,
            kind,
            blocking,
            prompt,
            json,
        } => {
            let wait_kind = WaitKind::from_str_slug(&kind)
                .ok_or_else(|| format!("type d'attente invalide : '{kind}'"))?;
            let wait = engine.open_wait(
                actor,
                OpenWaitCmd {
                    project_id: project,
                    task_id: task,
                    kind: wait_kind,
                    blocking,
                    prompt,
                    options_json: None,
                },
            )?;
            print_val(&wait, json, |w| {
                format!("Attente ouverte : {} ({})", w.id, w.kind.as_str())
            })
        }
        WaitSubcommand::List {
            project,
            task,
            json,
        } => {
            let waits = engine.list_open_waits(&project, task.as_deref(), 50)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&waits)?);
            } else if waits.is_empty() {
                println!("Aucune attente ouverte.");
            } else {
                for w in waits {
                    println!(
                        "{} [{} | blocking={}] {}",
                        w.id,
                        w.kind.as_str(),
                        w.blocking,
                        w.prompt
                    );
                }
            }
            Ok(())
        }
        WaitSubcommand::Resolve {
            project,
            wait_id,
            note,
            satisfies_gate,
            as_human,
            json,
        } => {
            reject_cli_human_bypass_if_oidc(oidc_enabled, as_human)?;
            let effective = if as_human {
                ActorContext::human(&actor.actor)
            } else {
                actor.clone()
            };
            let wait = engine.resolve_wait(
                &effective,
                ResolveWaitCmd {
                    project_id: project,
                    wait_id,
                    resolution_note: note,
                    satisfies_gate_id: satisfies_gate,
                },
            )?;
            print_val(&wait, json, |w| format!("Attente résolue : {}", w.id))
        }
        WaitSubcommand::Reject {
            project,
            wait_id,
            reason,
            as_human,
            json,
        } => {
            reject_cli_human_bypass_if_oidc(oidc_enabled, as_human)?;
            let effective = if as_human {
                ActorContext::human(&actor.actor)
            } else {
                actor.clone()
            };
            let wait = engine.reject_wait(
                &effective,
                RejectWaitCmd {
                    project_id: project,
                    wait_id,
                    reason,
                },
            )?;
            print_val(&wait, json, |w| format!("Attente refusée : {}", w.id))
        }
    }
}

pub fn handle_inbox_cmd(
    engine: &ProtocolEngine,
    actor: &ActorContext,
    sub: InboxSubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match sub {
        InboxSubcommand::Add {
            project,
            title,
            body,
            json,
        } => {
            let item = engine.capture_inbox(
                actor,
                CaptureInboxCmd {
                    project_id: project,
                    title,
                    body,
                    source: "cli".to_string(),
                },
            )?;
            print_val(&item, json, |i| {
                format!("Inbox capturé : {} — {}", i.id, i.title)
            })
        }
        InboxSubcommand::List {
            project,
            status,
            json,
        } => {
            let filter = match status {
                Some(raw) => Some(
                    InboxStatus::from_str_slug(&raw)
                        .ok_or_else(|| format!("statut Inbox invalide : '{raw}'"))?,
                ),
                None => None,
            };
            let items = engine.list_inbox(&project, filter, 50)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if items.is_empty() {
                println!("Inbox vide.");
            } else {
                for i in items {
                    println!("{} [{}] {}", i.id, i.status.as_str(), i.title);
                }
            }
            Ok(())
        }
        InboxSubcommand::Promote {
            project,
            item_id,
            profile,
            json,
        } => {
            let profile = parse_profile(&profile)?;
            let (item, task) = engine.promote_inbox(
                actor,
                PromoteInboxCmd {
                    project_id: project,
                    item_id,
                    profile,
                    domains: vec![],
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "item": item,
                        "task": task
                    }))?
                );
            } else {
                println!("Inbox {} promu en tâche {}.", item.id, task.id);
            }
            Ok(())
        }
        InboxSubcommand::Dismiss {
            project,
            item_id,
            json,
        } => {
            let item = engine.dismiss_inbox(actor, &project, &item_id)?;
            print_val(&item, json, |i| format!("Inbox écarté : {}", i.id))
        }
    }
}

pub fn handle_bootstrap_cmd(
    project: &str,
    api_url: &str,
    target: &str,
    write_dir: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let parsed_target = BootstrapTarget::from_str_slug(target).ok_or_else(|| {
        format!("cible bootstrap invalide : '{target}' (attendu: agents|claude|all)")
    })?;
    match write_dir {
        Some(dir) => {
            let files = write_bootstrap_files(&dir, project, api_url, parsed_target)?;
            for path in files {
                println!("Fichier bootstrap généré : {}", path.display());
            }
        }
        None => {
            println!("{}", render_bootstrap_markdown(project, api_url));
        }
    }
    Ok(())
}

fn parse_profile(raw: &str) -> Result<RigourProfile, String> {
    RigourProfile::from_str_slug(raw)
        .ok_or_else(|| format!("profil invalide : '{raw}' (attendu: leger|standard|critique)"))
}

fn parse_state(raw: &str) -> Result<TaskState, String> {
    TaskState::from_str_slug(raw).ok_or_else(|| format!("état invalide : '{raw}'"))
}

fn print_val<T: serde::Serialize>(
    value: &T,
    json: bool,
    human_fmt: impl FnOnce(&T) -> String,
) -> Result<(), Box<dyn std::error::Error>> {
    if json {
        println!("{}", serde_json::to_string_pretty(value)?);
    } else {
        println!("{}", human_fmt(value));
    }
    Ok(())
}
