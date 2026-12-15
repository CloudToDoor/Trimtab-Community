pub mod advisor;
pub mod backup;
pub mod bootstrap;
pub mod design;
pub mod doctor;
pub mod fleet;
pub mod forge;
pub mod graph;
pub mod handlers;
pub mod init;
pub mod memory;
pub mod radar;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use serde::Serialize;
use tracing::{info, warn};

use crate::advisor::AdvisorEngine;
use crate::api::{router, AppState};
use crate::cli::advisor::{handle_advisor_cmd, AdvisorSubcommand};
use crate::cli::backup::{handle_backup_cmd, handle_restore_cmd, BackupArgs, RestoreArgs};
use crate::cli::design::{handle_design_cmd, DesignSubcommand};
use crate::cli::doctor::{handle_doctor_cmd, DoctorArgs};
use crate::cli::fleet::{handle_enroll_cmd, handle_fleet_cmd, EnrollArgs, FleetSubcommand};
use crate::cli::forge::{handle_repo_cmd, RepoSubcommand};
use crate::cli::graph::{handle_graph_cmd, GraphSubcommand};
use crate::cli::handlers::{
    handle_bootstrap_cmd, handle_inbox_cmd, handle_task_cmd, handle_wait_cmd,
    reject_cli_human_bypass_if_oidc, InboxSubcommand, TaskSubcommand, WaitSubcommand,
};
use crate::cli::init::{handle_init_cmd, InitArgs};
use crate::cli::memory::{handle_memory_cmd, MemorySubcommand};
use crate::cli::radar::{
    handle_radar_cmd, handle_resources_cmd, RadarSubcommand, ResourcesSubcommand,
};
use crate::codegraph::{CodeGraphEngine, MemoryEngine};
use crate::config::AppConfig;
use crate::design::DesignEngine;
use crate::domain::{ActorContext, ProtocolEngine};
use crate::fleet::client::spawn_bridge_sync_worker;
use crate::fleet::FleetEngine;
use crate::forge::{spawn_replication_worker, ForgeEngine};
use crate::licensing::{flags, license_from_env, LicenseStatus};
use crate::pack::{PackRegistry, PackStore};
use crate::radar::RadarEngine;
use crate::reporting::github::GithubPublisher;
use crate::security::OidcConfig;
use crate::storage::Database;

#[derive(Debug, Parser)]
#[command(
    name = "trimtab",
    version,
    about = "Moteur multi-projets de protocole, graphe de code et réplication multi-forges"
)]
pub struct Cli {
    #[arg(long, env = "TRIMTAB_BIND", default_value = "0.0.0.0:7420")]
    pub bind: SocketAddr,

    #[arg(long, env = "TRIMTAB_DB_PATH", default_value = "./data/trimtab.db")]
    pub db_path: PathBuf,

    #[arg(long, env = "TRIMTAB_PACKS_DIR", default_value = "./packs")]
    pub packs_dir: PathBuf,

    #[arg(long, env = "TRIMTAB_WORK_DIR", default_value = "/tmp/trimtab-work")]
    pub work_dir: PathBuf,

    #[arg(long, env = "TRIMTAB_QDRANT_URL", default_value = "http://qdrant:6333")]
    pub qdrant_url: String,

    #[arg(long, env = "TRIMTAB_LLM_MODE", default_value = "off")]
    pub llm_mode: String,

    /// Période en secondes du worker Tokio de retries de réplication (0 = désactivé).
    #[arg(long, env = "TRIMTAB_REPLICATION_POLL_SECS", default_value_t = 30)]
    pub replication_poll_secs: u64,

    #[arg(long, env = "TRIMTAB_OIDC_ISSUER")]
    pub oidc_issuer: Option<String>,

    #[arg(long, env = "TRIMTAB_OIDC_JWKS_URL")]
    pub oidc_jwks_url: Option<String>,

    #[arg(long, env = "TRIMTAB_OIDC_CLIENT_ID")]
    pub oidc_client_id: Option<String>,

    #[arg(long, env = "TRIMTAB_OIDC_AUDIENCE")]
    pub oidc_audience: Option<String>,

    #[arg(
        long,
        env = "TRIMTAB_OIDC_SCOPES",
        default_value = "openid profile email"
    )]
    pub oidc_scopes: String,

    #[arg(long, env = "TRIMTAB_OIDC_ROLE_CLAIM", default_value = "roles")]
    pub oidc_role_claim: String,

    #[arg(long, env = "TRIMTAB_OIDC_HUMAN_ROLE", default_value = "human")]
    pub oidc_human_role: String,

    #[arg(long, env = "TRIMTAB_OIDC_AGENT_ROLE", default_value = "agent")]
    pub oidc_agent_role: String,

    /// Claim OIDC listant les groupes de l'utilisateur (V1.8.1).
    #[arg(long, env = "TRIMTAB_OIDC_GROUPS_CLAIM", default_value = "groups")]
    pub oidc_groups_claim: String,

    /// Groupe autorisé à administrer les fonctionnalités de l'instance (V1.8.1).
    #[arg(long, env = "TRIMTAB_ADMIN_GROUP", default_value = "administrateur")]
    pub admin_group: String,

    #[arg(long, env = "TRIMTAB_ACTOR", default_value = "cli-user")]
    pub actor: String,

    #[arg(long, env = "TRIMTAB_SESSION")]
    pub session: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Démarre le serveur HTTP (API, OpenAPI, MCP et Micro-UI).
    Serve,
    /// Valide la syntaxe et les manifestes de tous les packs projets chargés.
    ValidatePack {
        #[arg(long)]
        json: bool,
    },
    /// Vérifie l'état local (SQLite WAL multi-projets + packs chargés).
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Gère le cycle de vie des tâches et le paquet JSON Just-In-Time.
    Task {
        #[command(subcommand)]
        sub: TaskSubcommand,
    },
    /// Gère la Boîte d'attentes utilisateur.
    Wait {
        #[command(subcommand)]
        sub: WaitSubcommand,
    },
    /// Gère l'Inbox de capture rapide.
    Inbox {
        #[command(subcommand)]
        sub: InboxSubcommand,
    },
    /// Interroge ou ré-indexe le graphe de code managé par Trimtab.
    Graph {
        #[command(subcommand)]
        sub: GraphSubcommand,
    },
    /// Indexe et interroge la mémoire vectorielle Qdrant (vault Obsidian + code).
    Memory {
        #[command(subcommand)]
        sub: MemorySubcommand,
    },
    /// Supervise et déclenche la réplication événementielle des dépôts Git.
    Repo {
        #[command(subcommand)]
        sub: RepoSubcommand,
    },
    /// Sollicite le conseiller cognitif en lecture seule (Pilier 3).
    Advisor {
        #[command(subcommand)]
        sub: AdvisorSubcommand,
    },
    /// Consulte et recherche dans le catalogue de ressources du projet (`resources.yaml`).
    Resources {
        #[command(subcommand)]
        sub: ResourcesSubcommand,
    },
    /// Gère l'Agent de Veille Technologique (« Tech Radar », Pilier 3 advisory_only).
    Radar {
        #[command(subcommand)]
        sub: RadarSubcommand,
    },
    /// Pilote le studio de design vectoriel local-first OpenPencil (D016).
    Design {
        #[command(subcommand)]
        sub: DesignSubcommand,
    },
    /// Génère les fichiers bootstrap minimalistes (`AGENTS.md`, `CLAUDE.md`).
    Bootstrap {
        #[arg(long, default_value = "default")]
        project: String,
        #[arg(long, default_value = "http://127.0.0.1:7420")]
        api_url: String,
        #[arg(long, default_value = "agents")]
        target: String,
        #[arg(long)]
        write_dir: Option<PathBuf>,
    },
    /// Initialise `.env`, un pack projet `packs/<projet>/` et un guide Zitadel/OpenBao prêt à copier.
    Init(InitArgs),
    /// Exécute un auto-diagnostic complet (SQLite WAL, packs, Qdrant, inférence, OIDC/JWKS, secrets, Git/SSH).
    Doctor(DoctorArgs),
    /// Sauvegarde atomiquement à chaud la base SQLite WAL (`VACUUM INTO`), `/data/packs` et un export JSON portable.
    Backup(BackupArgs),
    /// Restaure atomiquement une sauvegarde Trimtab (dossier bundle, fichier JSON ou base SQLite).
    Restore(RestoreArgs),
    /// Recharge à chaud les packs YAML d'une instance Trimtab active via son API HTTP (D021, A8=a).
    ReloadPacks {
        #[arg(long, default_value = "http://127.0.0.1:7420")]
        api_url: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, env = "TRIMTAB_AUTH_TOKEN")]
        token: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Enrôle cette instance standalone auprès d'un serveur Trimtab Bridge (RFC-0002, D024).
    Enroll(EnrollArgs),
    /// Inspecte l'état Trimtab Bridge ou génère/signe/vérifie un Policy Bundle Ed25519 (RFC-0002).
    Fleet {
        #[command(subcommand)]
        sub: FleetSubcommand,
    },
}

#[derive(Debug, Serialize)]
struct ProjectStatusItem {
    project_id: String,
    pack_id: String,
    pack_sha256: String,
    qdrant_prefix: String,
    yaml_files: Vec<String>,
}

#[derive(Debug, Serialize)]
struct StatusOutput {
    version: &'static str,
    db_path: String,
    db_journal_mode: String,
    foreign_keys: bool,
    migrations: Vec<String>,
    oidc_enabled: bool,
    projects: Vec<ProjectStatusItem>,
    qdrant_url: String,
    llm_mode: String,
    onnx_feature_enabled: bool,
}

pub async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let oidc_enabled = cli
        .oidc_issuer
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);

    let config = AppConfig {
        bind: cli.bind,
        db_path: cli.db_path,
        packs_dir: cli.packs_dir,
        work_dir: cli.work_dir,
        qdrant_url: cli.qdrant_url,
        llm_mode: cli.llm_mode,
        oidc: OidcConfig {
            enabled: oidc_enabled,
            issuer_url: cli.oidc_issuer,
            jwks_url: cli.oidc_jwks_url,
            client_id: cli.oidc_client_id.filter(|s| !s.trim().is_empty()),
            audience: cli.oidc_audience,
            scopes: cli.oidc_scopes,
            role_claim: cli.oidc_role_claim,
            human_role_value: cli.oidc_human_role,
            agent_role_value: cli.oidc_agent_role,
            groups_claim: cli.oidc_groups_claim,
            admin_group: cli.admin_group,
        },
    };

    let cli_actor = match cli.session {
        Some(sess) => ActorContext::agent(cli.actor, sess),
        None => ActorContext::agent(cli.actor, "cli-default"),
    };

    match cli.command {
        Command::ValidatePack { json } => run_validate_pack(&config, json),
        Command::Status { json } => run_status(&config, json),
        Command::Bootstrap {
            project,
            api_url,
            target,
            write_dir,
        } => handle_bootstrap_cmd(&project, &api_url, &target, write_dir),
        Command::Init(args) => handle_init_cmd(args).await,
        Command::Doctor(args) => handle_doctor_cmd(&config, args).await,
        Command::Backup(args) => handle_backup_cmd(&config, args),
        Command::Restore(args) => handle_restore_cmd(&config, args),
        Command::Task { sub } => {
            if matches!(
                sub,
                TaskSubcommand::Evidence { as_human: true, .. }
                    | TaskSubcommand::Cancel { as_human: true, .. }
            ) {
                reject_cli_human_bypass_if_oidc(config.oidc.enabled, true)?;
            }
            let e = init_engines(&config)?;
            handle_task_cmd(
                &e.protocol,
                &e.codegraph,
                &cli_actor,
                config.oidc.enabled,
                sub,
            )
        }
        Command::Wait { sub } => {
            if matches!(
                sub,
                WaitSubcommand::Resolve { as_human: true, .. }
                    | WaitSubcommand::Reject { as_human: true, .. }
            ) {
                reject_cli_human_bypass_if_oidc(config.oidc.enabled, true)?;
            }
            let e = init_engines(&config)?;
            handle_wait_cmd(&e.protocol, &cli_actor, config.oidc.enabled, sub)
        }
        Command::Inbox { sub } => {
            let e = init_engines(&config)?;
            handle_inbox_cmd(&e.protocol, &cli_actor, sub)
        }
        Command::Graph { sub } => {
            let e = init_engines(&config)?;
            handle_graph_cmd(&e.codegraph, &e.memory, &cli_actor, sub).await
        }
        Command::Memory { sub } => {
            let e = init_engines(&config)?;
            handle_memory_cmd(&e.memory, &cli_actor, sub).await
        }
        Command::Repo { sub } => {
            require_licensed_module(flags::MODULE_FORGE)?;
            let e = init_engines(&config)?;
            handle_repo_cmd(&e.forge, &cli_actor, sub).await
        }
        Command::Advisor { sub } => {
            let e = init_engines(&config)?;
            handle_advisor_cmd(&e.advisor, sub).await
        }
        Command::Resources { sub } => {
            require_licensed_module(flags::MODULE_RADAR)?;
            let e = init_engines(&config)?;
            handle_resources_cmd(&e.packs, sub)
        }
        Command::Radar { sub } => {
            require_licensed_module(flags::MODULE_RADAR)?;
            let e = init_engines(&config)?;
            handle_radar_cmd(&e.radar, &cli_actor, sub).await
        }
        Command::Design { sub } => {
            require_licensed_module(flags::MODULE_DESIGN)?;
            let e = init_engines(&config)?;
            handle_design_cmd(&e.design, &cli_actor, sub).await
        }
        Command::Serve => run_serve(config, cli.replication_poll_secs).await,
        Command::ReloadPacks {
            api_url,
            dry_run,
            token,
            json,
        } => run_reload_packs_cli(&api_url, dry_run, token.as_deref(), json).await,
        Command::Enroll(args) => handle_enroll_cmd(&config, args).await,
        Command::Fleet { sub } => handle_fleet_cmd(&config, sub),
    }
}

/// Les sous-commandes d'un module sous licence suivent la même règle que l'API et le MCP.
fn require_licensed_module(flag: &str) -> Result<(), Box<dyn std::error::Error>> {
    Ok(license_from_env()?.require_module(flag)?)
}

struct CliEngines {
    packs: PackStore,
    protocol: ProtocolEngine,
    codegraph: CodeGraphEngine,
    memory: MemoryEngine,
    forge: ForgeEngine,
    advisor: AdvisorEngine,
    radar: RadarEngine,
    design: DesignEngine,
}

fn init_engines(config: &AppConfig) -> Result<CliEngines, Box<dyn std::error::Error>> {
    let data_packs = config.data_packs_dir();
    let packs = Arc::new(PackRegistry::load_merged(
        &config.packs_dir,
        Some(&data_packs),
    )?);
    let pack_store = PackStore::new(Arc::clone(&packs));
    let db = Database::open(&config.db_path)?;
    db.sync_projects(&packs)?;
    let protocol = ProtocolEngine::new(db.clone(), pack_store.clone());
    let codegraph = CodeGraphEngine::new(db.clone(), pack_store.clone(), config.work_dir.clone());
    let memory = MemoryEngine::new(
        db.clone(),
        pack_store.clone(),
        codegraph.clone(),
        &config.qdrant_url,
    )?;
    let forge = ForgeEngine::new(
        db.clone(),
        pack_store.clone(),
        protocol.clone(),
        codegraph.clone(),
        config.work_dir.clone(),
    )?;
    let advisor = AdvisorEngine::new(pack_store.clone(), protocol.clone(), memory.clone());
    let radar = RadarEngine::new(db, pack_store.clone(), protocol.clone())?;
    let design = DesignEngine::new(pack_store.clone(), protocol.clone())?;
    Ok(CliEngines {
        packs: pack_store,
        protocol,
        codegraph,
        memory,
        forge,
        advisor,
        radar,
        design,
    })
}

fn run_validate_pack(config: &AppConfig, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let data_packs = config.data_packs_dir();
    let packs = PackRegistry::load_merged(&config.packs_dir, Some(&data_packs))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&packs)?);
    } else {
        println!("{} pack(s) projet valide(s) :", packs.len());
        for pack in packs.projects.values() {
            println!(
                "  - projet={} pack={} ({}) qdrant_prefix={} sha256={}",
                pack.project_id,
                pack.manifest.id,
                pack.manifest.name,
                pack.qdrant_prefix,
                pack.sha256.get(..12).unwrap_or(&pack.sha256)
            );
        }
    }
    Ok(())
}

fn run_status(config: &AppConfig, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let data_packs = config.data_packs_dir();
    let packs = PackRegistry::load_merged(&config.packs_dir, Some(&data_packs))?;
    let db = Database::open(&config.db_path)?;
    db.sync_projects(&packs)?;

    let projects: Vec<ProjectStatusItem> = packs
        .projects
        .values()
        .map(|p| ProjectStatusItem {
            project_id: p.project_id.clone(),
            pack_id: p.manifest.id.clone(),
            pack_sha256: p.sha256.clone(),
            qdrant_prefix: p.qdrant_prefix.clone(),
            yaml_files: p.yaml_files.clone(),
        })
        .collect();

    let out = StatusOutput {
        version: env!("CARGO_PKG_VERSION"),
        db_path: config.db_path.display().to_string(),
        db_journal_mode: db.journal_mode()?,
        foreign_keys: db.foreign_keys_enabled()?,
        migrations: db.applied_migrations()?,
        oidc_enabled: config.oidc.enabled,
        projects,
        qdrant_url: config.qdrant_url.clone(),
        llm_mode: config.llm_mode.clone(),
        onnx_feature_enabled: AppConfig::onnx_feature_enabled(),
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "Trimtab v{} | SQLite={} (WAL={}, FK={}) | Projets={} | OIDC={} | LLM={}",
            out.version,
            out.db_path,
            out.db_journal_mode,
            out.foreign_keys,
            out.projects.len(),
            out.oidc_enabled,
            out.llm_mode
        );
    }
    Ok(())
}

async fn run_serve(
    config: AppConfig,
    replication_poll_secs: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let data_packs = config.data_packs_dir();
    let packs = Arc::new(PackRegistry::load_merged(
        &config.packs_dir,
        Some(&data_packs),
    )?);
    let db_path = config.db_path.clone();
    // Licence déclarée validée avant toute écriture : une valeur inconnue arrête le démarrage.
    let license = license_from_env()?;
    let db = Database::open(&db_path)?;
    db.sync_projects(&packs)?;
    let bind = config.bind;
    let oidc_enabled = config.oidc.enabled;
    // Trimtab Bridge (RFC-0002, Lot M1) : charge le Policy Bundle signé (fichier MDM ou SQLite).
    // Fail-closed : un bundle configuré invalide/altéré ou exigeant OIDC arrête le démarrage.
    let fleet = FleetEngine::load_from_env_and_db(db.clone(), &db_path)?;
    if fleet.require_oidc() && !oidc_enabled {
        return Err(
            "la politique Trimtab Bridge impose OIDC (TRIMTAB_OIDC_ISSUER manquant)".into(),
        );
    }

    let mut state = AppState::new(Arc::new(config), db.clone(), Arc::clone(&packs))?
        .with_license(license)
        .with_fleet(fleet);
    // Publication des rapports par l'instance : seulement si l'utilisateur lui confie son jeton.
    match GithubPublisher::from_environment() {
        Ok(publisher) => state = state.with_report_publisher(publisher),
        Err(err) => warn!(error = %err, "publication GitHub par l'instance indisponible"),
    }
    let license = state.licensing.license();
    if license.status() == LicenseStatus::Expired {
        warn!(
            expires_at = license.expires_at.as_deref().unwrap_or_default(),
            "licence expirée : les modules soumis à un droit de licence sont coupés"
        );
    }
    // Version d'OpenPencil détectée une fois en tâche de fond, puis lue depuis le cache par `/healthz`.
    state.design.spawn_version_warm_up();
    // Réindexation (V1.9.0) : jobs laissés actifs par un arrêt marqués « interrompus », puis
    // planification (créneaux de nuit, revectorisation au changement de modèle).
    match state.reindex.recover_after_restart() {
        Ok(0) => {}
        Ok(n) => warn!(
            jobs = n,
            "jobs de réindexation interrompus par le redémarrage"
        ),
        Err(err) => warn!(error = %err, "reprise de l'historique de réindexation impossible"),
    }
    let scheduler_handle = state.reindex.spawn_scheduler();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let worker_handle = if replication_poll_secs > 0 {
        let licensing = state.licensing.clone();
        Some(spawn_replication_worker(
            state.forge.clone(),
            Duration::from_secs(replication_poll_secs),
            shutdown_rx.clone(),
            move || licensing.require_module(flags::MODULE_FORGE).is_ok(),
        ))
    } else {
        None
    };
    let bridge_worker = spawn_bridge_sync_worker(
        state.fleet.clone(),
        state.packs.clone(),
        state.started_at,
        shutdown_rx,
    );

    let edition = state.licensing.edition();
    let publication_mode = state.reporting.publication_mode();
    #[cfg(unix)]
    let sighup_handle = spawn_sighup_pack_reloader(state.clone());
    let app = router(state);
    let listener = tokio::net::TcpListener::bind(bind).await?;
    info!(
        bind = %bind,
        projects_count = packs.len(),
        oidc_enabled = oidc_enabled,
        replication_poll_secs = replication_poll_secs,
        edition = edition.as_str(),
        report_publication = publication_mode,
        "serveur Trimtab démarré"
    );
    if !bind.ip().is_loopback() && !oidc_enabled {
        warn!(
            bind = %bind,
            "ATTENTION SÉCURITÉ : Trimtab écoute sur une interface non-loopback sans OIDC activé. \
             Sans OIDC, les rôles (human/agent) sont auto-déclarés par en-tête HTTP : \
             exposez uniquement derrière un reverse-proxy authentifié ou activez TRIMTAB_OIDC_ISSUER."
        );
    }

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            let _ = shutdown_tx.send(true);
        })
        .await?;
    scheduler_handle.abort();
    #[cfg(unix)]
    sighup_handle.abort();

    if let Some(handle) = worker_handle {
        let _ = handle.await;
    }
    if let Some(handle) = bridge_worker {
        let _ = handle.await;
    }
    let _ = db.wal_checkpoint_truncate(&db_path);
    info!("fermeture propre SQLite WAL terminée");
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        let terminate = async {
            if let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                sig.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            _ = ctrl_c => { info!("signal SIGINT (Ctrl+C) reçu, fermeture propre de Trimtab"); }
            _ = terminate => { info!("signal SIGTERM reçu, fermeture propre de Trimtab"); }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        info!("signal d'arrêt reçu, fermeture propre de Trimtab");
    }
}

#[cfg(unix)]
fn spawn_sighup_pack_reloader(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        else {
            return;
        };
        let system = ActorContext::system("trimtab-sighup");
        while sig.recv().await.is_some() {
            let data_dir = state.config.data_packs_dir();
            match PackRegistry::load_merged(&state.config.packs_dir, Some(&data_dir)) {
                Ok(reloaded) => {
                    if let Err(err) = state.db.sync_projects(&reloaded) {
                        warn!(error = %err, "SIGHUP : échec sync_projects SQLite");
                        continue;
                    }
                    let count = reloaded.len();
                    state.packs.replace(Arc::new(reloaded));
                    state.emit_event("*", "packs", "sighup_packs_reloaded", None, &system.actor);
                    info!(
                        projects_count = count,
                        "SIGHUP : packs YAML rechargés à chaud avec succès"
                    );
                }
                Err(err) => {
                    warn!(error = %err, "SIGHUP : rechargement des packs refusé (pack invalide, état précédent conservé)");
                }
            }
        }
    })
}

async fn run_reload_packs_cli(
    api_url: &str,
    dry_run: bool,
    token: Option<&str>,
    as_json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let base = api_url.trim_end_matches('/');
    let url = if dry_run {
        format!("{base}/v1/admin/packs/reload?dry_run=true")
    } else {
        format!("{base}/v1/admin/packs/reload")
    };
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;
    let mut req = client.post(&url);
    if let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.bearer_auth(tok);
    } else {
        req = req
            .header("x-trimtab-actor", "cli-admin")
            .header("x-trimtab-role", "human");
    }
    let resp = req.send().await?;
    let status = resp.status();
    let payload: serde_json::Value = resp.json().await?;
    if !status.is_success() {
        return Err(format!("échec reload-packs (HTTP {status}) : {payload}").into());
    }
    if as_json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        let count = payload
            .get("projects_count")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        if dry_run {
            let diff = payload
                .get("diff")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            println!("Validation à blanc OK ({count} projet(s)) : {diff}");
        } else {
            println!("Packs rechargés à chaud ({count} projet(s)).");
        }
    }
    Ok(())
}
