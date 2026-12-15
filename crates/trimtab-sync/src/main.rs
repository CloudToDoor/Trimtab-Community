#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use trimtab_sync::config::{default_config_path, validate_loopback_bind};
use trimtab_sync::engine::SyncEngine;
use trimtab_sync::web::{build_router, WebState};
use trimtab_sync::windows::{
    build_target_from_windows_task, disable_windows_task, list_windows_trimtab_tasks,
    open_in_system,
};

#[derive(Parser, Debug)]
#[command(
    name = "trimtab-sync",
    version,
    about = "Compagnon local Trimtab (System Tray + UI Web locale) pour Vaults Obsidian (--git-dir) et dépôts Git"
)]
struct Cli {
    /// Chemin du fichier config.yaml (défaut : %APPDATA%\\TrimtabSync\\config.yaml ou ~/.config/trimtab-sync/config.yaml).
    #[arg(long, env = "TRIMTAB_SYNC_CONFIG", global = true)]
    config: Option<PathBuf>,

    /// Adresse d'écoute locale (strictement loopback, défaut : 127.0.0.1:7421).
    #[arg(long, env = "TRIMTAB_SYNC_BIND", global = true)]
    bind: Option<String>,

    /// Mode sans icône System Tray (serveur HTTP local + synchro en avant-plan).
    #[arg(long, global = true)]
    headless: bool,

    /// Ouvre automatiquement l'interface Web locale au lancement.
    #[arg(long, global = true)]
    open: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Démarre le compagnon (System Tray + UI Web locale + watcher). Action par défaut.
    Serve,
    /// Affiche l'état JSON ou résumé des cibles configurées.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Exécute une passe de synchronisation immédiate (une cible ou toutes).
    Sync {
        /// Identifiant de cible optionnel (omis = toutes les cibles actives).
        target_id: Option<String>,
    },
    /// Détecte et importe les tâches planifiées Windows `Trimtab*` existantes.
    ImportWindowsTasks {
        /// Désactive les anciennes tâches planifiées après import réussi.
        #[arg(long)]
        disable_old: bool,
    },
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("trimtab_sync=info")),
        )
        .init();

    let cli = Cli::parse();
    let config_path = cli.config.clone().unwrap_or_else(default_config_path);

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            eprintln!("erreur runtime tokio : {err}");
            std::process::exit(1);
        }
    };

    let engine = match SyncEngine::open(config_path) {
        Ok(e) => e,
        Err(err) => {
            eprintln!("erreur chargement configuration trimtab-sync : {err}");
            std::process::exit(1);
        }
    };

    match cli.command.unwrap_or(Commands::Serve) {
        Commands::Status { json } => {
            rt.block_on(async {
                engine.inspect_all_targets().await;
                let state = engine.full_state();
                if json {
                    if let Ok(text) = serde_json::to_string_pretty(&state) {
                        println!("{text}");
                    }
                } else {
                    println!(
                        "Trimtab Sync v{} — {} cible(s) ({} à jour, {} modifié(s), {} alerte(s))",
                        state.version,
                        state.summary.total,
                        state.summary.synced,
                        state.summary.dirty,
                        state.summary.alerts
                    );
                    for t in &state.targets {
                        println!(
                            "  - [{}] {} ({:?}) -> {:?} : {}",
                            t.config.id,
                            t.config.name,
                            t.config.kind,
                            t.runtime.health,
                            t.runtime.last_message
                        );
                    }
                }
            });
        }
        Commands::Sync { target_id } => {
            let code = rt.block_on(async {
                if let Some(id) = target_id {
                    match engine.sync_target_now(&id, "cli").await {
                        Ok(rt_res) => {
                            println!("[{}] {:?} : {}", id, rt_res.health, rt_res.last_message);
                            0
                        }
                        Err(err) => {
                            eprintln!("erreur sync '{id}' : {err}");
                            1
                        }
                    }
                } else {
                    let results = engine.sync_all_now("cli").await;
                    for r in &results {
                        println!("[{}] {:?} : {}", r.target_id, r.health, r.last_message);
                    }
                    0
                }
            });
            std::process::exit(code);
        }
        Commands::ImportWindowsTasks { disable_old } => {
            let code = rt.block_on(async {
                let imported_names: Vec<String> = engine
                    .config_snapshot()
                    .targets
                    .iter()
                    .filter_map(|t| t.imported_from_task.clone())
                    .collect();
                match list_windows_trimtab_tasks(&imported_names).await {
                    Ok(tasks) => {
                        if tasks.is_empty() {
                            println!("Aucune tâche planifiée Windows Trimtab* détectée.");
                            return 0;
                        }
                        let mut imported = 0usize;
                        for task in &tasks {
                            match build_target_from_windows_task(task) {
                                Ok(target) => {
                                    if let Err(err) = engine.upsert_target(target.clone()) {
                                        eprintln!("ignoré '{}' : {err}", task.task_name);
                                        continue;
                                    }
                                    imported += 1;
                                    println!(
                                        "Importé '{}' -> cible '{}' ({})",
                                        task.task_name, target.id, target.work_tree
                                    );
                                    if disable_old {
                                        if let Err(err) =
                                            disable_windows_task(&task.task_name).await
                                        {
                                            eprintln!(
                                                "avertissement désactivation '{}' : {err}",
                                                task.task_name
                                            );
                                        }
                                    }
                                }
                                Err(err) => eprintln!("ignoré '{}' : {err}", task.task_name),
                            }
                        }
                        println!("Total importé : {imported} tâche(s).");
                        0
                    }
                    Err(err) => {
                        eprintln!("erreur détection tâches Windows : {err}");
                        1
                    }
                }
            });
            std::process::exit(code);
        }
        Commands::Serve => {
            let bind_str = cli.bind.unwrap_or_else(|| engine.config_snapshot().bind);
            let bind_addr = match validate_loopback_bind(&bind_str) {
                Ok(a) => a,
                Err(err) => {
                    eprintln!("{err}");
                    std::process::exit(1);
                }
            };

            let listener = match rt.block_on(tokio::net::TcpListener::bind(bind_addr)) {
                Ok(l) => l,
                Err(err) => {
                    eprintln!("impossible d'écouter sur {bind_addr} (une instance tourne peut-être déjà) : {err}");
                    std::process::exit(1);
                }
            };
            let actual_addr = listener.local_addr().unwrap_or(bind_addr);
            let web_state = WebState::new(engine.clone(), actual_addr);
            let csrf_token = web_state.csrf_token.as_str().to_string();
            let router = build_router(web_state);
            let ui_url = format!("http://{actual_addr}/");
            tracing::info!(
                "Trimtab Sync prêt sur {ui_url} (config : {})",
                engine.config_path().display()
            );

            let eng_loops = engine.clone();
            rt.spawn(async move {
                eng_loops.spawn_background_loops();
            });
            rt.spawn(async move {
                if let Err(err) = axum::serve(listener, router).await {
                    tracing::error!("erreur serveur HTTP local : {err}");
                }
            });

            if cli.open {
                let _ = open_in_system(&ui_url);
            }

            if cli.headless || !cfg!(windows) {
                rt.block_on(async {
                    let _ = tokio::signal::ctrl_c().await;
                });
            } else if let Err(err) = trimtab_sync::tray::run_tray_event_loop(
                engine,
                rt.handle().clone(),
                ui_url,
                csrf_token,
            ) {
                tracing::error!("{err}");
                std::process::exit(1);
            }
        }
    }
}
