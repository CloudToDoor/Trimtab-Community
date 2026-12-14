use std::path::PathBuf;

use clap::Subcommand;

use crate::codegraph::MemoryEngine;
use crate::domain::ActorContext;

#[derive(Debug, Subcommand)]
pub enum MemorySubcommand {
    /// Indexe un vault Obsidian ciblé ou tous les vaults déclarés du projet dans Qdrant (hors 90-Archives et 99-Pieces-jointes).
    IndexVault {
        #[arg(long, default_value = "default")]
        project: String,
        /// Identifiant d'un vault déclaré dans `pack.yaml:vaults`.
        #[arg(long)]
        vault_id: Option<String>,
        /// Indexe tous les vaults déclarés du projet.
        #[arg(long)]
        all: bool,
        /// Chemin explicite du vault (optionnel si `vaults` ou `vault_dir` est défini dans `pack.yaml`).
        #[arg(long)]
        vault_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Liste les vaults déclarés et leurs notes Markdown (filtrable par vault_id et préfixe).
    VaultList {
        #[arg(long, default_value = "default")]
        project: String,
        #[arg(long)]
        vault_id: Option<String>,
        #[arg(long)]
        prefix: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Lit en toute sécurité une note Markdown d'un vault Obsidian déclaré.
    VaultRead {
        #[arg(long, default_value = "default")]
        project: String,
        #[arg(long)]
        vault_id: Option<String>,
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// Synchronise les vecteurs des symboles code vers Qdrant (bascule atomique d'alias).
    SyncCode {
        #[arg(long, default_value = "default")]
        project: String,
        #[arg(long)]
        repo: String,
        #[arg(long)]
        json: bool,
    },
    /// Recherche hybride (Qdrant vault/code + graphe SQLite).
    Search {
        #[arg(long, default_value = "default")]
        project: String,
        query: String,
        #[arg(long, default_value_t = 8)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
}

pub async fn handle_memory_cmd(
    memory: &MemoryEngine,
    actor: &ActorContext,
    sub: MemorySubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match sub {
        MemorySubcommand::IndexVault {
            project,
            vault_id,
            all,
            vault_dir,
            json,
        } => {
            let report = memory
                .index_vault_target(
                    actor,
                    &project,
                    vault_id.as_deref(),
                    vault_dir.as_deref(),
                    all,
                )
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Vault {} -> alias {} (collection={}, bascule={}) : {} fichier(s), {} chunk(s)",
                    report.project_id,
                    report.collection_alias,
                    report.active_collection,
                    report.model_switched,
                    report.files_indexed,
                    report.chunks_upserted
                );
            }
            Ok(())
        }
        MemorySubcommand::VaultList {
            project,
            vault_id,
            prefix,
            limit,
            json,
        } => {
            let res = memory
                .list_vault_notes_synced(
                    &project,
                    vault_id.as_deref(),
                    prefix.as_deref(),
                    limit,
                    false,
                )
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "Projet {} : {} vault(s), {} note(s)",
                    res.project_id,
                    res.vaults.len(),
                    res.total_notes
                );
                for n in &res.notes {
                    println!("  [{}] {} — {}", n.vault_id, n.path, n.title);
                }
            }
            Ok(())
        }
        MemorySubcommand::VaultRead {
            project,
            vault_id,
            path,
            json,
        } => {
            let note = memory
                .read_vault_note_synced(&project, vault_id.as_deref(), &path, None, false)
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&note)?);
            } else {
                println!("{}", note.content);
            }
            Ok(())
        }
        MemorySubcommand::SyncCode {
            project,
            repo,
            json,
        } => {
            let report = memory.sync_code_vectors(actor, &project, &repo).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Code {}/{} -> alias {} (collection={}, bascule={}) : {} symbole(s)",
                    report.project_id,
                    report.repo_id,
                    report.collection_alias,
                    report.active_collection,
                    report.model_switched,
                    report.symbols_synced
                );
            }
            Ok(())
        }
        MemorySubcommand::Search {
            project,
            query,
            limit,
            json,
        } => {
            let res = memory.hybrid_search(&project, &query, limit).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "Source={} | {} note(s) vault | {} symbole(s) code | {} test(s) lié(s)",
                    res.source,
                    res.vault_hits.len(),
                    res.symbols.len(),
                    res.related_tests.len()
                );
            }
            Ok(())
        }
    }
}
