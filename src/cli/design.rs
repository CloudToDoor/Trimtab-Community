//! Sous-commandes CLI `trimtab design ...` (OpenPencil — D016).

use clap::Subcommand;

use crate::design::{
    DesignEngine, DesignExportCodeCmd, DesignImportFigmaCmd, DesignInspectCmd, DesignLintCmd,
    DesignScreenshotCmd,
};
use crate::domain::{ActorContext, EvidenceSource};

#[derive(Debug, Subcommand)]
pub enum DesignSubcommand {
    /// Affiche l'état du backend design (`disabled`, `live`, `headless`, `unreachable`) et le nombre de `.op`.
    Status {
        #[arg(long, default_value = "default")]
        project: String,
        #[arg(long)]
        json: bool,
    },
    /// Liste les fichiers `.op` (et optionnellement `.fig`) dans les racines autorisées du projet.
    Files {
        #[arg(long, default_value = "default")]
        project: String,
        #[arg(long)]
        prefix: Option<String>,
        #[arg(long)]
        include_fig: bool,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Inspecte l'état du document, ses pages, ses nœuds et ses variables.
    Inspect {
        #[arg(long, default_value = "default")]
        project: String,
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        page: Option<String>,
        #[arg(long)]
        depth: Option<i64>,
        #[arg(long)]
        vars: bool,
        #[arg(long)]
        json: bool,
    },
    /// Génère un rendu PNG/JPEG/WebP/PDF d'une page ou d'un nœud (avec preuve `record_evidence` optionnelle).
    Screenshot {
        #[arg(long, default_value = "default")]
        project: String,
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        node_id: Option<String>,
        #[arg(long, default_value = "png")]
        format: String,
        #[arg(long, default_value_t = 1.0)]
        scale: f32,
        #[arg(long)]
        output: Option<String>,
        #[arg(long)]
        task_id: Option<String>,
        #[arg(long)]
        gate_id: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Exécute le linter design (`lint_document`).
    Lint {
        #[arg(long, default_value = "default")]
        project: String,
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        node_id: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Exporte un écran/composant vers la stack cible (`codegen_export`).
    ExportCode {
        #[arg(long, default_value = "default")]
        project: String,
        #[arg(long)]
        file: Option<String>,
        #[arg(long, default_value = "react-tailwind")]
        framework: String,
        #[arg(long)]
        page: Option<String>,
        #[arg(long)]
        out_dir: Option<String>,
        #[arg(long)]
        task_id: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Importe un fichier `.fig` local vers un `.op` Git-friendly (`op import:figma`).
    ImportFigma {
        #[arg(long, default_value = "default")]
        project: String,
        fig_path: String,
        #[arg(long)]
        out: Option<String>,
        #[arg(long)]
        task_id: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

pub async fn handle_design_cmd(
    design: &DesignEngine,
    actor: &ActorContext,
    sub: DesignSubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match sub {
        DesignSubcommand::Status { project, json } => {
            let report = design.status(&project).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Design [{}] provider={} {} | state={} | transport={} | read_only={} | fichiers .op={} — {}",
                    report.project_id,
                    report.provider.as_str(),
                    report.version.as_deref().unwrap_or("(version inconnue)"),
                    report.state.as_str(),
                    report.transport.as_str(),
                    report.read_only,
                    report.op_files_count,
                    report.detail
                );
            }
        }
        DesignSubcommand::Files {
            project,
            prefix,
            include_fig,
            limit,
            json,
        } => {
            let report =
                design.list_files(&project, prefix.as_deref(), include_fig, Some(limit))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "{} fichier(s) design dans '{}' :",
                    report.files.len(),
                    report.project_id
                );
                for f in &report.files {
                    println!("  - {} ({} o)", f.relative_path, f.size_bytes);
                }
            }
        }
        DesignSubcommand::Inspect {
            project,
            file,
            page,
            depth,
            vars,
            json,
        } => {
            let out = design
                .inspect(
                    &project,
                    DesignInspectCmd {
                        file_path: file,
                        page_id: page,
                        node_ids: Vec::new(),
                        depth,
                        include_variables: vars,
                    },
                )
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "[transport={}]\n{}",
                    out.transport.as_str(),
                    serde_json::to_string_pretty(&out.data)?
                );
            }
        }
        DesignSubcommand::Screenshot {
            project,
            file,
            node_id,
            format,
            scale,
            output,
            task_id,
            gate_id,
            json,
        } => {
            let report = design
                .screenshot(
                    actor,
                    &project,
                    DesignScreenshotCmd {
                        file_path: file,
                        node_id: node_id.unwrap_or_default(),
                        format,
                        scale,
                        output_path: output,
                        task_id,
                        gate_id,
                        source: EvidenceSource::Cli,
                    },
                )
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Capture OK [{}] node={} format={} taille={} o sha256={} saved={:?}",
                    report.transport.as_str(),
                    report.node_id,
                    report.format,
                    report.size_bytes,
                    report.sha256.get(..12).unwrap_or(&report.sha256),
                    report.saved_path
                );
            }
        }
        DesignSubcommand::Lint {
            project,
            file,
            node_id,
            json,
        } => {
            let report = design
                .lint(
                    &project,
                    DesignLintCmd {
                        file_path: file,
                        node_id,
                    },
                )
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Lint [{}] :\n{}",
                    report.transport.as_str(),
                    serde_json::to_string_pretty(&report.result)?
                );
            }
        }
        DesignSubcommand::ExportCode {
            project,
            file,
            framework,
            page,
            out_dir,
            task_id,
            json,
        } => {
            let report = design
                .export_code(
                    actor,
                    &project,
                    DesignExportCodeCmd {
                        file_path: file,
                        framework,
                        node_ids: Vec::new(),
                        page_id: page,
                        output_dir: out_dir,
                        task_id,
                        gate_id: None,
                        source: EvidenceSource::Cli,
                    },
                )
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Export code {} [{}] : {} fichier(s) écrit(s)",
                    report.framework,
                    report.transport.as_str(),
                    report.written_files.len()
                );
            }
        }
        DesignSubcommand::ImportFigma {
            project,
            fig_path,
            out,
            task_id,
            json,
        } => {
            let report = design
                .import_figma(
                    actor,
                    &project,
                    DesignImportFigmaCmd {
                        fig_path,
                        output_path: out,
                        task_id,
                        gate_id: None,
                        source: EvidenceSource::Cli,
                    },
                )
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Import Figma OK : {} -> {}",
                    report.source_fig, report.output_op
                );
            }
        }
    }
    Ok(())
}
