//! Moteur de studio de design local-first découplé (`DesignEngine`, D016).
//!
//! Invariants :
//! - Confinement disque obligatoire anti-path-traversal (`workspace_roots` canonicalisés).
//! - Mode dégradé propre (`disabled` / `unreachable`) sans jamais bloquer le démarrage de Trimtab.
//! - Sécurité par défaut `read_only = true` et politique allowlist/denylist sur `design_call_raw`.
//! - Zéro contournement des portes `ProtocolEngine` : toute preuve générée passe par `record_evidence`.

pub mod adapter;
pub mod openpencil;

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::design::adapter::{
    ApplyRequest, DesignAdapter, DesignBackendState, DesignTransport, ExportCodeRequest,
    ImportFigmaRequest, InspectRequest, LintRequest, RawCallRequest,
    ScreenshotRequest as AdapterScreenshotRequest,
};
use crate::design::openpencil::OpenPencilAdapter;
use crate::domain::{
    ActorContext, DomainError, EvidenceKind, EvidenceSource, EvidenceStatus, ProtocolEngine,
    RecordEvidenceCmd, TaskEvidence,
};
use crate::pack::{DesignProviderKind, DesignSpec, GateKind, LoadedPack, PackStore};

pub use adapter::{DesignProbeResult, DesignToolOutput, ScreenshotOutput};

const DEFAULT_LIST_LIMIT: usize = 100;
const MAX_LIST_LIMIT: usize = 500;
const MAX_SCAN_DEPTH: usize = 8;

/// Erreurs typées du module design (zéro `unwrap`/`expect`, D015).
#[derive(Debug, Error)]
pub enum DesignError {
    #[error("projet introuvable : '{0}'")]
    ProjectNotFound(String),
    #[error("le studio de design est désactivé pour le projet '{0}'")]
    Disabled(String),
    #[error(
        "opération d'écriture design refusée : le projet '{0}' est configuré en mode read_only"
    )]
    ReadOnly(String),
    #[error("chemin hors des racines autorisées (confinement anti-traversal) : {0}")]
    PathOutsideWorkspace(String),
    #[error("requête design invalide : {0}")]
    InvalidInput(String),
    #[error("outil brut non autorisé par la politique de sécurité : '{0}'")]
    ToolNotAllowed(String),
    #[error("authentification OpenPencil échouée : {0}")]
    AuthenticationFailed(String),
    #[error("backend design injoignable : {0}")]
    Unreachable(String),
    #[error("délai d'exécution design dépassé : {0}")]
    Timeout(String),
    #[error("erreur de configuration design : {0}")]
    Configuration(String),
    #[error("erreur de transport design : {0}")]
    Transport(String),
    #[error("erreur de protocole design : {0}")]
    Protocol(String),
    #[error("échec de l'outil design : {0}")]
    ToolFailed(String),
    #[error("erreur d'entrée/sortie design : {0}")]
    Io(#[from] std::io::Error),
    #[error("erreur domaine Trimtab : {0}")]
    Domain(#[from] DomainError),
}

/// Statut complet exposé par `design_status`, `GET /v1/projects/{id}/design/status` et `/healthz`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesignStatusReport {
    pub project_id: String,
    pub enabled: bool,
    pub provider: DesignProviderKind,
    pub state: DesignBackendState,
    pub transport: DesignTransport,
    pub read_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary: Option<String>,
    pub workspace_roots: Vec<String>,
    pub op_files_count: usize,
    pub detail: String,
}

/// Résumé global léger pour `/healthz` (zéro appel réseau bloquant sur `/healthz`, D015).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesignHealthSummary {
    pub enabled_projects: usize,
    pub projects: Vec<DesignProjectHealth>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesignProjectHealth {
    pub project_id: String,
    pub enabled: bool,
    pub provider: DesignProviderKind,
    /// Mode réel sans sonde réseau : `disabled`, `headless`, `live` (point d'accès déclaré) ou `unreachable`.
    pub state: DesignBackendState,
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<String>,
    /// Version d'OpenPencil détectée au démarrage (cache, jamais calculée par `/healthz`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Fichier `.op` ou `.fig` découvert dans les racines autorisées du projet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesignFileEntry {
    pub relative_path: String,
    pub root_index: usize,
    pub extension: String,
    pub size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified_epoch_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesignFilesReport {
    pub project_id: String,
    pub enabled: bool,
    pub workspace_roots: Vec<String>,
    pub files: Vec<DesignFileEntry>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DesignInspectCmd {
    pub file_path: Option<String>,
    pub page_id: Option<String>,
    pub node_ids: Vec<String>,
    pub depth: Option<i64>,
    pub include_variables: bool,
}

#[derive(Debug, Clone)]
pub struct DesignScreenshotCmd {
    pub file_path: Option<String>,
    pub node_id: String,
    pub format: String,
    pub scale: f32,
    pub output_path: Option<String>,
    pub task_id: Option<String>,
    pub gate_id: Option<String>,
    pub source: EvidenceSource,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesignScreenshotReport {
    pub project_id: String,
    pub transport: DesignTransport,
    pub node_id: String,
    pub format: String,
    pub mime_type: String,
    pub sha256: String,
    pub size_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_path: Option<String>,
    pub image_base64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<TaskEvidence>,
}

#[derive(Debug, Clone)]
pub struct DesignApplyCmd {
    pub file_path: Option<String>,
    pub page_id: Option<String>,
    pub operations: Option<String>,
    pub script: Option<String>,
    pub nodes_json: Option<String>,
    pub finalize: bool,
    pub root_ids: Vec<String>,
    pub task_id: Option<String>,
    pub gate_id: Option<String>,
    pub source: EvidenceSource,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesignApplyReport {
    pub project_id: String,
    pub transport: DesignTransport,
    pub result: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<TaskEvidence>,
}

#[derive(Debug, Clone, Default)]
pub struct DesignLintCmd {
    pub file_path: Option<String>,
    pub node_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesignLintReport {
    pub project_id: String,
    pub transport: DesignTransport,
    pub result: Value,
}

#[derive(Debug, Clone)]
pub struct DesignExportCodeCmd {
    pub file_path: Option<String>,
    pub framework: String,
    pub node_ids: Vec<String>,
    pub page_id: Option<String>,
    pub output_dir: Option<String>,
    pub task_id: Option<String>,
    pub gate_id: Option<String>,
    pub source: EvidenceSource,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesignExportCodeReport {
    pub project_id: String,
    pub transport: DesignTransport,
    pub framework: String,
    pub result: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub written_files: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<TaskEvidence>,
}

#[derive(Debug, Clone)]
pub struct DesignImportFigmaCmd {
    pub fig_path: String,
    pub output_path: Option<String>,
    pub task_id: Option<String>,
    pub gate_id: Option<String>,
    pub source: EvidenceSource,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesignImportFigmaReport {
    pub project_id: String,
    pub transport: DesignTransport,
    pub source_fig: String,
    pub output_op: String,
    pub result: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<TaskEvidence>,
}

#[derive(Debug, Clone)]
pub struct DesignRawCallCmd {
    pub tool: String,
    pub arguments: Value,
    pub file_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesignRawCallReport {
    pub project_id: String,
    pub transport: DesignTransport,
    pub tool: String,
    pub result: Value,
}

/// Moteur design injecté dans `AppState` et dans la CLI.
#[derive(Clone)]
pub struct DesignEngine {
    packs: PackStore,
    protocol: ProtocolEngine,
    adapter: Arc<dyn DesignAdapter>,
}

impl DesignEngine {
    pub fn new(packs: impl Into<PackStore>, protocol: ProtocolEngine) -> Result<Self, DesignError> {
        let adapter = Arc::new(OpenPencilAdapter::new()?);
        Ok(Self {
            packs: packs.into(),
            protocol,
            adapter,
        })
    }

    pub fn with_adapter(
        packs: impl Into<PackStore>,
        protocol: ProtocolEngine,
        adapter: Arc<dyn DesignAdapter>,
    ) -> Self {
        Self {
            packs: packs.into(),
            protocol,
            adapter,
        }
    }

    /// Détecte en tâche de fond la version d'OpenPencil des projets actifs (cache lu par `/healthz`).
    pub fn spawn_version_warm_up(&self) {
        let reg = self.packs.snapshot();
        let specs: Vec<DesignSpec> = reg
            .projects
            .values()
            .filter(|p| p.design.enabled)
            .map(|p| p.design.clone())
            .collect();
        if specs.is_empty() {
            return;
        }
        tokio::task::spawn_blocking(move || {
            for spec in &specs {
                openpencil::warm_up_version(spec);
            }
        });
    }

    /// Résumé synchrone léger pour `/healthz` (aucune I/O réseau, aucun processus lancé).
    pub fn health_summary(&self) -> DesignHealthSummary {
        let reg = self.packs.snapshot();
        let mut projects = Vec::with_capacity(reg.projects.len());
        let mut enabled_projects = 0usize;
        for pack in reg.projects.values() {
            if pack.design.enabled {
                enabled_projects += 1;
            }
            let runtime = openpencil::local_runtime(&pack.design);
            projects.push(DesignProjectHealth {
                project_id: pack.project_id.clone(),
                enabled: pack.design.enabled,
                provider: pack.design.provider,
                state: runtime.state,
                read_only: pack.design.read_only,
                binary: runtime.binary,
                version: runtime.version,
            });
        }
        DesignHealthSummary {
            enabled_projects,
            projects,
        }
    }

    /// 1. `design_status` : sonde live/headless/unreachable/disabled + inventaire `.op`.
    pub async fn status(&self, project_id: &str) -> Result<DesignStatusReport, DesignError> {
        let pack = self.require_pack(project_id)?;
        let spec = &pack.design;
        let probe = self.adapter.probe(spec).await;
        let (files, _) = scan_design_files(spec, None, false, MAX_LIST_LIMIT);

        Ok(DesignStatusReport {
            project_id: pack.project_id.clone(),
            enabled: spec.enabled,
            provider: spec.provider,
            state: probe.state,
            transport: probe.transport,
            read_only: spec.read_only,
            version: probe.version,
            endpoint: probe.endpoint,
            binary: probe.binary,
            workspace_roots: spec
                .workspace_roots
                .iter()
                .map(|p| p.display().to_string())
                .collect(),
            op_files_count: files.len(),
            detail: probe.detail,
        })
    }

    /// 2. `design_list_files` : liste bornée des `.op` (et optionnellement `.fig`) dans `workspace_roots`.
    pub fn list_files(
        &self,
        project_id: &str,
        prefix: Option<&str>,
        include_fig: bool,
        limit: Option<usize>,
    ) -> Result<DesignFilesReport, DesignError> {
        let pack = self.require_pack(project_id)?;
        let spec = &pack.design;
        let eff_limit = limit.unwrap_or(DEFAULT_LIST_LIMIT).clamp(1, MAX_LIST_LIMIT);
        let (files, truncated) = scan_design_files(spec, prefix, include_fig, eff_limit);

        Ok(DesignFilesReport {
            project_id: pack.project_id.clone(),
            enabled: spec.enabled,
            workspace_roots: spec
                .workspace_roots
                .iter()
                .map(|p| p.display().to_string())
                .collect(),
            files,
            truncated,
        })
    }

    /// 3. `design_inspect` : inspecte pages, arbre de nœuds et variables d'un `.op` ou du canvas live.
    pub async fn inspect(
        &self,
        project_id: &str,
        cmd: DesignInspectCmd,
    ) -> Result<DesignToolOutput, DesignError> {
        let pack = self.require_enabled_pack(project_id)?;
        let resolved_file = match cmd
            .file_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(fp) => Some(resolve_confined_existing_path(
                &pack.design,
                fp,
                Some("op"),
            )?),
            None => None,
        };

        let req = InspectRequest {
            file_path: resolved_file,
            page_id: cmd.page_id,
            node_ids: cmd.node_ids,
            depth: cmd.depth,
            include_variables: cmd.include_variables,
        };
        self.adapter.inspect(&pack.design, &req).await
    }

    /// 4. `design_screenshot` : rendu PNG/JPEG/WebP/PDF + écriture confinée optionnelle + `record_evidence` auto.
    pub async fn screenshot(
        &self,
        actor: &ActorContext,
        project_id: &str,
        cmd: DesignScreenshotCmd,
    ) -> Result<DesignScreenshotReport, DesignError> {
        let pack = self.require_enabled_pack(project_id)?;
        let fmt = normalize_screenshot_format(&cmd.format)?;
        if !(0.25..=4.0).contains(&cmd.scale) {
            return Err(DesignError::InvalidInput(format!(
                "scale hors bornes ({}) : attendu entre 0.25 et 4.0",
                cmd.scale
            )));
        }

        let resolved_file = match cmd
            .file_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(fp) => Some(resolve_confined_existing_path(
                &pack.design,
                fp,
                Some("op"),
            )?),
            None => None,
        };

        let resolved_output = match cmd
            .output_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(out) => {
                ensure_writable(project_id, &pack.design)?;
                Some(resolve_confined_output_path(&pack.design, out, Some(fmt))?)
            }
            None => None,
        };

        let local_top_level_ids = resolved_file
            .as_deref()
            .and_then(extract_top_level_node_ids_from_op_file);

        let node_id = if cmd.node_id.trim().is_empty() {
            if let Some(ref ids) = local_top_level_ids {
                if let Some(first_id) = ids.first() {
                    first_id.clone()
                } else {
                    return Err(DesignError::InvalidInput(
                        "aucun nœud de premier niveau trouvé dans le fichier .op pour design_screenshot (précisez un node_id valide)".to_string(),
                    ));
                }
            } else {
                // Mode live sans file_path : tenter une inspection légère (depth=1) pour viser
                // le premier nœud de premier niveau de la page active (trimtab-I-0006).
                let inspected = self
                    .adapter
                    .inspect(
                        &pack.design,
                        &InspectRequest {
                            file_path: resolved_file.clone(),
                            page_id: None,
                            node_ids: Vec::new(),
                            depth: Some(1),
                            include_variables: false,
                        },
                    )
                    .await
                    .ok();
                inspected
                    .as_ref()
                    .and_then(|out| {
                        extract_top_level_node_ids_from_value(&out.data)
                            .into_iter()
                            .next()
                    })
                    .unwrap_or_else(|| "root".to_string())
            }
        } else {
            cmd.node_id.trim().to_string()
        };

        let req = AdapterScreenshotRequest {
            file_path: resolved_file,
            node_id: node_id.clone(),
            format: fmt.to_string(),
            scale: cmd.scale,
        };

        let rendered = match self.adapter.screenshot(&pack.design, &req).await {
            Ok(r) => r,
            Err(DesignError::Protocol(msg)) => {
                if let Some(ids) = local_top_level_ids.filter(|v| !v.is_empty()) {
                    if !ids.iter().any(|id| id == &node_id) {
                        return Err(DesignError::InvalidInput(format!(
                            "nœud '{node_id}' introuvable ou impossible à capturer ({msg}). Identifiants de premier niveau disponibles : {}",
                            ids.join(", ")
                        )));
                    }
                }
                return Err(DesignError::Protocol(msg));
            }
            Err(err) => return Err(err),
        };
        let decoded_bytes = base64::engine::general_purpose::STANDARD
            .decode(&rendered.image_base64)
            .map_err(|e| DesignError::Protocol(format!("base64 screenshot invalide : {e}")))?;
        let sha256 = sha256_hex(&decoded_bytes);

        let saved_path = if let Some(target) = resolved_output {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&target, &decoded_bytes)?;
            Some(target.display().to_string())
        } else {
            None
        };

        let evidence = if let Some(task_id) = cmd
            .task_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let gate_id =
                resolve_design_evidence_gate(&pack, cmd.gate_id.as_deref(), "revue_visuelle")?;
            let payload = json!({
                "artifact_type": "design_screenshot",
                "provider": pack.design.provider.as_str(),
                "transport": rendered.transport.as_str(),
                "node_id": rendered.node_id,
                "format": rendered.format,
                "mime_type": rendered.mime_type,
                "size_bytes": decoded_bytes.len(),
                "sha256": sha256,
                "saved_path": saved_path
            });
            let ev = self.protocol.record_evidence(
                actor,
                RecordEvidenceCmd {
                    project_id: project_id.to_string(),
                    task_id: task_id.to_string(),
                    gate_id,
                    kind: EvidenceKind::Probe,
                    status: EvidenceStatus::Passed,
                    summary: format!(
                        "Capture OpenPencil {} ({}, {} o, sha256={})",
                        rendered.node_id,
                        rendered.format,
                        decoded_bytes.len(),
                        sha256.get(..12).unwrap_or(&sha256)
                    ),
                    payload_json: payload.to_string(),
                    source: cmd.source,
                },
            )?;
            Some(ev)
        } else {
            None
        };

        Ok(DesignScreenshotReport {
            project_id: pack.project_id.clone(),
            transport: rendered.transport,
            node_id: rendered.node_id,
            format: rendered.format,
            mime_type: rendered.mime_type,
            sha256,
            size_bytes: decoded_bytes.len(),
            saved_path,
            image_base64: rendered.image_base64,
            evidence,
        })
    }

    /// 5. `design_apply` : applique un lot transactionnel `batch_design` (bloqué si `read_only = true`).
    pub async fn apply(
        &self,
        actor: &ActorContext,
        project_id: &str,
        cmd: DesignApplyCmd,
    ) -> Result<DesignApplyReport, DesignError> {
        let pack = self.require_enabled_pack(project_id)?;
        ensure_writable(project_id, &pack.design)?;

        let provided_count = [
            cmd.operations
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            cmd.script.as_deref().is_some_and(|s| !s.trim().is_empty()),
            cmd.nodes_json
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
        ]
        .into_iter()
        .filter(|&b| b)
        .count();
        if provided_count != 1 {
            return Err(DesignError::InvalidInput(
                "fournissez exactement un champ parmi 'operations', 'script' ou 'nodes_json'"
                    .to_string(),
            ));
        }

        let resolved_file = match cmd
            .file_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(fp) => Some(resolve_confined_output_path(&pack.design, fp, Some("op"))?),
            None => None,
        };

        let req = ApplyRequest {
            file_path: resolved_file.clone(),
            page_id: cmd.page_id,
            operations: cmd.operations,
            script: cmd.script,
            nodes_json: cmd.nodes_json,
            finalize: cmd.finalize,
            root_ids: cmd.root_ids,
        };
        let out = self.adapter.apply(&pack.design, &req).await?;

        let evidence = if let Some(task_id) = cmd
            .task_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let gate_id =
                resolve_design_evidence_gate(&pack, cmd.gate_id.as_deref(), "design_apply")?;
            let digest = sha256_hex(out.data.to_string().as_bytes());
            let payload = json!({
                "artifact_type": "design_apply",
                "provider": pack.design.provider.as_str(),
                "transport": out.transport.as_str(),
                "file_path": resolved_file.as_ref().map(|p| p.display().to_string()),
                "finalize": cmd.finalize,
                "sha256": digest
            });
            let ev = self.protocol.record_evidence(
                actor,
                RecordEvidenceCmd {
                    project_id: project_id.to_string(),
                    task_id: task_id.to_string(),
                    gate_id,
                    kind: EvidenceKind::Diff,
                    status: EvidenceStatus::Passed,
                    summary: format!(
                        "Mutation design appliquée via {} (sha256={})",
                        out.transport.as_str(),
                        digest.get(..12).unwrap_or(&digest)
                    ),
                    payload_json: payload.to_string(),
                    source: cmd.source,
                },
            )?;
            Some(ev)
        } else {
            None
        };

        Ok(DesignApplyReport {
            project_id: pack.project_id.clone(),
            transport: out.transport,
            result: out.data,
            evidence,
        })
    }

    /// 6. `design_lint` : vérifie cohérence visuelle & tokens (`lint_document`).
    pub async fn lint(
        &self,
        project_id: &str,
        cmd: DesignLintCmd,
    ) -> Result<DesignLintReport, DesignError> {
        let pack = self.require_enabled_pack(project_id)?;
        let resolved_file = match cmd
            .file_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(fp) => Some(resolve_confined_existing_path(
                &pack.design,
                fp,
                Some("op"),
            )?),
            None => None,
        };

        let req = LintRequest {
            file_path: resolved_file,
            node_id: cmd.node_id,
        };
        let out = self.adapter.lint(&pack.design, &req).await?;
        Ok(DesignLintReport {
            project_id: pack.project_id.clone(),
            transport: out.transport,
            result: out.data,
        })
    }

    /// 7. `design_export_code` : export déterministe vers la stack cible (`codegen_export`).
    pub async fn export_code(
        &self,
        actor: &ActorContext,
        project_id: &str,
        cmd: DesignExportCodeCmd,
    ) -> Result<DesignExportCodeReport, DesignError> {
        let pack = self.require_enabled_pack(project_id)?;
        let framework = normalize_codegen_framework(&cmd.framework)?;

        let resolved_file = match cmd
            .file_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(fp) => Some(resolve_confined_existing_path(
                &pack.design,
                fp,
                Some("op"),
            )?),
            None => None,
        };

        let resolved_out_dir = match cmd
            .output_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(dir) => {
                ensure_writable(project_id, &pack.design)?;
                Some(resolve_confined_output_path(&pack.design, dir, None)?)
            }
            None => None,
        };

        let req = ExportCodeRequest {
            file_path: resolved_file,
            framework: framework.to_string(),
            node_ids: cmd.node_ids,
            page_id: cmd.page_id,
        };
        let out = self.adapter.export_code(&pack.design, &req).await?;

        let mut written_files = Vec::new();
        if let Some(root_out) = resolved_out_dir {
            if let Some(files_map) = out.data.get("files").and_then(Value::as_object) {
                std::fs::create_dir_all(&root_out)?;
                for (rel_key, content_val) in files_map {
                    let rel_path = Path::new(rel_key);
                    let safe = !rel_key.trim().is_empty()
                        && !rel_key.contains('\0')
                        && rel_path
                            .components()
                            .all(|c| matches!(c, Component::Normal(_)));
                    if !safe {
                        return Err(DesignError::PathOutsideWorkspace(format!(
                            "entrée générée non sûre refusée par l'export code : '{rel_key}'"
                        )));
                    }
                    let Some(content_str) = content_val.as_str() else {
                        continue;
                    };
                    let target = root_out.join(rel_path);
                    reject_symlinks_under(&root_out, rel_path)?;
                    if let Some(parent) = target.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&target, content_str)?;
                    written_files.push(target.display().to_string());
                }
            }
        }

        let evidence = if let Some(task_id) = cmd
            .task_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let gate_id =
                resolve_design_evidence_gate(&pack, cmd.gate_id.as_deref(), "design_export")?;
            let digest = sha256_hex(out.data.to_string().as_bytes());
            let payload = json!({
                "artifact_type": "design_export_code",
                "framework": framework,
                "transport": out.transport.as_str(),
                "written_files": written_files,
                "sha256": digest
            });
            let ev = self.protocol.record_evidence(
                actor,
                RecordEvidenceCmd {
                    project_id: project_id.to_string(),
                    task_id: task_id.to_string(),
                    gate_id,
                    kind: EvidenceKind::Diff,
                    status: EvidenceStatus::Passed,
                    summary: format!(
                        "Export code OpenPencil ({framework}, {} fichier(s) écrit(s), sha256={})",
                        written_files.len(),
                        digest.get(..12).unwrap_or(&digest)
                    ),
                    payload_json: payload.to_string(),
                    source: cmd.source,
                },
            )?;
            Some(ev)
        } else {
            None
        };

        Ok(DesignExportCodeReport {
            project_id: pack.project_id.clone(),
            transport: out.transport,
            framework: framework.to_string(),
            result: out.data,
            written_files,
            evidence,
        })
    }

    /// 8. `design_import_figma` : importe un `.fig` local confiné vers un `.op` Git-friendly (`op import:figma`).
    pub async fn import_figma(
        &self,
        actor: &ActorContext,
        project_id: &str,
        cmd: DesignImportFigmaCmd,
    ) -> Result<DesignImportFigmaReport, DesignError> {
        let pack = self.require_enabled_pack(project_id)?;
        ensure_writable(project_id, &pack.design)?;

        let fig_path = resolve_confined_existing_path(&pack.design, &cmd.fig_path, Some("fig"))?;
        let output_raw = match cmd
            .output_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(p) => p.to_string(),
            None => default_op_path_for_fig(&cmd.fig_path),
        };
        let output_path = resolve_confined_output_path(&pack.design, &output_raw, Some("op"))?;

        if let Some(parent) = output_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let req = ImportFigmaRequest {
            fig_path: fig_path.clone(),
            output_path: output_path.clone(),
        };
        let out = self.adapter.import_figma(&pack.design, &req).await?;

        let evidence = if let Some(task_id) = cmd
            .task_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let gate_id =
                resolve_design_evidence_gate(&pack, cmd.gate_id.as_deref(), "design_import")?;
            let digest = sha256_hex(out.data.to_string().as_bytes());
            let payload = json!({
                "artifact_type": "design_import_figma",
                "source_fig": fig_path.display().to_string(),
                "output_op": output_path.display().to_string(),
                "sha256": digest
            });
            let ev = self.protocol.record_evidence(
                actor,
                RecordEvidenceCmd {
                    project_id: project_id.to_string(),
                    task_id: task_id.to_string(),
                    gate_id,
                    kind: EvidenceKind::Diff,
                    status: EvidenceStatus::Passed,
                    summary: format!(
                        "Import Figma vers {} (sha256={})",
                        output_path.display(),
                        digest.get(..12).unwrap_or(&digest)
                    ),
                    payload_json: payload.to_string(),
                    source: cmd.source,
                },
            )?;
            Some(ev)
        } else {
            None
        };

        Ok(DesignImportFigmaReport {
            project_id: pack.project_id.clone(),
            transport: out.transport,
            source_fig: fig_path.display().to_string(),
            output_op: output_path.display().to_string(),
            result: out.data,
            evidence,
        })
    }

    /// 9. `design_call_raw` : échappatoire contrôlée vers un outil `op-mcp` gardé par allowlist/denylist et `read_only`.
    pub async fn call_raw(
        &self,
        project_id: &str,
        cmd: DesignRawCallCmd,
    ) -> Result<DesignRawCallReport, DesignError> {
        let pack = self.require_enabled_pack(project_id)?;
        let tool = cmd.tool.trim();
        if tool.is_empty() {
            return Err(DesignError::InvalidInput(
                "champ 'tool' requis et non vide".to_string(),
            ));
        }

        validate_raw_tool_policy(project_id, &pack.design, tool)?;
        reject_unconfined_path_arguments(&cmd.arguments)?;

        let resolved_file = match cmd
            .file_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(fp) => Some(resolve_confined_existing_path(
                &pack.design,
                fp,
                Some("op"),
            )?),
            None => None,
        };

        let req = RawCallRequest {
            tool: tool.to_string(),
            arguments: cmd.arguments,
            file_path: resolved_file,
        };
        let out = self.adapter.call_raw(&pack.design, &req).await?;
        Ok(DesignRawCallReport {
            project_id: pack.project_id.clone(),
            transport: out.transport,
            tool: tool.to_string(),
            result: out.data,
        })
    }

    fn require_pack(&self, project_id: &str) -> Result<Arc<LoadedPack>, DesignError> {
        self.packs
            .get(project_id)
            .ok_or_else(|| DesignError::ProjectNotFound(project_id.to_string()))
    }

    fn require_enabled_pack(&self, project_id: &str) -> Result<Arc<LoadedPack>, DesignError> {
        let pack = self.require_pack(project_id)?;
        if !pack.design.enabled {
            return Err(DesignError::Disabled(project_id.to_string()));
        }
        Ok(pack)
    }
}

fn ensure_writable(project_id: &str, spec: &DesignSpec) -> Result<(), DesignError> {
    if spec.read_only {
        return Err(DesignError::ReadOnly(project_id.to_string()));
    }
    Ok(())
}

/// Résout le `gate_id` utilisé pour `record_evidence` sans jamais contourner `ProtocolEngine` (D010) :
/// - Si l'appelant passe explicitement `gate_id`, on le transmet tel quel au moteur de protocole.
/// - Sinon, on cherche `preferred` dans les portes non-`user_wait` du pack, puis la première porte
///   technique disponible (`probe`, `diff`, `manual`, `test`).
fn resolve_design_evidence_gate(
    pack: &LoadedPack,
    explicit: Option<&str>,
    preferred: &str,
) -> Result<String, DesignError> {
    if let Some(g) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(g.to_string());
    }
    let Some(protocol) = pack.protocol.as_ref() else {
        return Ok(preferred.to_string());
    };
    if let Some(g) = protocol.gate(preferred) {
        if g.kind != GateKind::UserWait {
            return Ok(g.id.clone());
        }
    }
    for kind in [
        GateKind::Probe,
        GateKind::Diff,
        GateKind::Manual,
        GateKind::Test,
    ] {
        if let Some(g) = protocol.gates.values().find(|gate| gate.kind == kind) {
            return Ok(g.id.clone());
        }
    }
    Ok(preferred.to_string())
}

fn validate_raw_tool_policy(
    project_id: &str,
    spec: &DesignSpec,
    tool: &str,
) -> Result<(), DesignError> {
    let lower = tool.to_ascii_lowercase();
    if lower.starts_with("debug_")
        || lower.starts_with("openpencil/")
        || spec
            .raw_denylist
            .iter()
            .any(|denied| denied.eq_ignore_ascii_case(tool))
    {
        return Err(DesignError::ToolNotAllowed(tool.to_string()));
    }

    if !spec.raw_allowlist.is_empty()
        && !spec
            .raw_allowlist
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(tool))
    {
        return Err(DesignError::ToolNotAllowed(tool.to_string()));
    }

    if spec.read_only && !is_known_readonly_openpencil_tool(&lower) {
        return Err(DesignError::ReadOnly(project_id.to_string()));
    }

    Ok(())
}

fn is_known_readonly_openpencil_tool(lower: &str) -> bool {
    lower.starts_with("get_")
        || lower.starts_with("list_")
        || lower.starts_with("read_")
        || lower.starts_with("find_")
        || lower.starts_with("count_")
        || lower.starts_with("search_")
        || lower.starts_with("snapshot_")
        || lower.starts_with("lint_")
        || matches!(
            lower,
            "document_info"
                | "selection"
                | "conversion_status"
                | "tool_search"
                | "batch_get"
                | "codegen_export"
                | "export_design_md"
                | "export_nodes"
        )
}

fn normalize_screenshot_format(raw: &str) -> Result<&'static str, DesignError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "png" => Ok("png"),
        "jpeg" | "jpg" => Ok("jpeg"),
        "webp" => Ok("webp"),
        "pdf" => Ok("pdf"),
        other => Err(DesignError::InvalidInput(format!(
            "format de capture non supporté '{other}' (attendu : png, jpeg, webp, pdf)"
        ))),
    }
}

fn normalize_codegen_framework(raw: &str) -> Result<&'static str, DesignError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "react-tailwind" => Ok("react-tailwind"),
        "react" => Ok("react"),
        "vue" => Ok("vue"),
        "svelte" => Ok("svelte"),
        "html" => Ok("html"),
        "flutter" => Ok("flutter"),
        "swiftui" => Ok("swiftui"),
        "compose" => Ok("compose"),
        "react-native" => Ok("react-native"),
        "css-variables" => Ok("css-variables"),
        other => Err(DesignError::InvalidInput(format!(
            "framework codegen non supporté '{other}'"
        ))),
    }
}

fn default_op_path_for_fig(fig_path: &str) -> String {
    let trimmed = fig_path.trim();
    if let Some(stem) = trimmed
        .strip_suffix(".fig")
        .or_else(|| trimmed.strip_suffix(".FIG"))
    {
        format!("{stem}.op")
    } else {
        format!("{trimmed}.op")
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn canonical_roots(spec: &DesignSpec) -> Result<Vec<PathBuf>, DesignError> {
    if spec.workspace_roots.is_empty() {
        return Err(DesignError::Configuration(
            "aucune racine `workspace_roots` configurée pour ce projet".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(spec.workspace_roots.len());
    for root in &spec.workspace_roots {
        if let Ok(canon) = std::fs::canonicalize(root) {
            out.push(canon);
        }
    }
    if out.is_empty() {
        return Err(DesignError::PathOutsideWorkspace(
            "aucune racine `workspace_roots` existante sur disque".to_string(),
        ));
    }
    Ok(out)
}

/// Extrait les identifiants de nœuds de premier niveau d'un fichier `.op` JSON local (trimtab-I-0006).
/// Plafonné à 16 Mio (D015). Retourne `None` si le fichier n'est pas lisible ou dépasse la limite.
fn extract_top_level_node_ids_from_op_file(path: &Path) -> Option<Vec<String>> {
    const MAX_OP_PREPARSE_BYTES: u64 = 16 * 1024 * 1024;
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > MAX_OP_PREPARSE_BYTES {
        return None;
    }
    let raw = std::fs::read_to_string(path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    if !val.is_object() {
        return None;
    }
    Some(extract_top_level_node_ids_from_value(&val))
}

/// Extrait les identifiants de nœuds de premier niveau depuis un JSON `.op` ou une réponse `inspect`.
fn extract_top_level_node_ids_from_value(val: &Value) -> Vec<String> {
    let mut ids = Vec::new();
    let push_children = |arr: &[Value], out: &mut Vec<String>| {
        for item in arr.iter().take(64) {
            if let Some(id) = item
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !out.iter().any(|existing| existing == id) {
                    out.push(id.to_string());
                }
            }
        }
    };

    if let Some(children) = val.get("children").and_then(Value::as_array) {
        push_children(children, &mut ids);
    }
    if ids.is_empty() {
        if let Some(nodes) = val.get("nodes").and_then(Value::as_array) {
            push_children(nodes, &mut ids);
        }
    }
    if ids.is_empty() {
        if let Some(pages) = val.get("pages").and_then(Value::as_array) {
            let active_page_id = val
                .get("activePageId")
                .or_else(|| val.get("active_page_id"))
                .and_then(Value::as_str);
            let target_page = active_page_id
                .and_then(|aid| {
                    pages
                        .iter()
                        .find(|p| p.get("id").and_then(Value::as_str) == Some(aid))
                })
                .or_else(|| pages.first());
            if let Some(children) = target_page
                .and_then(|p| p.get("children"))
                .and_then(Value::as_array)
            {
                push_children(children, &mut ids);
            }
        }
    }
    ids
}

fn validate_raw_path_input(raw: &str) -> Result<&Path, DesignError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(DesignError::InvalidInput(
            "chemin design vide ou invalide".to_string(),
        ));
    }
    let path = Path::new(trimmed);
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(DesignError::PathOutsideWorkspace(format!(
                "path-traversal '..' interdit : '{trimmed}'"
            )));
        }
    }
    Ok(path)
}

fn check_extension(path: &Path, expected_ext: Option<&str>) -> Result<(), DesignError> {
    let Some(expected) = expected_ext else {
        return Ok(());
    };
    let actual = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    if actual.as_deref() != Some(expected) {
        return Err(DesignError::InvalidInput(format!(
            "extension '.{expected}' requise pour '{}'",
            path.display()
        )));
    }
    Ok(())
}

/// Résout un fichier existant et garantit par canonicalisation (anti-symlink & anti-traversal)
/// qu'il appartient à l'une des `workspace_roots` du projet.
pub fn resolve_confined_existing_path(
    spec: &DesignSpec,
    raw: &str,
    expected_ext: Option<&str>,
) -> Result<PathBuf, DesignError> {
    let input = validate_raw_path_input(raw)?;
    let roots = canonical_roots(spec)?;

    let candidate = if input.is_absolute() {
        input.to_path_buf()
    } else {
        let mut found = None;
        for root in &roots {
            let joined = root.join(input);
            if joined.exists() {
                found = Some(joined);
                break;
            }
        }
        found.ok_or_else(|| {
            DesignError::PathOutsideWorkspace(format!(
                "fichier introuvable dans les workspace_roots : '{}'",
                raw.trim()
            ))
        })?
    };

    let canon = std::fs::canonicalize(&candidate).map_err(|_| {
        DesignError::PathOutsideWorkspace(format!(
            "fichier inaccessible ou introuvable : '{}'",
            raw.trim()
        ))
    })?;

    if !roots.iter().any(|root| canon.starts_with(root)) {
        return Err(DesignError::PathOutsideWorkspace(format!(
            "'{}' sort des racines autorisées du projet",
            raw.trim()
        )));
    }

    check_extension(&canon, expected_ext)?;
    Ok(canon)
}

/// Résout un chemin cible (existant ou à créer) et garantit que son ancêtre existant le plus proche
/// canonicalisé appartient bien à une `workspace_root` autorisée (aucun `..`, aucun symlink sortant).
pub fn resolve_confined_output_path(
    spec: &DesignSpec,
    raw: &str,
    expected_ext: Option<&str>,
) -> Result<PathBuf, DesignError> {
    let input = validate_raw_path_input(raw)?;
    check_extension(input, expected_ext)?;
    let roots = canonical_roots(spec)?;

    let candidate = if input.is_absolute() {
        input.to_path_buf()
    } else {
        let Some(first_root) = roots.first() else {
            return Err(DesignError::Configuration(
                "aucune racine workspace_roots disponible".to_string(),
            ));
        };
        first_root.join(input)
    };

    // Rejette immédiatement tout lien symbolique sur la cible finale (y compris un symlink cassé
    // pour lequel `Path::exists()` renvoie `false`, CWE-59).
    if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
        if meta.file_type().is_symlink() {
            return Err(DesignError::PathOutsideWorkspace(format!(
                "lien symbolique interdit pour '{}'",
                raw.trim()
            )));
        }
    }

    if candidate.exists() {
        let canon = std::fs::canonicalize(&candidate)?;
        if !roots.iter().any(|root| canon.starts_with(root)) {
            return Err(DesignError::PathOutsideWorkspace(format!(
                "'{}' sort des racines autorisées du projet",
                raw.trim()
            )));
        }
        return Ok(canon);
    }

    // Remonte jusqu'à l'ancêtre existant le plus profond et accumule les segments restants,
    // tout en rejetant tout symlink intermédiaire (même cassé).
    let mut missing_segments = Vec::new();
    let mut cursor = candidate.as_path();
    while !cursor.exists() {
        if let Ok(meta) = std::fs::symlink_metadata(cursor) {
            if meta.file_type().is_symlink() {
                return Err(DesignError::PathOutsideWorkspace(format!(
                    "lien symbolique interdit dans le chemin '{}'",
                    raw.trim()
                )));
            }
        }
        let Some(file_name) = cursor.file_name() else {
            return Err(DesignError::PathOutsideWorkspace(format!(
                "aucun ancêtre valide pour '{}'",
                raw.trim()
            )));
        };
        missing_segments.push(file_name.to_os_string());
        let Some(parent) = cursor.parent() else {
            return Err(DesignError::PathOutsideWorkspace(format!(
                "parent introuvable pour '{}'",
                raw.trim()
            )));
        };
        cursor = parent;
    }

    let canon_ancestor = std::fs::canonicalize(cursor)?;
    if !roots.iter().any(|root| canon_ancestor.starts_with(root)) {
        return Err(DesignError::PathOutsideWorkspace(format!(
            "'{}' cible un répertoire hors des racines autorisées",
            raw.trim()
        )));
    }

    let mut rebuilt = canon_ancestor;
    for seg in missing_segments.into_iter().rev() {
        rebuilt.push(seg);
    }
    Ok(rebuilt)
}

fn reject_symlinks_under(root: &Path, rel_path: &Path) -> Result<(), DesignError> {
    let mut current = root.to_path_buf();
    for comp in rel_path.components() {
        let Component::Normal(seg) = comp else {
            return Err(DesignError::PathOutsideWorkspace(
                "composant de chemin non autorisé".to_string(),
            ));
        };
        current.push(seg);
        if let Ok(meta) = std::fs::symlink_metadata(&current) {
            if meta.file_type().is_symlink() {
                return Err(DesignError::PathOutsideWorkspace(format!(
                    "lien symbolique interdit dans le répertoire d'export : '{}'",
                    current.display()
                )));
            }
        }
    }
    Ok(())
}

/// Rejette toute clé de chemin dans `arguments` de `design_call_raw` afin d'imposer le passage
/// par le champ `file_path` confiné (anti-bypass de `workspace_roots`, D010).
fn reject_unconfined_path_arguments(val: &Value) -> Result<(), DesignError> {
    const FORBIDDEN_PATH_KEYS: &[&str] = &[
        "filepath",
        "file_path",
        "path",
        "outputpath",
        "output_path",
        "outputdir",
        "output_dir",
        "inputpath",
        "input_path",
        "targetpath",
        "target_path",
        "destpath",
        "dest_path",
        "destination",
        "sourcepath",
        "source_path",
    ];
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let norm = k.trim().to_ascii_lowercase();
                if FORBIDDEN_PATH_KEYS.contains(&norm.as_str()) {
                    return Err(DesignError::PathOutsideWorkspace(format!(
                        "clé de chemin '{k}' interdite dans 'arguments' de design_call_raw : utilisez le champ confiné 'file_path'"
                    )));
                }
                reject_unconfined_path_arguments(v)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                reject_unconfined_path_arguments(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn scan_design_files(
    spec: &DesignSpec,
    prefix: Option<&str>,
    include_fig: bool,
    limit: usize,
) -> (Vec<DesignFileEntry>, bool) {
    let norm_prefix = prefix
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.replace('\\', "/"));

    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    let mut truncated = false;

    for (root_idx, root) in spec.workspace_roots.iter().enumerate() {
        let Ok(canon_root) = std::fs::canonicalize(root) else {
            continue;
        };
        walk_dir_bounded(
            &canon_root,
            &canon_root,
            root_idx,
            0,
            norm_prefix.as_deref(),
            include_fig,
            limit,
            &mut seen,
            &mut entries,
            &mut truncated,
        );
        if truncated {
            break;
        }
    }

    entries.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    (entries, truncated)
}

#[allow(clippy::too_many_arguments)]
fn walk_dir_bounded(
    root: &Path,
    current: &Path,
    root_idx: usize,
    depth: usize,
    prefix: Option<&str>,
    include_fig: bool,
    limit: usize,
    seen: &mut BTreeSet<PathBuf>,
    out: &mut Vec<DesignFileEntry>,
    truncated: &mut bool,
) {
    if depth > MAX_SCAN_DEPTH || *truncated {
        return;
    }
    let Ok(read_dir) = std::fs::read_dir(current) else {
        return;
    };
    let mut children: Vec<PathBuf> = read_dir.filter_map(|e| e.ok().map(|x| x.path())).collect();
    children.sort();

    for path in children {
        if out.len() >= limit {
            *truncated = true;
            return;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        // Ignore les symlinks lors de l'inventaire pour éviter toute fuite hors racine ou boucle.
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let dir_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if matches!(dir_name, ".git" | "node_modules" | "target") {
                continue;
            }
            walk_dir_bounded(
                root,
                &path,
                root_idx,
                depth + 1,
                prefix,
                include_fig,
                limit,
                seen,
                out,
                truncated,
            );
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        let accepted = ext == "op" || (include_fig && ext == "fig");
        if !accepted {
            continue;
        }
        let Ok(canon) = std::fs::canonicalize(&path) else {
            continue;
        };
        if !canon.starts_with(root) || !seen.insert(canon.clone()) {
            continue;
        }
        let rel = canon
            .strip_prefix(root)
            .unwrap_or(&canon)
            .to_string_lossy()
            .replace('\\', "/");
        if let Some(pref) = prefix {
            if !rel.starts_with(pref) {
                continue;
            }
        }
        let modified_epoch_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        out.push(DesignFileEntry {
            relative_path: rel,
            root_index: root_idx,
            extension: ext,
            size_bytes: meta.len(),
            modified_epoch_secs,
        });
    }
}
