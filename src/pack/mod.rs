pub mod design;
pub mod exec;
pub mod inference;
pub mod protocol;
pub mod repos;
pub mod resources;
pub mod rules;
pub mod writer;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub use design::{
    resolve_safe_design_root, DesignProviderKind, DesignSpec, RawDesignConfig,
    DEFAULT_DESIGN_TIMEOUT_MS,
};
pub use exec::{
    ExecSpec, ExecTargetDef, ExecTransportKind, RawExecConfig, RawExecTargetDef,
    DEFAULT_APPROVAL_TTL_SECS, DEFAULT_EXEC_TIMEOUT_SECS, DEFAULT_MAX_OUTPUT_BYTES,
};
pub use inference::{InferenceSpec, ResolvedModelProfile};
pub use protocol::{GateDef, GateKind, ProtocolSpec};
pub use repos::{
    ForgeEndpointDef, MirrorDef, ReplicationTrigger, RepoCodegraphDef, RepoDef, ReposSpec,
};
pub use resources::{ResourceCategory, ResourceDef, ResourceFilter, ResourceStatus, ResourcesSpec};
pub use rules::{ProfileSelector, RuleDef, RuleLevel, RuleScope, RulesSpec, StageSelector};
pub use writer::{
    detect_inline_yaml_secret, parse_and_validate_yaml_import, upsert_resource_in_writable_pack,
    validate_and_render_draft, write_project_pack_to_data_dir, InferenceDraft,
    PackValidationReport, PackWriteError, ProfileGatesDraft, ProjectPackDraft, ProtocolDraft,
    YamlImportFileDiff, YamlImportPreview,
};

#[derive(Debug, Error)]
pub enum PackError {
    #[error("répertoire de packs introuvable : {0}")]
    MissingDirectory(PathBuf),
    #[error("manifeste pack.yaml introuvable dans : {0}")]
    MissingManifest(PathBuf),
    #[error("aucun pack valide trouvé dans : {0}")]
    NoPacksFound(PathBuf),
    #[error("identifiant de projet dupliqué : {0}")]
    DuplicateProjectId(String),
    #[error("erreur de lecture du pack : {0}")]
    Io(#[from] std::io::Error),
    #[error("erreur YAML dans {path} : {message}")]
    Yaml { path: PathBuf, message: String },
    #[error("manifeste invalide : {0}")]
    InvalidManifest(String),
    #[error("protocole YAML invalide : {0}")]
    InvalidProtocol(String),
    #[error("règles YAML invalides : {0}")]
    InvalidRules(String),
    #[error("configuration d'inférence YAML invalide : {0}")]
    InvalidInference(String),
    #[error("catalogue repos.yaml invalide : {0}")]
    InvalidRepos(String),
    #[error("catalogue resources.yaml invalide : {0}")]
    InvalidResources(String),
    #[error("configuration design.yaml invalide : {0}")]
    InvalidDesign(String),
    #[error("configuration exec.yaml invalide : {0}")]
    InvalidExec(String),
}

/// Déclaration d'un vault Obsidian dans `pack.yaml` (`vaults:`).
///
/// Un vault peut être :
/// - **local** (`path:` relatif au pack ou confiné sous `TRIMTAB_VAULT_ROOT`), ou
/// - **Git natif** (`git_url:` + `branch`/`token_env`/`subdir` optionnels — cloné éphémèrement selon D012,
///   jeton résolu via `<token_env>_FILE` en priorité selon D010, zéro sidecar `git-sync`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultDef {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default = "default_vault_role")]
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subdir: Option<String>,
}

fn default_vault_role() -> String {
    "docs".to_string()
}

/// Vault Obsidian résolu (local confiné anti-path-traversal OU Git natif éphémère D012).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolvedVault {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subdir: Option<String>,
}

impl ResolvedVault {
    pub fn local(
        id: impl Into<String>,
        name: impl Into<String>,
        path: PathBuf,
        role: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            path,
            role: role.into(),
            git_url: None,
            branch: None,
            token_env: None,
            subdir: None,
        }
    }

    /// Indique si ce vault est synchronisé nativement depuis un dépôt Git distant (D012).
    pub const fn is_git(&self) -> bool {
        self.git_url.is_some()
    }
}

/// Valide un nom de variable d'environnement pour `token_env` (D010 : jamais de secret brut).
fn validate_env_var_name(raw: &str) -> Result<String, PackError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PackError::InvalidManifest(
            "token_env ne peut pas être vide".to_string(),
        ));
    }
    let mut chars = trimmed.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !first_ok || !rest_ok {
        return Err(PackError::InvalidManifest(format!(
            "token_env invalide '{trimmed}' : utilisez un nom de variable d'environnement [A-Za-z_][A-Za-z0-9_]* (jamais un secret brut, D010)"
        )));
    }
    Ok(trimmed.to_string())
}

/// Valide un sous-répertoire relatif dans un vault Git (anti-path-traversal).
fn validate_vault_subdir(raw: &str) -> Result<String, PackError> {
    let trimmed = raw.trim().replace('\\', "/");
    let trimmed = trimmed.trim_matches('/');
    if trimmed.is_empty() {
        return Err(PackError::InvalidManifest(
            "subdir de vault Git ne peut pas être vide".to_string(),
        ));
    }
    if trimmed.contains('\0') || trimmed.chars().any(char::is_control) {
        return Err(PackError::InvalidManifest(
            "subdir de vault Git invalide : caractère de contrôle interdit".to_string(),
        ));
    }
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if matches!(
                    s.as_ref(),
                    "90-Archives" | "99-Pieces-jointes" | ".obsidian" | ".trash" | ".git"
                ) {
                    return Err(PackError::InvalidManifest(format!(
                        "subdir de vault Git interdit '{trimmed}' : le dossier '{s}' est exclu (D004)"
                    )));
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(PackError::InvalidManifest(format!(
                    "subdir de vault Git invalide '{trimmed}' : chemin relatif confiné requis (sans '..')"
                )));
            }
        }
    }
    Ok(trimmed.to_string())
}

/// Valide et résout une déclaration `VaultDef` (locale ou Git natif).
pub fn resolve_vault_def(pack_dir: &Path, v: &VaultDef) -> Result<ResolvedVault, PackError> {
    let vid = v.id.trim();
    if vid.is_empty()
        || !vid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(PackError::InvalidManifest(format!(
            "identifiant de vault invalide '{}' : utilisez uniquement [a-zA-Z0-9_-]",
            v.id
        )));
    }
    let name = if v.name.trim().is_empty() {
        vid.to_string()
    } else {
        v.name.trim().to_string()
    };
    let role = if v.role.trim().is_empty() {
        default_vault_role()
    } else {
        v.role.trim().to_string()
    };

    let git_url_opt = v
        .git_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let path_trimmed = v.path.trim();

    if let Some(raw_git_url) = git_url_opt {
        if !path_trimmed.is_empty() {
            return Err(PackError::InvalidManifest(format!(
                "vault '{vid}' : déclarez soit 'path' (local), soit 'git_url' (Git natif), pas les deux"
            )));
        }
        let clean_url = crate::forge::validate_git_clone_url(raw_git_url)
            .map_err(|e| PackError::InvalidManifest(format!("vault '{vid}' : {e}")))?;
        let branch = match v.branch.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(br) => {
                if br.starts_with('-') || br.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    return Err(PackError::InvalidManifest(format!(
                        "vault '{vid}' : nom de branche Git invalide '{br}'"
                    )));
                }
                Some(br.to_string())
            }
            None => None,
        };
        let token_env = match v
            .token_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(env_name) => Some(validate_env_var_name(env_name)?),
            None => None,
        };
        let subdir = match v.subdir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(sub) => Some(validate_vault_subdir(sub)?),
            None => None,
        };
        Ok(ResolvedVault {
            id: vid.to_string(),
            name,
            path: PathBuf::new(),
            role,
            git_url: Some(clean_url),
            branch,
            token_env,
            subdir,
        })
    } else {
        if path_trimmed.is_empty() {
            return Err(PackError::InvalidManifest(format!(
                "vault '{vid}' : renseignez un chemin local 'path' ou une URL 'git_url'"
            )));
        }
        let resolved_path = resolve_safe_vault_dir(pack_dir, path_trimmed)?;
        Ok(ResolvedVault::local(vid, name, resolved_path, role))
    }
}

/// Manifeste d'un pack déclaratif scopé par projet (D011).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackManifest {
    pub version: u32,
    pub id: String,
    #[serde(default)]
    pub project_id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Chemin optionnel du vault documentaire du projet (rétrocompatibilité ; préférer `vaults:` pour le multi-vaults).
    #[serde(default)]
    pub vault_dir: Option<String>,
    /// Liste nommée de vaults Obsidian confinés sous `TRIMTAB_VAULT_ROOT` ou relatifs au pack.
    #[serde(default)]
    pub vaults: Vec<VaultDef>,
    #[serde(default)]
    pub files: PackFiles,
    /// Configuration inline optionnelle du studio de design (alternative à `files.design`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub design: Option<RawDesignConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackFiles {
    #[serde(default)]
    pub protocols: Option<String>,
    #[serde(default)]
    pub rules: Option<String>,
    #[serde(default)]
    pub inference: Option<String>,
    #[serde(default)]
    pub repos: Option<String>,
    #[serde(default)]
    pub resources: Option<String>,
    #[serde(default)]
    pub design: Option<String>,
    #[serde(default)]
    pub exec: Option<String>,
}

/// Marqueur explicite d'un overlay `/data/packs/<id>` promu volontairement par un humain sur un
/// pack `/config/packs:ro` (D021, A8=a).
pub const OVERLAY_MARKER_FILE: &str = ".trimtab-overlay";

/// Liste blanche stricte des fichiers YAML éditables via l'API granulaire Admin (anti-traversal).
pub const ALLOWED_PACK_FILES: &[&str] = &[
    "pack.yaml",
    "protocols.yaml",
    "rules.yaml",
    "inference.yaml",
    "repos.yaml",
    "resources.yaml",
    "design.yaml",
    "exec.yaml",
];

/// Origine d'un pack déclaratif chargé (D011 : séparation `/config/packs:ro` vs `/data/packs`,
/// complétée D021 A8=a par l'overlay contrôlé `data_overlay`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PackSource {
    #[default]
    ConfigRo,
    DataWritable,
    DataOverlay,
}

impl PackSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConfigRo => "config_ro",
            Self::DataWritable => "data_rw",
            Self::DataOverlay => "data_overlay",
        }
    }

    pub const fn is_editable(self) -> bool {
        matches!(self, Self::DataWritable | Self::DataOverlay)
    }
}

/// Pack d'un projet chargé et validé en mémoire avec empreinte SHA-256 et préfixe Qdrant (D011).
#[derive(Debug, Clone, Serialize)]
pub struct LoadedPack {
    pub project_id: String,
    pub qdrant_prefix: String,
    pub source: PackSource,
    #[serde(skip_serializing)]
    pub source_dir: PathBuf,
    pub manifest: PackManifest,
    pub sha256: String,
    pub yaml_files: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault_dir: Option<PathBuf>,
    #[serde(default)]
    pub vaults: Vec<ResolvedVault>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<ProtocolSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules: Option<RulesSpec>,
    #[serde(default)]
    pub inference: InferenceSpec,
    #[serde(default)]
    pub repos: ReposSpec,
    #[serde(default)]
    pub resources: ResourcesSpec,
    #[serde(default)]
    pub design: DesignSpec,
    #[serde(default)]
    pub exec: ExecSpec,
}

/// Registre multi-projets de packs déclaratifs chargés au démarrage (D011).
#[derive(Debug, Clone, Serialize)]
pub struct PackRegistry {
    pub projects: BTreeMap<String, LoadedPack>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merge_conflicts: Vec<String>,
}

#[derive(Debug)]
struct PackStoreInner {
    registry: Arc<PackRegistry>,
    by_project: BTreeMap<String, Arc<LoadedPack>>,
}

impl PackStoreInner {
    fn from_registry(registry: Arc<PackRegistry>) -> Self {
        let by_project = registry
            .projects
            .iter()
            .map(|(k, v)| (k.clone(), Arc::new(v.clone())))
            .collect();
        Self {
            registry,
            by_project,
        }
    }
}

/// Conteneur partagé rechargeable à chaud (`RwLock`) avec lookup `Arc<LoadedPack>` sans copie (D011, D015).
#[derive(Debug, Clone)]
pub struct PackStore {
    inner: Arc<RwLock<PackStoreInner>>,
}

impl PackStore {
    pub fn new(registry: Arc<PackRegistry>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(PackStoreInner::from_registry(registry))),
        }
    }

    /// Renvoie un instantané léger (`Arc::clone`) du registre complet.
    pub fn snapshot(&self) -> Arc<PackRegistry> {
        match self.inner.read() {
            Ok(guard) => Arc::clone(&guard.registry),
            Err(poisoned) => Arc::clone(&poisoned.into_inner().registry),
        }
    }

    /// Lookup O(log N) sans cloner le pack (`Arc<LoadedPack>`).
    pub fn get(&self, project_id: &str) -> Option<Arc<LoadedPack>> {
        match self.inner.read() {
            Ok(guard) => guard.by_project.get(project_id).map(Arc::clone),
            Err(poisoned) => poisoned
                .into_inner()
                .by_project
                .get(project_id)
                .map(Arc::clone),
        }
    }

    /// Remplace atomiquement le registre actif après validation complète sur disque.
    pub fn replace(&self, next: Arc<PackRegistry>) {
        let state = PackStoreInner::from_registry(next);
        match self.inner.write() {
            Ok(mut guard) => *guard = state,
            Err(poisoned) => *poisoned.into_inner() = state,
        }
    }
}

impl From<Arc<PackRegistry>> for PackStore {
    fn from(registry: Arc<PackRegistry>) -> Self {
        Self::new(registry)
    }
}

fn resolve_safe_pack_file(dir: &Path, rel: &str) -> Result<PathBuf, PackError> {
    let trimmed = rel.trim();
    if trimmed.is_empty() {
        return Err(PackError::InvalidManifest(
            "chemin de fichier de pack vide".to_string(),
        ));
    }
    let rel_path = Path::new(trimmed);
    for comp in rel_path.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(PackError::InvalidManifest(format!(
                    "chemin de fichier de pack interdit hors du dossier du pack : '{trimmed}'"
                )));
            }
        }
    }
    Ok(dir.join(rel_path))
}

/// Vrai pour un chemin absolu ou seulement enraciné (`/vault`).
///
/// Les packs décrivent des chemins de conteneur. Sous Windows, `/vault` est enraciné sans être
/// absolu (aucune lettre de lecteur) : le classer « relatif » le ferait refuser à tort, alors que
/// le confinement sous la racine autorisée s'applique de la même façon sur tous les systèmes.
pub(crate) fn is_rooted_path(path: &Path) -> bool {
    path.is_absolute() || path.has_root()
}

/// Valide un champ `vault_dir` de `pack.yaml` contre tout path-traversal (`..`, nul, chemins absolus hors racine autorisée).
/// - Chemin relatif (ex. `vault`, `docs/vault`) : résolu strictement sous le dossier du pack.
/// - Chemin absolu (ex. `/vault`, `/vault/mon-projet`) : autorisé uniquement sous `TRIMTAB_VAULT_ROOT` (défaut `/vault`).
pub fn resolve_safe_vault_dir(pack_dir: &Path, raw: &str) -> Result<PathBuf, PackError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(PackError::InvalidManifest(
            "chemin vault_dir vide ou invalide".to_string(),
        ));
    }
    let candidate = Path::new(trimmed);
    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(PackError::InvalidManifest(format!(
                "path-traversal interdit dans vault_dir : '{trimmed}'"
            )));
        }
    }

    if is_rooted_path(candidate) {
        let allowed_root_str = std::env::var("TRIMTAB_VAULT_ROOT")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/vault".to_string());
        let allowed_root = Path::new(&allowed_root_str);
        if !candidate.starts_with(allowed_root) {
            return Err(PackError::InvalidManifest(format!(
                "chemin absolu vault_dir interdit hors de '{}' : '{trimmed}'",
                allowed_root.display()
            )));
        }
        return Ok(candidate.to_path_buf());
    }

    resolve_safe_pack_file(pack_dir, trimmed)
}

/// Calcule le préfixe de collections Qdrant isolé par projet (D011).
pub fn qdrant_prefix_for_project(project_id: &str) -> String {
    let sanitized: String = project_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("trimtab_{sanitized}")
}

/// Construit le nom d'alias Qdrant scopé par projet (ex. `trimtab_default_code`).
pub fn qdrant_collection_alias(project_id: &str, kind: &str) -> String {
    format!("{}_{}", qdrant_prefix_for_project(project_id), kind)
}

impl LoadedPack {
    pub fn load_from_dir(dir: &Path) -> Result<Self, PackError> {
        if !dir.is_dir() {
            return Err(PackError::MissingDirectory(dir.to_path_buf()));
        }

        let manifest_path = dir.join("pack.yaml");
        if !manifest_path.is_file() {
            return Err(PackError::MissingManifest(dir.to_path_buf()));
        }

        let raw_manifest = std::fs::read_to_string(&manifest_path)?;
        let manifest: PackManifest =
            serde_saphyr::from_str(&raw_manifest).map_err(|source| PackError::Yaml {
                path: manifest_path.clone(),
                message: source.to_string(),
            })?;

        if manifest.version != 1 {
            return Err(PackError::InvalidManifest(format!(
                "version non supportée : {} (attendu : 1)",
                manifest.version
            )));
        }
        if manifest.id.trim().is_empty() {
            return Err(PackError::InvalidManifest(
                "le champ 'id' ne peut pas être vide".to_string(),
            ));
        }

        let fallback_project = dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&manifest.id)
            .to_string();
        let project_id = manifest
            .project_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(fallback_project);
        let qdrant_prefix = qdrant_prefix_for_project(&project_id);

        let legacy_vault_dir = match manifest
            .vault_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(resolve_safe_vault_dir(dir, raw)?),
            None => None,
        };

        let mut vaults = Vec::with_capacity(manifest.vaults.len().max(1));
        let mut seen_vault_ids = BTreeSet::new();
        for v in &manifest.vaults {
            let resolved = resolve_vault_def(dir, v)?;
            if !seen_vault_ids.insert(resolved.id.clone()) {
                return Err(PackError::InvalidManifest(format!(
                    "identifiant de vault dupliqué : '{}'",
                    resolved.id
                )));
            }
            vaults.push(resolved);
        }

        // Rétrocompatibilité : si `vault_dir` est défini et qu'aucun vault nommé n'est listé,
        // on expose un vault par défaut `id: "default"`. Si `vaults:` est défini sans `vault_dir`,
        // on conserve le premier vault local comme `vault_dir` par défaut.
        if vaults.is_empty() {
            if let Some(ref p) = legacy_vault_dir {
                vaults.push(ResolvedVault::local(
                    "default",
                    "Vault principal",
                    p.clone(),
                    default_vault_role(),
                ));
            }
        } else if let Some(ref p) = legacy_vault_dir {
            if !vaults.iter().any(|v| !v.is_git() && v.path == *p)
                && !seen_vault_ids.contains("default")
            {
                vaults.insert(
                    0,
                    ResolvedVault::local(
                        "default",
                        "Vault principal",
                        p.clone(),
                        default_vault_role(),
                    ),
                );
            }
        }
        let vault_dir = legacy_vault_dir
            .or_else(|| vaults.iter().find(|v| !v.is_git()).map(|v| v.path.clone()));

        let protocol = match &manifest.files.protocols {
            Some(rel) => Some(ProtocolSpec::load_from_file(&resolve_safe_pack_file(
                dir, rel,
            )?)?),
            None => None,
        };
        let rules = match &manifest.files.rules {
            Some(rel) => Some(RulesSpec::load_from_file(&resolve_safe_pack_file(
                dir, rel,
            )?)?),
            None => None,
        };
        let inference = match &manifest.files.inference {
            Some(rel) => InferenceSpec::load_from_file(&resolve_safe_pack_file(dir, rel)?)?,
            None => InferenceSpec::default(),
        };
        let repos = match &manifest.files.repos {
            Some(rel) => ReposSpec::load_from_file(&resolve_safe_pack_file(dir, rel)?)?,
            None => ReposSpec::default(),
        };
        let resources = match &manifest.files.resources {
            Some(rel) => ResourcesSpec::load_from_file(&resolve_safe_pack_file(dir, rel)?)?,
            None => ResourcesSpec::default(),
        };
        let design = match (&manifest.files.design, manifest.design.clone()) {
            (Some(rel), _) => {
                let path = resolve_safe_pack_file(dir, rel)?;
                DesignSpec::load_from_file(dir, &path)?
            }
            (None, Some(inline)) => DesignSpec::from_raw(dir, inline, false)?,
            (None, None) => DesignSpec::default(),
        };
        let exec = match &manifest.files.exec {
            Some(rel) => ExecSpec::load_from_file(&resolve_safe_pack_file(dir, rel)?)?,
            None => {
                let default_exec_path = dir.join("exec.yaml");
                if default_exec_path.is_file() {
                    ExecSpec::load_from_file(&default_exec_path)?
                } else {
                    ExecSpec::default()
                }
            }
        };

        let mut yaml_entries: Vec<(String, Vec<u8>)> = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file() {
                let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
                if matches!(ext, "yaml" | "yml") {
                    let name = entry.file_name().to_string_lossy().to_string();
                    let bytes = std::fs::read(&path)?;
                    let _: serde::de::IgnoredAny =
                        serde_saphyr::from_slice(&bytes).map_err(|source| PackError::Yaml {
                            path: path.clone(),
                            message: source.to_string(),
                        })?;
                    yaml_entries.push((name, bytes));
                }
            }
        }
        yaml_entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut hasher = Sha256::new();
        let mut yaml_files = Vec::with_capacity(yaml_entries.len());
        for (name, bytes) in &yaml_entries {
            hasher.update(name.as_bytes());
            hasher.update(b"\0");
            hasher.update(bytes);
            hasher.update(b"\0");
            yaml_files.push(name.clone());
        }

        Ok(Self {
            project_id,
            qdrant_prefix,
            source: PackSource::ConfigRo,
            source_dir: dir.to_path_buf(),
            manifest,
            sha256: hex::encode(hasher.finalize()),
            yaml_files,
            vault_dir,
            vaults,
            protocol,
            rules,
            inference,
            repos,
            resources,
            design,
            exec,
        })
    }

    /// Retourne le vault déclaré correspondant à `vault_id`.
    pub fn find_vault(&self, vault_id: &str) -> Option<&ResolvedVault> {
        self.vaults.iter().find(|v| v.id == vault_id)
    }
}

impl PackRegistry {
    /// Charge soit un pack unique (`dir/pack.yaml`), soit un répertoire multi-projets
    /// contenant des sous-dossiers `<projet>/pack.yaml` (D011).
    pub fn load_from_path(root: &Path) -> Result<Self, PackError> {
        if !root.is_dir() {
            return Err(PackError::MissingDirectory(root.to_path_buf()));
        }

        let mut projects = BTreeMap::new();
        if root.join("pack.yaml").is_file() {
            let pack = LoadedPack::load_from_dir(root)?;
            projects.insert(pack.project_id.clone(), pack);
            return Ok(Self {
                projects,
                merge_conflicts: Vec::new(),
            });
        }

        let mut subdirs: Vec<PathBuf> = Vec::new();
        for entry in std::fs::read_dir(root)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() && path.join("pack.yaml").is_file() {
                subdirs.push(path);
            }
        }
        subdirs.sort();

        for subdir in subdirs {
            let pack = LoadedPack::load_from_dir(&subdir)?;
            if projects.contains_key(&pack.project_id) {
                return Err(PackError::DuplicateProjectId(pack.project_id));
            }
            projects.insert(pack.project_id.clone(), pack);
        }

        if projects.is_empty() {
            return Err(PackError::NoPacksFound(root.to_path_buf()));
        }

        Ok(Self {
            projects,
            merge_conflicts: Vec::new(),
        })
    }

    /// Fusionne `/config/packs:ro` (`config_dir`) et `/data/packs` (`data_dir`) sans écrasement silencieux :
    /// tout `project_id` déjà présent dans `config_dir` est conservé intact et un avertissement explicite
    /// est consigné dans `merge_conflicts`.
    pub fn load_merged(config_dir: &Path, data_dir: Option<&Path>) -> Result<Self, PackError> {
        let mut projects = BTreeMap::new();
        let mut merge_conflicts = Vec::new();

        if config_dir.is_dir() {
            match Self::load_from_path(config_dir) {
                Ok(cfg_reg) => {
                    for (id, mut pack) in cfg_reg.projects {
                        pack.source = PackSource::ConfigRo;
                        projects.insert(id, pack);
                    }
                }
                Err(PackError::NoPacksFound(_)) => {}
                Err(err) => return Err(err),
            }
        }

        if let Some(data_root) = data_dir {
            if data_root.is_dir() && data_root != config_dir {
                let mut subdirs: Vec<PathBuf> = Vec::new();
                for entry in std::fs::read_dir(data_root)? {
                    let entry = entry?;
                    let path = entry.path();
                    if path.is_dir() && path.join("pack.yaml").is_file() {
                        subdirs.push(path);
                    }
                }
                subdirs.sort();
                for subdir in subdirs {
                    let mut pack = LoadedPack::load_from_dir(&subdir)?;
                    let is_overlay = subdir.join(OVERLAY_MARKER_FILE).is_file();
                    if projects.contains_key(&pack.project_id) {
                        if is_overlay {
                            pack.source = PackSource::DataOverlay;
                            projects.insert(pack.project_id.clone(), pack);
                            continue;
                        }
                        merge_conflicts.push(format!(
                            "conflit de fusion ignoré pour '{}' : le pack de {} (lecture seule) est conservé sans écrasement par {}",
                            pack.project_id,
                            config_dir.display(),
                            subdir.display()
                        ));
                        continue;
                    }
                    pack.source = if is_overlay {
                        PackSource::DataOverlay
                    } else {
                        PackSource::DataWritable
                    };
                    projects.insert(pack.project_id.clone(), pack);
                }
            }
        }

        if projects.is_empty() {
            return Err(PackError::NoPacksFound(config_dir.to_path_buf()));
        }

        Ok(Self {
            projects,
            merge_conflicts,
        })
    }

    pub fn get(&self, project_id: &str) -> Option<&LoadedPack> {
        self.projects.get(project_id)
    }

    pub fn len(&self) -> usize {
        self.projects.len()
    }

    pub fn is_empty(&self) -> bool {
        self.projects.is_empty()
    }
}

/// Vérifie qu'un nom de fichier de pack appartient à la liste blanche stricte (anti-traversal).
pub fn is_allowed_pack_file(file_name: &str) -> bool {
    ALLOWED_PACK_FILES.contains(&file_name)
}

/// Promeut un pack `/config/packs:ro` en overlay éditable dans `data_packs_dir/<project_id>`
/// avec le marqueur `.trimtab-overlay` (D021, A8=a). Ne modifie jamais `/config/packs:ro`.
pub fn promote_pack_to_overlay(
    pack: &LoadedPack,
    data_packs_dir: &Path,
) -> Result<LoadedPack, PackError> {
    std::fs::create_dir_all(data_packs_dir)?;
    let target_dir = data_packs_dir.join(&pack.project_id);
    std::fs::create_dir_all(&target_dir)?;

    for entry in std::fs::read_dir(&pack.source_dir)? {
        let entry = entry?;
        let src = entry.path();
        if !src.is_file() {
            continue;
        }
        let ext = src.extension().and_then(|e| e.to_str()).unwrap_or("");
        if matches!(ext, "yaml" | "yml") {
            let dest = target_dir.join(entry.file_name());
            std::fs::copy(&src, &dest)?;
        }
    }

    let marker_path = target_dir.join(OVERLAY_MARKER_FILE);
    std::fs::write(
        &marker_path,
        format!(
            "overlay_for={}\nsource_dir={}\n",
            pack.project_id,
            pack.source_dir.display()
        ),
    )?;

    let mut loaded = LoadedPack::load_from_dir(&target_dir)?;
    loaded.source = PackSource::DataOverlay;
    Ok(loaded)
}

/// Valide dans un dossier temporaire l'édition d'un fichier YAML unique du pack, puis l'écrit
/// atomiquement dans `pack.source_dir` (si `!dry_run`). Retourne `(old_sha, new_sha, changed)`.
pub fn update_single_pack_file(
    pack: &LoadedPack,
    file_name: &str,
    content: &str,
    dry_run: bool,
) -> Result<(String, String, bool), PackError> {
    if !is_allowed_pack_file(file_name) {
        return Err(PackError::InvalidManifest(format!(
            "fichier de pack non autorisé : '{file_name}' (autorisés : {})",
            ALLOWED_PACK_FILES.join(", ")
        )));
    }
    if let Some(reason) = writer::detect_inline_yaml_secret(content) {
        return Err(PackError::InvalidManifest(format!(
            "secret en clair détecté dans '{file_name}' (D010) : {reason}"
        )));
    }

    // Dossier de validation temporaire frère afin de vérifier la cohérence complète du pack
    // (manifeste + références inter-fichiers + SHA-256) avant toute écriture effective.
    let staging_name = format!(
        ".staging-{}-{}",
        pack.project_id,
        jiff::Timestamp::now().as_nanosecond()
    );
    let staging_parent = pack
        .source_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let staging_dir = staging_parent.join(staging_name);
    std::fs::create_dir_all(&staging_dir)?;

    let result = (|| -> Result<(String, String, bool), PackError> {
        for entry in std::fs::read_dir(&pack.source_dir)? {
            let entry = entry?;
            let src = entry.path();
            if !src.is_file() {
                continue;
            }
            let ext = src.extension().and_then(|e| e.to_str()).unwrap_or("");
            if matches!(ext, "yaml" | "yml") {
                std::fs::copy(&src, staging_dir.join(entry.file_name()))?;
            }
        }
        std::fs::write(staging_dir.join(file_name), content.as_bytes())?;

        // Si le fichier n'était pas encore référencé dans `pack.yaml` (ex. ajout d'un `exec.yaml`
        // ou `rules.yaml`), le rechargement complet vérifie déjà sa syntaxe YAML et son intégration.
        let validated = LoadedPack::load_from_dir(&staging_dir)?;
        if validated.project_id != pack.project_id {
            return Err(PackError::InvalidManifest(format!(
                "project_id ne peut pas être modifié lors d'une édition de fichier ('{}' -> '{}')",
                pack.project_id, validated.project_id
            )));
        }

        let old_sha = pack.sha256.clone();
        let new_sha = validated.sha256;
        let changed = old_sha != new_sha;

        if !dry_run {
            let dest = pack.source_dir.join(file_name);
            let tmp_dest = pack.source_dir.join(format!(".{file_name}.tmp"));
            std::fs::write(&tmp_dest, content.as_bytes())?;
            if let Err(err) = std::fs::rename(&tmp_dest, &dest) {
                let _ = std::fs::remove_file(&tmp_dest);
                return Err(PackError::Io(err));
            }
        }

        Ok((old_sha, new_sha, changed))
    })();

    let _ = std::fs::remove_dir_all(&staging_dir);
    result
}

#[cfg(test)]
mod tests {
    use super::{qdrant_collection_alias, qdrant_prefix_for_project};

    #[test]
    fn builds_isolated_qdrant_prefixes() {
        assert_eq!(
            qdrant_prefix_for_project("Mon-Projet"),
            "trimtab_mon_projet"
        );
        assert_eq!(
            qdrant_collection_alias("Mon-Projet", "code"),
            "trimtab_mon_projet_code"
        );
    }
}
