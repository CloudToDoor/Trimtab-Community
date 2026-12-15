//! Configuration déclarative du studio de design local par projet (`design.yaml` ou bloc `design:` dans `pack.yaml` — D016).

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::pack::{is_rooted_path, PackError};

pub const DEFAULT_DESIGN_TIMEOUT_MS: u64 = 15_000;
const MIN_DESIGN_TIMEOUT_MS: u64 = 200;
const MAX_DESIGN_TIMEOUT_MS: u64 = 300_000;

/// Moteur de design vectoriel supporté par Trimtab (D016).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DesignProviderKind {
    #[default]
    Openpencil,
}

impl DesignProviderKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Openpencil => "openpencil",
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "openpencil" | "open-pencil-rs" | "zseven-openpencil" => Some(Self::Openpencil),
            _ => None,
        }
    }
}

/// Configuration brute désérialisée depuis `design.yaml` ou le champ inline `design:` de `pack.yaml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RawDesignConfig {
    #[serde(default)]
    pub version: Option<u32>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub provider: DesignProviderKind,
    #[serde(default)]
    pub workspace_roots: Vec<String>,
    #[serde(default)]
    pub mcp_url: Option<String>,
    /// Variable d'environnement optionnelle portant le jeton `X-OpenPencil-Token` (supporte `*_FILE`, D010).
    #[serde(default)]
    pub token_env: Option<String>,
    /// Surcharge optionnelle du fichier de découverte JSON (défaut `~/.openpencil/.op-mcp-port`).
    #[serde(default)]
    pub port_file: Option<String>,
    #[serde(default)]
    pub desktop_binary: Option<String>,
    #[serde(default)]
    pub cli_binary: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Sécurité par défaut : `true` tant que non explicitement passé à `false` (D016).
    #[serde(default)]
    pub read_only: Option<bool>,
    #[serde(default)]
    pub raw_allowlist: Vec<String>,
    #[serde(default)]
    pub raw_denylist: Option<Vec<String>>,
}

/// Spécification design résolue, validée et confinée dans `LoadedPack` (D011, D016).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DesignSpec {
    pub enabled: bool,
    pub provider: DesignProviderKind,
    pub workspace_roots: Vec<PathBuf>,
    pub mcp_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_file: Option<PathBuf>,
    pub desktop_binary: String,
    pub cli_binary: String,
    pub timeout_ms: u64,
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_allowlist: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_denylist: Vec<String>,
}

impl Default for DesignSpec {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: DesignProviderKind::Openpencil,
            workspace_roots: Vec::new(),
            mcp_url: "auto".to_string(),
            token_env: None,
            port_file: None,
            desktop_binary: "openpencil-desktop".to_string(),
            cli_binary: "op".to_string(),
            timeout_ms: DEFAULT_DESIGN_TIMEOUT_MS,
            read_only: true,
            raw_allowlist: Vec::new(),
            raw_denylist: default_raw_denylist(),
        }
    }
}

pub fn default_raw_denylist() -> Vec<String> {
    vec![
        "openpencil/shutdown".to_string(),
        "spawn_agents".to_string(),
    ]
}

/// Résout et confine une racine d'espace de travail design contre tout path-traversal :
/// - Chemin relatif (ex. `design`, `assets/maquettes`) : résolu strictement sous `pack_dir`.
/// - Chemin absolu (ex. `/design/mon-projet`) : autorisé uniquement sous `TRIMTAB_DESIGN_ROOT` (défaut `/design`).
pub fn resolve_safe_design_root(pack_dir: &Path, raw: &str) -> Result<PathBuf, PackError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(PackError::InvalidDesign(
            "chemin workspace_roots vide ou invalide".to_string(),
        ));
    }
    let candidate = Path::new(trimmed);
    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(PackError::InvalidDesign(format!(
                "path-traversal interdit dans workspace_roots : '{trimmed}'"
            )));
        }
    }

    if is_rooted_path(candidate) {
        let allowed_root_str = std::env::var("TRIMTAB_DESIGN_ROOT")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/design".to_string());
        let allowed_root = Path::new(&allowed_root_str);
        if !candidate.starts_with(allowed_root) {
            return Err(PackError::InvalidDesign(format!(
                "chemin absolu workspace_roots interdit hors de '{}' : '{trimmed}'",
                allowed_root.display()
            )));
        }
        return Ok(candidate.to_path_buf());
    }

    for comp in candidate.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(PackError::InvalidDesign(format!(
                    "chemin relatif workspace_roots interdit : '{trimmed}'"
                )));
            }
        }
    }
    Ok(pack_dir.join(candidate))
}

fn resolve_safe_port_file(pack_dir: &Path, raw: &str) -> Result<PathBuf, PackError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(PackError::InvalidDesign(
            "chemin port_file vide ou invalide".to_string(),
        ));
    }
    let candidate = Path::new(trimmed);
    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(PackError::InvalidDesign(format!(
                "path-traversal interdit dans port_file : '{trimmed}'"
            )));
        }
    }
    if is_rooted_path(candidate) {
        Ok(candidate.to_path_buf())
    } else {
        Ok(pack_dir.join(candidate))
    }
}

fn allow_custom_design_binary() -> bool {
    std::env::var("TRIMTAB_ALLOW_CUSTOM_DESIGN_BINARY")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn sanitize_binary_name(
    raw: Option<&str>,
    default: &str,
    field: &str,
) -> Result<String, PackError> {
    const ALLOWED_BINARIES: &[&str] = &[
        "op",
        "op.exe",
        "openpencil",
        "openpencil.exe",
        "openpencil-desktop",
        "openpencil-desktop.exe",
        "openpencil-cli",
        "openpencil-cli.exe",
    ];
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => {
            if v.contains('\0')
                || v.contains('\n')
                || v.contains('\r')
                || v.contains("..")
                || v.chars().any(char::is_whitespace)
            {
                return Err(PackError::InvalidDesign(format!(
                    "valeur invalide pour '{field}'"
                )));
            }
            let has_sep = v.contains('/') || v.contains('\\');
            if has_sep {
                if !allow_custom_design_binary() {
                    return Err(PackError::InvalidDesign(format!(
                        "chemin binaire arbitraire interdit pour '{field}' (utilisez un nom de binaire OpenPencil autorisé ou TRIMTAB_ALLOW_CUSTOM_DESIGN_BINARY=1)"
                    )));
                }
            } else if !ALLOWED_BINARIES.iter().any(|a| a.eq_ignore_ascii_case(v))
                && !allow_custom_design_binary()
            {
                return Err(PackError::InvalidDesign(format!(
                    "binaire '{v}' non autorisé pour '{field}' (attendu : openpencil-desktop, op ou openpencil)"
                )));
            }
            Ok(v.to_string())
        }
        None => Ok(default.to_string()),
    }
}

impl DesignSpec {
    pub fn load_from_file(pack_dir: &Path, path: &Path) -> Result<Self, PackError> {
        let raw_text = std::fs::read_to_string(path)?;
        Self::parse_str(pack_dir, &raw_text, path)
    }

    pub fn parse_str(pack_dir: &Path, raw_text: &str, path: &Path) -> Result<Self, PackError> {
        let raw: RawDesignConfig =
            serde_saphyr::from_str(raw_text).map_err(|source| PackError::Yaml {
                path: path.to_path_buf(),
                message: source.to_string(),
            })?;
        Self::from_raw(pack_dir, raw, true)
    }

    pub fn from_raw(
        pack_dir: &Path,
        raw: RawDesignConfig,
        require_version: bool,
    ) -> Result<Self, PackError> {
        if require_version && raw.version != Some(1) {
            return Err(PackError::InvalidDesign(format!(
                "version design.yaml non supportée : {:?} (attendu : 1)",
                raw.version
            )));
        }
        if let Some(v) = raw.version {
            if v != 1 {
                return Err(PackError::InvalidDesign(format!(
                    "version design non supportée : {v} (attendu : 1)"
                )));
            }
        }

        let mcp_url = match raw
            .mcp_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => "auto".to_string(),
            Some(v) if v.eq_ignore_ascii_case("auto") => "auto".to_string(),
            Some(v) if v.starts_with("http://") || v.starts_with("https://") => v.to_string(),
            Some(other) => {
                return Err(PackError::InvalidDesign(format!(
                    "mcp_url invalide '{other}' : attendu 'auto' ou une URL http(s)://"
                )));
            }
        };

        let timeout_ms = raw.timeout_ms.unwrap_or(DEFAULT_DESIGN_TIMEOUT_MS);
        if !(MIN_DESIGN_TIMEOUT_MS..=MAX_DESIGN_TIMEOUT_MS).contains(&timeout_ms) {
            return Err(PackError::InvalidDesign(format!(
                "timeout_ms hors bornes ({timeout_ms}) : attendu entre {MIN_DESIGN_TIMEOUT_MS} et {MAX_DESIGN_TIMEOUT_MS}"
            )));
        }

        let mut workspace_roots = Vec::with_capacity(raw.workspace_roots.len());
        let mut seen = BTreeSet::new();
        for entry in &raw.workspace_roots {
            let resolved = resolve_safe_design_root(pack_dir, entry)?;
            if seen.insert(resolved.clone()) {
                workspace_roots.push(resolved);
            }
        }

        let port_file = match raw
            .port_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw_pf) => Some(resolve_safe_port_file(pack_dir, raw_pf)?),
            None => None,
        };

        let token_env = raw
            .token_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let desktop_binary = sanitize_binary_name(
            raw.desktop_binary.as_deref(),
            "openpencil-desktop",
            "desktop_binary",
        )?;
        let cli_binary = sanitize_binary_name(raw.cli_binary.as_deref(), "op", "cli_binary")?;

        let raw_allowlist: Vec<String> = raw
            .raw_allowlist
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let mut raw_denylist = raw.raw_denylist.unwrap_or_else(default_raw_denylist);
        for mandatory in default_raw_denylist() {
            if !raw_denylist
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&mandatory))
            {
                raw_denylist.push(mandatory);
            }
        }

        Ok(Self {
            enabled: raw.enabled,
            provider: raw.provider,
            workspace_roots,
            mcp_url,
            token_env,
            port_file,
            desktop_binary,
            cli_binary,
            timeout_ms,
            read_only: raw.read_only.unwrap_or(true),
            raw_allowlist,
            raw_denylist,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{resolve_safe_design_root, DesignProviderKind, DesignSpec, RawDesignConfig};

    #[test]
    fn defaults_to_disabled_and_read_only() {
        let spec = DesignSpec::default();
        assert!(!spec.enabled);
        assert!(spec.read_only);
        assert_eq!(spec.provider, DesignProviderKind::Openpencil);
        assert_eq!(spec.mcp_url, "auto");
    }

    #[test]
    fn rejects_parent_dir_traversal_in_workspace_roots() {
        let err = resolve_safe_design_root(Path::new("/tmp/pack"), "../outside")
            .expect_err("traversal must fail");
        assert!(err.to_string().contains("path-traversal"));
    }

    #[test]
    fn validates_mcp_url_and_preserves_mandatory_denylist() {
        let raw = RawDesignConfig {
            version: Some(1),
            enabled: true,
            workspace_roots: vec!["design".to_string()],
            mcp_url: Some("http://127.0.0.1:3100/mcp".to_string()),
            raw_denylist: Some(vec![]),
            ..RawDesignConfig::default()
        };
        let spec = DesignSpec::from_raw(Path::new("/tmp/pack"), raw, true).expect("valid");
        assert!(spec.read_only);
        assert!(spec.raw_denylist.iter().any(|t| t == "openpencil/shutdown"));
    }
}
