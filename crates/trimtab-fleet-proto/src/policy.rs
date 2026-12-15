//! Schéma typé `PolicyBundleV1` et règles d'évaluation déterministes (*policy-wins*, RFC-0002).

use std::path::Path;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::ProtoError;

pub const POLICY_SCHEMA_VERSION: u32 = 1;

/// Comportement à l'expiration du bail hors ligne (D025 : `ReadOnly` par défaut, `Locked` en option).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OfflineGraceMode {
    /// Autorise uniquement les lectures (`GET`/`HEAD` et outils MCP `readOnlyHint: true`).
    #[default]
    ReadOnly,
    /// Bloque toute route API/MCP (hors `/healthz` et `/v1/system/fleet`) jusqu'à renouvellement.
    Locked,
}

/// Règle obligatoire injectée en tête de `get_task_context` (*policy-wins*).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MandatoryRule {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default = "default_must")]
    pub level: String,
    pub instruction: String,
    #[serde(default = "default_wildcard_vec")]
    pub stages: Vec<String>,
    #[serde(default = "default_wildcard_vec")]
    pub domains: Vec<String>,
}

fn default_must() -> String {
    "must".to_string()
}

fn default_wildcard_vec() -> Vec<String> {
    vec!["*".to_string()]
}

/// Restrictions de surface API HTTP et catalogue MCP.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointPolicy {
    /// Si non vide, seuls les chemins correspondant à l'un de ces motifs sont autorisés
    /// (hors `/healthz` et `/v1/system/fleet`, toujours accessibles pour la supervision).
    #[serde(default)]
    pub allow_http_prefixes: Vec<String>,
    /// Motifs HTTP explicitement refusés (prioritaires sur `allow_http_prefixes`).
    /// Supporte le joker de segment `*` (ex. `/v1/projects/*/exec`).
    #[serde(default)]
    pub deny_http_prefixes: Vec<String>,
    /// Si non vide, seuls ces outils MCP sont exposés et appelables.
    #[serde(default)]
    pub allow_mcp_tools: Vec<String>,
    /// Outils MCP explicitement interdits (prioritaires sur `allow_mcp_tools`).
    #[serde(default)]
    pub deny_mcp_tools: Vec<String>,
}

/// Règles de gouvernance de protocole imposées à l'instance standalone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernancePolicy {
    #[serde(default)]
    pub mandatory_rules: Vec<MandatoryRule>,
    /// Profil de rigueur minimal imposé (`doc` < `pilotage` < `leger` < `standard` < `critique`).
    #[serde(default)]
    pub min_rigour_profile: Option<String>,
    /// Interdit tout relâchement local des portes humaines.
    #[serde(default)]
    pub lock_human_gates: bool,
    /// Interdit les mutations locales de packs (`/v1/admin/projects`, `/v1/admin/projects/*/pack/*`).
    #[serde(default)]
    pub forbid_local_pack_edits: bool,
}

/// Confinement des chemins locaux autorisés sur le poste consultant.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemPolicy {
    #[serde(default)]
    pub allowed_workspace_roots: Vec<String>,
    #[serde(default)]
    pub allowed_vault_roots: Vec<String>,
    #[serde(default)]
    pub allowed_design_roots: Vec<String>,
    #[serde(default)]
    pub forbid_local_file_git_urls: bool,
}

/// Exigences de posture de sécurité de l'instance.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityPolicy {
    #[serde(default)]
    pub min_trimtab_version: Option<String>,
    #[serde(default)]
    pub require_oidc: bool,
    #[serde(default)]
    pub disable_update_check: Option<bool>,
}

/// Revendication de licence signée Ed25519 livrée dans le Policy Bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedLicenseClaim {
    pub edition: String,
    #[serde(default)]
    pub licensee: String,
    #[serde(default)]
    pub license_id: String,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub entitlements: Vec<String>,
}

/// Politique complète signée par Trimtab Bridge et exécutée localement par `PolicyEnforcer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBundleV1 {
    pub schema_version: u32,
    pub fleet_id: String,
    /// `None` pour un bundle MDM de flotte ; `Some(id)` lorsqu'il est lié à une instance enrôlée.
    #[serde(default)]
    pub instance_id: Option<String>,
    pub policy_revision: u64,
    pub issued_at: String,
    pub expires_at: String,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub offline_grace_mode: OfflineGraceMode,
    #[serde(default)]
    pub endpoints: EndpointPolicy,
    #[serde(default)]
    pub governance: GovernancePolicy,
    #[serde(default)]
    pub filesystem: FilesystemPolicy,
    #[serde(default)]
    pub security: SecurityPolicy,
    #[serde(default)]
    pub license: Option<SignedLicenseClaim>,
}

impl PolicyBundleV1 {
    /// Valide la cohérence structurelle et temporelle du bundle (avant activation).
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.schema_version != POLICY_SCHEMA_VERSION {
            return Err(ProtoError::InvalidPolicy(format!(
                "schema_version non supportée : {} (attendu : {POLICY_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        if self.fleet_id.trim().is_empty() || self.fleet_id.len() > 128 {
            return Err(ProtoError::InvalidPolicy(
                "fleet_id doit être non vide (max 128 caractères)".to_string(),
            ));
        }
        if self.policy_revision == 0 {
            return Err(ProtoError::InvalidPolicy(
                "policy_revision doit être >= 1".to_string(),
            ));
        }
        let issued: Timestamp = self
            .issued_at
            .parse()
            .map_err(|e| ProtoError::InvalidPolicy(format!("issued_at RFC 3339 invalide : {e}")))?;
        let expires: Timestamp = self.expires_at.parse().map_err(|e| {
            ProtoError::InvalidPolicy(format!("expires_at RFC 3339 invalide : {e}"))
        })?;
        if expires <= issued {
            return Err(ProtoError::InvalidPolicy(
                "expires_at doit être strictement postérieur à issued_at".to_string(),
            ));
        }
        if let Some(ref min_prof) = self.governance.min_rigour_profile {
            if rigour_rank(min_prof).is_none() {
                return Err(ProtoError::InvalidPolicy(format!(
                    "min_rigour_profile inconnu : '{min_prof}'"
                )));
            }
        }
        for rule in &self.governance.mandatory_rules {
            if rule.id.trim().is_empty() || rule.instruction.trim().is_empty() {
                return Err(ProtoError::InvalidPolicy(
                    "chaque mandatory_rule doit définir id et instruction non vides".to_string(),
                ));
            }
        }
        if let Some(ref lic) = self.license {
            let ed = lic.edition.trim().to_ascii_lowercase();
            if ed != "personal" && ed != "commercial" {
                return Err(ProtoError::InvalidPolicy(format!(
                    "license.edition invalide : '{}' (attendu : personal | commercial)",
                    lic.edition
                )));
            }
        }
        Ok(())
    }

    /// Indique si le bail du bundle est expiré à l'instant `now`.
    pub fn is_expired_at(&self, now: Timestamp) -> bool {
        self.expires_at
            .parse::<Timestamp>()
            .map(|exp| now >= exp)
            .unwrap_or(true)
    }

    /// Vérifie si un chemin HTTP est autorisé par `endpoints` (`deny` prime toujours sur `allow`).
    /// Les routes vitales `/healthz` et `/v1/system/fleet` ne sont jamais bloquées par `allow`.
    pub fn is_http_path_allowed(&self, path: &str) -> bool {
        if path == "/healthz" || path == "/v1/system/fleet" {
            return true;
        }
        for denied in &self.endpoints.deny_http_prefixes {
            if path_matches_pattern(path, denied) {
                return false;
            }
        }
        if self.endpoints.allow_http_prefixes.is_empty() {
            return true;
        }
        self.endpoints
            .allow_http_prefixes
            .iter()
            .any(|allowed| path_matches_pattern(path, allowed))
    }

    /// Vérifie si un outil MCP est autorisé (`deny` prime toujours sur `allow`).
    pub fn is_mcp_tool_allowed(&self, tool_name: &str) -> bool {
        if self
            .endpoints
            .deny_mcp_tools
            .iter()
            .any(|d| tool_matches_pattern(tool_name, d))
        {
            return false;
        }
        if self.endpoints.allow_mcp_tools.is_empty() {
            return true;
        }
        self.endpoints
            .allow_mcp_tools
            .iter()
            .any(|a| tool_matches_pattern(tool_name, a))
    }

    /// Vérifie si un profil demandé satisfait `governance.min_rigour_profile`.
    pub fn is_profile_allowed(&self, profile_slug: &str) -> bool {
        let Some(ref min_prof) = self.governance.min_rigour_profile else {
            return true;
        };
        match (rigour_rank(min_prof), rigour_rank(profile_slug)) {
            (Some(min_rank), Some(actual_rank)) => actual_rank >= min_rank,
            // Profil personnalisé : refusé si un seuil minimal natif est imposé et non reconnu.
            (Some(_), None) => false,
            _ => true,
        }
    }

    /// Vérifie si un chemin cible est confiné sous l'une des racines autorisées (vide = sans contrainte).
    pub fn is_path_allowed(candidate: &Path, allowed_roots: &[String]) -> bool {
        if allowed_roots.is_empty() {
            return true;
        }
        let norm_cand = normalize_for_prefix_match(candidate);
        if norm_cand.is_empty() {
            return false;
        }
        allowed_roots.iter().any(|root| {
            let norm_root = normalize_for_prefix_match(Path::new(root));
            if norm_root.is_empty() {
                return false;
            }
            norm_cand == norm_root
                || norm_cand
                    .strip_prefix(&norm_root)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }
}

/// Rang d'exigence des 5 profils natifs Trimtab.
pub fn rigour_rank(slug: &str) -> Option<u8> {
    match slug.trim().to_ascii_lowercase().as_str() {
        "doc" => Some(0),
        "pilotage" => Some(1),
        "leger" => Some(2),
        "standard" => Some(3),
        "critique" => Some(4),
        _ => None,
    }
}

/// Compare un chemin HTTP (`/v1/projects/acme/exec/run-1`) contre un motif préfixe
/// supportant le joker de segment `*` (ex. `/v1/projects/*/exec`).
pub fn path_matches_pattern(path: &str, pattern: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }
    if !pat.contains('*') {
        let trimmed_pat = pat.trim_end_matches('/');
        if trimmed_pat.is_empty() {
            return path.starts_with('/');
        }
        return path == trimmed_pat
            || path
                .strip_prefix(trimmed_pat)
                .is_some_and(|rest| rest.starts_with('/'));
    }

    let pat_segs: Vec<&str> = pat
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    let path_segs: Vec<&str> = path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    if path_segs.len() < pat_segs.len() {
        return false;
    }
    for (p, s) in pat_segs.iter().zip(path_segs.iter()) {
        if *p != "*" && p != s {
            return false;
        }
    }
    true
}

/// Compare un nom d'outil MCP (`exec_run`) contre un motif exact ou préfixe `exec_*`.
pub fn tool_matches_pattern(tool_name: &str, pattern: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }
    if pat == "*" {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        return tool_name.starts_with(prefix);
    }
    tool_name == pat
}

fn normalize_for_prefix_match(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix("//?/"))
        .unwrap_or(&raw);
    let unified = stripped.replace('\\', "/");
    let trimmed = unified.trim_end_matches('/');
    // Sur Windows, les lecteurs et chemins sont insensibles à la casse.
    #[cfg(windows)]
    {
        trimmed.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        trimmed.to_string()
    }
}
