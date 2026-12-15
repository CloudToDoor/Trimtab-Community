//! Configuration déclarative Zero Trust pour l'exécution de commandes distantes (`exec.yaml`).
//!
//! Principes de sécurité (fail-closed) :
//! - Désactivée par défaut (`enabled: false`) tant qu'aucun `exec.yaml` valide n'est déclaré.
//! - Zéro clé privée ou secret en clair dans `exec.yaml` : seul un nom de variable d'environnement
//!   `private_key_env` est déclaré et résolu exclusivement via `<VAR>_FILE` (D010).
//! - Empreinte d'hôte épinglée obligatoire (`known_host_fingerprint`) pour le transport SSH.
//! - Élévation `become` (`sudo`) désactivée par défaut sur chaque cible (`allow_become: false`).

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::pack::PackError;

pub const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 60;
pub const MIN_EXEC_TIMEOUT_SECS: u64 = 1;
pub const MAX_EXEC_TIMEOUT_SECS: u64 = 600;

pub const DEFAULT_APPROVAL_TTL_SECS: u64 = 600;
pub const MIN_APPROVAL_TTL_SECS: u64 = 30;
pub const MAX_APPROVAL_TTL_SECS: u64 = 3600;

pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 65_536;
pub const MIN_MAX_OUTPUT_BYTES: usize = 1024;
pub const MAX_MAX_OUTPUT_BYTES: usize = 262_144;

/// Transport d'exécution distante (extensible vers un micro-agent mTLS HTTP/gRPC sans casser le schéma).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExecTransportKind {
    #[default]
    Ssh,
}

impl ExecTransportKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
        }
    }
}

/// Définition brute d'une cible distante dans `exec.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RawExecTargetDef {
    pub id: String,
    #[serde(default)]
    pub transport: ExecTransportKind,
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub user: String,
    #[serde(default)]
    pub known_host_fingerprint: String,
    #[serde(default)]
    pub private_key_env: String,
    #[serde(default)]
    pub allow_become: bool,
    #[serde(default = "default_sudo_command")]
    pub sudo_command: String,
    #[serde(default)]
    pub default_cwd: Option<String>,
    #[serde(default)]
    pub max_timeout_secs: Option<u64>,
    #[serde(default)]
    pub allowed_readonly_patterns: Vec<String>,
    #[serde(default)]
    pub denied_patterns: Vec<String>,
}

const fn default_ssh_port() -> u16 {
    22
}

fn default_sudo_command() -> String {
    "sudo -n".to_string()
}

/// Configuration brute désérialisée depuis `exec.yaml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RawExecConfig {
    #[serde(default)]
    pub version: Option<u32>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub default_timeout_secs: Option<u64>,
    #[serde(default)]
    pub approval_ttl_secs: Option<u64>,
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
    #[serde(default)]
    pub targets: Vec<RawExecTargetDef>,
}

/// Cible distante validée et prête pour le moteur d'exécution Zero Trust.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecTargetDef {
    pub id: String,
    pub transport: ExecTransportKind,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub known_host_fingerprint: String,
    pub private_key_env: String,
    pub allow_become: bool,
    pub sudo_command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_cwd: Option<String>,
    pub max_timeout_secs: u64,
    #[serde(default)]
    pub allowed_readonly_patterns: Vec<String>,
    #[serde(default)]
    pub denied_patterns: Vec<String>,
}

/// Spécification d'exécution distante validée et attachée à un `LoadedPack`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecSpec {
    pub enabled: bool,
    pub default_timeout_secs: u64,
    pub approval_ttl_secs: u64,
    pub max_output_bytes: usize,
    #[serde(default)]
    pub targets: Vec<ExecTargetDef>,
}

impl Default for ExecSpec {
    fn default() -> Self {
        Self {
            enabled: false,
            default_timeout_secs: DEFAULT_EXEC_TIMEOUT_SECS,
            approval_ttl_secs: DEFAULT_APPROVAL_TTL_SECS,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            targets: Vec::new(),
        }
    }
}

impl ExecSpec {
    pub fn load_from_file(path: &Path) -> Result<Self, PackError> {
        let raw_text = std::fs::read_to_string(path)?;
        Self::parse_str(&raw_text, path)
    }

    pub fn parse_str(raw_text: &str, path: &Path) -> Result<Self, PackError> {
        let raw: RawExecConfig =
            serde_saphyr::from_str(raw_text).map_err(|source| PackError::Yaml {
                path: path.to_path_buf(),
                message: source.to_string(),
            })?;
        Self::from_raw(raw)
    }

    pub fn from_raw(raw: RawExecConfig) -> Result<Self, PackError> {
        if raw.version != Some(1) {
            return Err(PackError::InvalidExec(format!(
                "version exec.yaml non supportée : {:?} (attendu : 1)",
                raw.version
            )));
        }

        let default_timeout_secs = raw
            .default_timeout_secs
            .unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS);
        if !(MIN_EXEC_TIMEOUT_SECS..=MAX_EXEC_TIMEOUT_SECS).contains(&default_timeout_secs) {
            return Err(PackError::InvalidExec(format!(
                "default_timeout_secs hors bornes ({default_timeout_secs}) : attendu entre {MIN_EXEC_TIMEOUT_SECS} et {MAX_EXEC_TIMEOUT_SECS}"
            )));
        }

        let approval_ttl_secs = raw.approval_ttl_secs.unwrap_or(DEFAULT_APPROVAL_TTL_SECS);
        if !(MIN_APPROVAL_TTL_SECS..=MAX_APPROVAL_TTL_SECS).contains(&approval_ttl_secs) {
            return Err(PackError::InvalidExec(format!(
                "approval_ttl_secs hors bornes ({approval_ttl_secs}) : attendu entre {MIN_APPROVAL_TTL_SECS} et {MAX_APPROVAL_TTL_SECS}"
            )));
        }

        let max_output_bytes = raw.max_output_bytes.unwrap_or(DEFAULT_MAX_OUTPUT_BYTES);
        if !(MIN_MAX_OUTPUT_BYTES..=MAX_MAX_OUTPUT_BYTES).contains(&max_output_bytes) {
            return Err(PackError::InvalidExec(format!(
                "max_output_bytes hors bornes ({max_output_bytes}) : attendu entre {MIN_MAX_OUTPUT_BYTES} et {MAX_MAX_OUTPUT_BYTES}"
            )));
        }

        let mut seen_ids = BTreeSet::new();
        let mut targets = Vec::with_capacity(raw.targets.len());

        for t in raw.targets {
            let validated = validate_target(t, raw.enabled, default_timeout_secs)?;
            if !seen_ids.insert(validated.id.clone()) {
                return Err(PackError::InvalidExec(format!(
                    "identifiant de cible dupliqué dans exec.yaml : '{}'",
                    validated.id
                )));
            }
            targets.push(validated);
        }

        if raw.enabled && targets.is_empty() {
            return Err(PackError::InvalidExec(
                "exec.yaml activé (enabled: true) mais aucune cible déclarée dans targets[]"
                    .to_string(),
            ));
        }

        Ok(Self {
            enabled: raw.enabled,
            default_timeout_secs,
            approval_ttl_secs,
            max_output_bytes,
            targets,
        })
    }

    pub fn find_target(&self, target_id: &str) -> Option<&ExecTargetDef> {
        self.targets.iter().find(|t| t.id == target_id)
    }
}

fn validate_target(
    raw: RawExecTargetDef,
    exec_enabled: bool,
    default_timeout_secs: u64,
) -> Result<ExecTargetDef, PackError> {
    let id = raw.id.trim();
    if id.is_empty()
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(PackError::InvalidExec(format!(
            "identifiant de cible invalide '{}' : utilisez uniquement [a-zA-Z0-9_-]",
            raw.id
        )));
    }

    let host = raw.host.trim();
    if host.is_empty()
        || host.starts_with('-')
        || host.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '@' | '/' | '\\' | '\'' | '"')
        })
    {
        return Err(PackError::InvalidExec(format!(
            "hôte invalide pour la cible '{id}' : '{host}'"
        )));
    }

    if raw.port == 0 {
        return Err(PackError::InvalidExec(format!(
            "port SSH invalide (0) pour la cible '{id}'"
        )));
    }

    let user = raw.user.trim();
    if user.is_empty()
        || user.starts_with('-')
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(PackError::InvalidExec(format!(
            "utilisateur distant invalide pour la cible '{id}' : '{user}'"
        )));
    }

    let fingerprint = raw.known_host_fingerprint.trim();
    if exec_enabled || !fingerprint.is_empty() {
        validate_known_host_fingerprint(id, fingerprint)?;
    }

    let private_key_env = raw.private_key_env.trim();
    if exec_enabled || !private_key_env.is_empty() {
        validate_env_var_name(id, private_key_env)?;
    }

    let sudo_command = raw.sudo_command.trim();
    if sudo_command.is_empty()
        || sudo_command.chars().any(|c| {
            c.is_control() || matches!(c, ';' | '|' | '&' | '`' | '$' | '>' | '<' | '\n' | '\r')
        })
    {
        return Err(PackError::InvalidExec(format!(
            "sudo_command invalide pour la cible '{id}'"
        )));
    }

    let default_cwd = match raw
        .default_cwd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(cwd) => {
            if cwd.chars().any(|c| c.is_control()) {
                return Err(PackError::InvalidExec(format!(
                    "default_cwd invalide pour la cible '{id}'"
                )));
            }
            Some(cwd.to_string())
        }
        None => None,
    };

    let max_timeout_secs = raw
        .max_timeout_secs
        .unwrap_or_else(|| default_timeout_secs.max(DEFAULT_EXEC_TIMEOUT_SECS));
    if !(MIN_EXEC_TIMEOUT_SECS..=MAX_EXEC_TIMEOUT_SECS).contains(&max_timeout_secs) {
        return Err(PackError::InvalidExec(format!(
            "max_timeout_secs hors bornes ({max_timeout_secs}) pour la cible '{id}' : attendu entre {MIN_EXEC_TIMEOUT_SECS} et {MAX_EXEC_TIMEOUT_SECS}"
        )));
    }

    let allowed_readonly_patterns = clean_patterns(
        raw.allowed_readonly_patterns,
        id,
        "allowed_readonly_patterns",
    )?;
    let denied_patterns = clean_patterns(raw.denied_patterns, id, "denied_patterns")?;

    Ok(ExecTargetDef {
        id: id.to_string(),
        transport: raw.transport,
        host: host.to_string(),
        port: raw.port,
        user: user.to_string(),
        known_host_fingerprint: fingerprint.to_string(),
        private_key_env: private_key_env.to_string(),
        allow_become: raw.allow_become,
        sudo_command: sudo_command.to_string(),
        default_cwd,
        max_timeout_secs,
        allowed_readonly_patterns,
        denied_patterns,
    })
}

fn validate_known_host_fingerprint(target_id: &str, fp: &str) -> Result<(), PackError> {
    if fp.is_empty() || fp.chars().any(|c| c.is_control()) {
        return Err(PackError::InvalidExec(format!(
            "known_host_fingerprint obligatoire et épinglé pour la cible '{target_id}'"
        )));
    }
    // Format 1 : empreinte SHA256:<base64> (OpenSSH standard)
    if let Some(rest) = fp.strip_prefix("SHA256:") {
        let valid_b64 = !rest.is_empty()
            && rest.len() >= 32
            && rest
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='));
        if valid_b64 {
            return Ok(());
        }
        return Err(PackError::InvalidExec(format!(
            "empreinte SHA256 invalide dans known_host_fingerprint pour la cible '{target_id}'"
        )));
    }
    // Format 2 : ligne OpenSSH publique (`ssh-ed25519 AAAA...` ou `<host> ssh-ed25519 AAAA...`)
    let parts: Vec<&str> = fp.split_whitespace().collect();
    let is_key_type = |s: &str| {
        matches!(
            s,
            "ssh-ed25519"
                | "ssh-rsa"
                | "ecdsa-sha2-nistp256"
                | "ecdsa-sha2-nistp384"
                | "ecdsa-sha2-nistp521"
                | "sk-ssh-ed25519@openssh.com"
                | "sk-ecdsa-sha2-nistp256@openssh.com"
        )
    };
    let valid_line = match parts.as_slice() {
        [key_type, key_b64, ..] if is_key_type(key_type) && key_b64.len() >= 32 => true,
        [_host_pattern, key_type, key_b64, ..] if is_key_type(key_type) && key_b64.len() >= 32 => {
            true
        }
        _ => false,
    };
    if !valid_line {
        return Err(PackError::InvalidExec(format!(
            "known_host_fingerprint invalide pour la cible '{target_id}' : attendu 'SHA256:<base64>' ou une clé publique OpenSSH épinglée"
        )));
    }
    Ok(())
}

fn validate_env_var_name(target_id: &str, name: &str) -> Result<(), PackError> {
    if name.is_empty()
        || name.contains("BEGIN")
        || name.contains('/')
        || name.contains('\\')
        || !name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        return Err(PackError::InvalidExec(format!(
            "private_key_env invalide pour la cible '{target_id}' : déclarez uniquement un nom de variable d'environnement [A-Z0-9_]+ (résolu exclusivement via <VAR>_FILE, jamais de clé en clair dans exec.yaml)"
        )));
    }
    if name.ends_with("_FILE") {
        return Err(PackError::InvalidExec(format!(
            "private_key_env pour '{target_id}' doit nommer la variable racine sans le suffixe '_FILE' (ex. 'TRIMTAB_EXEC_SSH_KEY' -> résolu via 'TRIMTAB_EXEC_SSH_KEY_FILE')"
        )));
    }
    Ok(())
}

fn clean_patterns(
    raw: Vec<String>,
    target_id: &str,
    field: &str,
) -> Result<Vec<String>, PackError> {
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.chars().any(|c| c.is_control()) {
            return Err(PackError::InvalidExec(format!(
                "caractère de contrôle interdit dans {field} pour la cible '{target_id}'"
            )));
        }
        out.push(trimmed.to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{ExecSpec, RawExecConfig, RawExecTargetDef};

    fn sample_target() -> RawExecTargetDef {
        RawExecTargetDef {
            id: "mgmt-bastion".to_string(),
            transport: super::ExecTransportKind::Ssh,
            host: "192.0.2.10".to_string(),
            port: 22,
            user: "trimtab-exec".to_string(),
            known_host_fingerprint: "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
                .to_string(),
            private_key_env: "TRIMTAB_EXEC_KEY_MGMT".to_string(),
            allow_become: false,
            sudo_command: "sudo -n".to_string(),
            default_cwd: Some("/srv".to_string()),
            max_timeout_secs: Some(120),
            allowed_readonly_patterns: vec!["uptime".to_string(), "systemctl status *".to_string()],
            denied_patterns: vec!["rm -rf /".to_string()],
        }
    }

    #[test]
    fn defaults_to_disabled_fail_closed() {
        let spec = ExecSpec::default();
        assert!(!spec.enabled);
        assert!(spec.targets.is_empty());
        assert_eq!(spec.default_timeout_secs, 60);
        assert_eq!(spec.approval_ttl_secs, 600);
        assert_eq!(spec.max_output_bytes, 65_536);
    }

    #[test]
    fn validates_complete_exec_spec_and_rejects_inline_secrets() {
        let valid = ExecSpec::from_raw(RawExecConfig {
            version: Some(1),
            enabled: true,
            default_timeout_secs: Some(45),
            approval_ttl_secs: Some(300),
            max_output_bytes: Some(32_768),
            targets: vec![sample_target()],
        })
        .expect("valid exec.yaml");
        assert!(valid.enabled);
        assert_eq!(valid.targets.len(), 1);
        assert_eq!(valid.targets[0].id, "mgmt-bastion");

        let mut bad_key = sample_target();
        bad_key.private_key_env = "-----BEGIN OPENSSH PRIVATE KEY-----".to_string();
        let err = ExecSpec::from_raw(RawExecConfig {
            version: Some(1),
            enabled: true,
            targets: vec![bad_key],
            ..RawExecConfig::default()
        })
        .expect_err("inline key must be rejected");
        assert!(err.to_string().contains("private_key_env"));

        let mut bad_fp = sample_target();
        bad_fp.known_host_fingerprint = String::new();
        let err = ExecSpec::from_raw(RawExecConfig {
            version: Some(1),
            enabled: true,
            targets: vec![bad_fp],
            ..RawExecConfig::default()
        })
        .expect_err("missing host fingerprint must be rejected");
        assert!(err.to_string().contains("known_host_fingerprint"));

        let mut bad_host = sample_target();
        bad_host.host = "-oProxyCommand=id".to_string();
        let err = ExecSpec::from_raw(RawExecConfig {
            version: Some(1),
            enabled: true,
            targets: vec![bad_host],
            ..RawExecConfig::default()
        })
        .expect_err("flag injection in host must be rejected");
        assert!(err.to_string().contains("hôte invalide"));
    }
}
