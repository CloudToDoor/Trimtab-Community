pub mod oidc;

use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use oidc::{OidcError, OidcPublicEndpoints, OidcVerifier, VerifiedOidcIdentity};

/// Rôles strictement séparés pour le contrôle d'accès OIDC / API / MCP (D010, D027).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorRole {
    Human,
    Agent,
    Viewer,
    System,
}

impl ActorRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
            Self::Viewer => "viewer",
            Self::System => "system",
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value {
            "human" => Some(Self::Human),
            "agent" => Some(Self::Agent),
            "viewer" => Some(Self::Viewer),
            "system" => Some(Self::System),
            _ => None,
        }
    }

    /// Retourne `true` si le rôle est strictement en lecture seule (`viewer`, D027).
    pub const fn is_read_only(self) -> bool {
        matches!(self, Self::Viewer)
    }

    /// Retourne `true` si le rôle est autorisé à exécuter des mutations métier (`human`, `agent`, `system`).
    pub const fn can_write(self) -> bool {
        !matches!(self, Self::Viewer)
    }

    /// Un agent ne peut jamais résoudre lui-même une `user_wait` bloquante (D010) ;
    /// un `viewer` ne peut résoudre aucune attente (D027).
    pub fn can_resolve_wait(self, blocking: bool) -> bool {
        match self {
            Self::Human => true,
            Self::Agent | Self::System => !blocking,
            Self::Viewer => false,
        }
    }

    /// Un agent ou un viewer ne peut jamais modifier la configuration ou les modèles d'inférence (D010).
    pub fn can_modify_config(self) -> bool {
        matches!(self, Self::Human)
    }
}

/// Configuration OIDC standard (JWT / JWKS + PKCE UI, compatible Zitadel et tout fournisseur OIDC, D010).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OidcConfig {
    pub enabled: bool,
    pub issuer_url: Option<String>,
    pub jwks_url: Option<String>,
    pub client_id: Option<String>,
    pub audience: Option<String>,
    pub scopes: String,
    pub role_claim: String,
    pub human_role_value: String,
    pub agent_role_value: String,
    /// Valeur du rôle OIDC en lecture seule stricte (`TRIMTAB_OIDC_VIEWER_ROLE`, défaut `viewer`, D027).
    pub viewer_role_value: String,
    /// Claim OIDC portant les groupes (V1.8.1, ex. `groups`).
    pub groups_claim: String,
    /// Groupe d'administrateurs d'instance (V1.8.1, défaut `administrateur`).
    pub admin_group: String,
}

impl OidcConfig {
    /// Retourne les scopes OIDC effectifs pour le flux PKCE navigateur.
    /// Ajoute automatiquement le scope de rôles Zitadel lorsque `role_claim` le requiert.
    pub fn effective_scopes(&self) -> String {
        let base = self.scopes.trim();
        let mut scopes = if base.is_empty() {
            "openid profile email".to_string()
        } else {
            base.to_string()
        };
        if self
            .role_claim
            .trim()
            .starts_with("urn:zitadel:iam:org:project:roles")
            && !scopes
                .split_whitespace()
                .any(|s| s == "urn:zitadel:iam:org:project:roles")
        {
            scopes.push_str(" urn:zitadel:iam:org:project:roles");
        }
        scopes
    }
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer_url: None,
            jwks_url: None,
            client_id: None,
            audience: None,
            scopes: "openid profile email".to_string(),
            role_claim: "roles".to_string(),
            human_role_value: "human".to_string(),
            agent_role_value: "agent".to_string(),
            viewer_role_value: "viewer".to_string(),
            groups_claim: "groups".to_string(),
            admin_group: "administrateur".to_string(),
        }
    }
}

#[derive(Debug, Error)]
pub enum SecretError {
    #[error("impossible de lire le fichier secret '{path}' référencé par {var_name} : {source}")]
    ReadFile {
        var_name: String,
        path: String,
        source: std::io::Error,
    },
    #[error("le fichier secret référencé par {var_name} est vide")]
    EmptyFile { var_name: String },
}

/// Résout un secret depuis `<ENV_NAME>_FILE` (Docker secrets / OpenBao) en priorité,
/// sinon depuis `<ENV_NAME>` (D010). Ne journalise jamais la valeur du secret.
pub fn resolve_secret(env_name: &str) -> Result<Option<String>, SecretError> {
    resolve_secret_with(|key| std::env::var(key).ok(), env_name)
}

/// Variante testable permettant d'injecter une source d'environnement déterministe.
pub fn resolve_secret_with<F>(lookup: F, env_name: &str) -> Result<Option<String>, SecretError>
where
    F: Fn(&str) -> Option<String>,
{
    let file_var = format!("{env_name}_FILE");
    if let Some(path_str) = lookup(&file_var) {
        let trimmed_path = path_str.trim();
        if !trimmed_path.is_empty() {
            let content = std::fs::read_to_string(Path::new(trimmed_path)).map_err(|source| {
                SecretError::ReadFile {
                    var_name: file_var.clone(),
                    path: trimmed_path.to_string(),
                    source,
                }
            })?;
            let secret = content.trim_end_matches(&['\r', '\n'][..]).to_string();
            if secret.is_empty() {
                return Err(SecretError::EmptyFile { var_name: file_var });
            }
            return Ok(Some(secret));
        }
    }

    if let Some(val) = lookup(env_name) {
        let secret = val.trim_end_matches(&['\r', '\n'][..]).to_string();
        if !secret.is_empty() {
            return Ok(Some(secret));
        }
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use tempfile::tempdir;

    use super::{resolve_secret_with, ActorRole};

    #[test]
    fn enforces_human_vs_agent_permissions() {
        assert!(ActorRole::Human.can_resolve_wait(true));
        assert!(ActorRole::Human.can_resolve_wait(false));
        assert!(ActorRole::Human.can_modify_config());
        assert!(ActorRole::Human.can_write());
        assert!(!ActorRole::Human.is_read_only());

        assert!(!ActorRole::Agent.can_resolve_wait(true));
        assert!(ActorRole::Agent.can_resolve_wait(false));
        assert!(!ActorRole::Agent.can_modify_config());
        assert!(ActorRole::Agent.can_write());
        assert!(!ActorRole::Agent.is_read_only());

        assert!(!ActorRole::Viewer.can_resolve_wait(true));
        assert!(!ActorRole::Viewer.can_resolve_wait(false));
        assert!(!ActorRole::Viewer.can_modify_config());
        assert!(!ActorRole::Viewer.can_write());
        assert!(ActorRole::Viewer.is_read_only());
        assert_eq!(ActorRole::from_str_slug("viewer"), Some(ActorRole::Viewer));
        assert_eq!(ActorRole::Viewer.as_str(), "viewer");
    }

    #[test]
    fn resolves_file_secret_before_env_var() {
        let dir = tempdir().expect("tempdir");
        let secret_path = dir.path().join("token.secret");
        std::fs::write(&secret_path, "from-openbao-file\r\n").expect("write secret");

        let mut env = HashMap::new();
        env.insert(
            "TRIMTAB_TEST_TOKEN_FILE".to_string(),
            secret_path.display().to_string(),
        );
        env.insert("TRIMTAB_TEST_TOKEN".to_string(), "from-env".to_string());

        let resolved =
            resolve_secret_with(|k| env.get(k).cloned(), "TRIMTAB_TEST_TOKEN").expect("resolve");
        assert_eq!(resolved.as_deref(), Some("from-openbao-file"));
    }

    #[test]
    fn falls_back_to_env_var_when_file_var_absent() {
        let mut env = HashMap::new();
        env.insert("TRIMTAB_TEST_TOKEN".to_string(), "direct-env".to_string());

        let resolved =
            resolve_secret_with(|k| env.get(k).cloned(), "TRIMTAB_TEST_TOKEN").expect("resolve");
        assert_eq!(resolved.as_deref(), Some("direct-env"));
    }
}
