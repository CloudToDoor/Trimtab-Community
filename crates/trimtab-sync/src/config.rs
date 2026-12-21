use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const DEFAULT_BIND: &str = "127.0.0.1:7421";
pub const MIN_INTERVAL_SECS: u64 = 30;
pub const MAX_INTERVAL_SECS: u64 = 86_400;
pub const MIN_DEBOUNCE_SECS: u64 = 3;
pub const MAX_DEBOUNCE_SECS: u64 = 600;
pub const DEFAULT_VAULT_INTERVAL_SECS: u64 = 600;
pub const DEFAULT_REPO_INTERVAL_SECS: u64 = 300;
pub const DEFAULT_DEBOUNCE_SECS: u64 = 15;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("configuration invalide : {0}")]
    Validation(String),
    #[error("erreur d'entrée/sortie sur '{path}' : {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("erreur YAML : {0}")]
    Yaml(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Vault,
    Repo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    /// Vault : `add -A` -> commit horodaté si changement -> `pull --ff-only` / `push` (jamais de force-push).
    AutoCommitPush,
    /// Dépôt code ou Vault : `git fetch` + inspection statut (branche, dirty, ahead/behind, diverged) sans toucher au working tree.
    MonitorOnly,
    /// Dépôt code : `git fetch` périodique explicite sans modification locale.
    FetchOnly,
    /// Dépôt code : `git fetch` + `pull --ff-only` uniquement si le working tree est propre (jamais de rebase/force-push).
    PullFfOnly,
}

impl SyncMode {
    pub fn default_for(kind: TargetKind) -> Self {
        match kind {
            TargetKind::Vault => Self::AutoCommitPush,
            TargetKind::Repo => Self::MonitorOnly,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteServer {
    pub id: String,
    pub name: String,
    pub url: String,
    /// Nom d'une variable d'environnement (`<VAR>_FILE` résolu en priorité, D010). Jamais de secret en dur.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_env: Option<String>,
    /// Nom d'une variable d'environnement pointant vers une clé JSON Zitadel JWT Profile (`<VAR>_FILE` prioritaire, D010).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_secret_env: Option<String>,
    /// URL d'émetteur OIDC optionnelle (sinon auto-découverte via `<url>/auth/config`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_issuer: Option<String>,
    /// Scopes OIDC optionnels (sinon repris depuis `/auth/config` ou défaut Zitadel).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_scopes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncTarget {
    pub id: String,
    pub name: String,
    pub kind: TargetKind,
    /// Dossier de travail local (vault Obsidian dans le drive cloud ou dépôt code local).
    pub work_tree: String,
    /// Dossier `--git-dir` séparé hors dossier cloud (obligatoire pour `kind: vault`, optionnel pour `repo`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_dir: Option<String>,
    #[serde(default = "default_remote_name")]
    pub remote: String,
    #[serde(default = "default_branch_name")]
    pub branch: String,
    pub mode: SyncMode,
    #[serde(default = "default_interval_secs")]
    pub interval_secs: u64,
    #[serde(default = "default_true")]
    pub watch_fs: bool,
    #[serde(default = "default_debounce_secs")]
    pub debounce_secs: u64,
    #[serde(default)]
    pub paused: bool,
    /// Identifiant de projet côté serveur Trimtab déporté (optionnel).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    /// Identifiant du serveur Trimtab distant dans `remotes[]` (optionnel).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_server_id: Option<String>,
    /// Identifiant du vault dans le pack Trimtab pour déclencher `?refresh=true` après un push réussi.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    #[serde(default = "default_true")]
    pub notify_remote_refresh: bool,
    /// Nom éventuel de la tâche planifiée Windows d'origine si importée.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported_from_task: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default)]
    pub global_paused: bool,
    #[serde(default)]
    pub remotes: Vec<RemoteServer>,
    #[serde(default)]
    pub targets: Vec<SyncTarget>,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            version: default_version(),
            bind: default_bind(),
            global_paused: false,
            remotes: Vec::new(),
            targets: Vec::new(),
        }
    }
}

fn default_version() -> u32 {
    1
}

fn default_bind() -> String {
    DEFAULT_BIND.to_string()
}

fn default_remote_name() -> String {
    "origin".to_string()
}

fn default_branch_name() -> String {
    "main".to_string()
}

fn default_interval_secs() -> u64 {
    DEFAULT_VAULT_INTERVAL_SECS
}

fn default_debounce_secs() -> u64 {
    DEFAULT_DEBOUNCE_SECS
}

fn default_true() -> bool {
    true
}

/// Résout le répertoire de données local de `trimtab-sync` selon l'OS.
pub fn default_config_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("TRIMTAB_SYNC_CONFIG_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                return PathBuf::from(appdata).join("TrimtabSync");
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            if !profile.trim().is_empty() {
                return PathBuf::from(profile).join(".trimtab-sync");
            }
        }
        PathBuf::from(".trimtab-sync")
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("trimtab-sync");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home).join(".config").join("trimtab-sync");
            }
        }
        PathBuf::from(".trimtab-sync")
    }
}

pub fn default_config_path() -> PathBuf {
    default_config_dir().join("config.yaml")
}

pub fn default_history_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .map(|p| p.join("history.jsonl"))
        .unwrap_or_else(|| PathBuf::from("history.jsonl"))
}

/// Résout un secret selon la règle D010 : `<VAR>_FILE` en priorité puis `<VAR>`.
/// Accepte également directement un nom de variable se terminant par `_FILE`.
pub fn resolve_secret_env(var_name: &str) -> Option<String> {
    let trimmed = var_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.ends_with("_FILE") {
        if let Ok(path) = std::env::var(trimmed) {
            let p = path.trim();
            if !p.is_empty() {
                if let Ok(content) = fs::read_to_string(p) {
                    let secret = content.trim().to_string();
                    if !secret.is_empty() {
                        return Some(secret);
                    }
                }
            }
        }
        return None;
    }
    let file_var = format!("{trimmed}_FILE");
    if let Ok(path) = std::env::var(&file_var) {
        let p = path.trim();
        if !p.is_empty() {
            if let Ok(content) = fs::read_to_string(p) {
                let secret = content.trim().to_string();
                if !secret.is_empty() {
                    return Some(secret);
                }
            }
        }
    }
    std::env::var(trimmed)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub fn load_or_create_config(path: &Path) -> Result<SyncConfig, ConfigError> {
    if !path.exists() {
        let cfg = SyncConfig::default();
        save_config_atomic(path, &cfg)?;
        return Ok(cfg);
    }
    let raw = fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let cfg: SyncConfig =
        serde_saphyr::from_str(&raw).map_err(|e| ConfigError::Yaml(e.to_string()))?;
    cfg.validate()?;
    Ok(cfg)
}

pub fn save_config_atomic(path: &Path, cfg: &SyncConfig) -> Result<(), ConfigError> {
    cfg.validate()?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| ConfigError::Io {
                path: parent.display().to_string(),
                source,
            })?;
        }
    }
    let yaml = serde_saphyr::to_string(cfg).map_err(|e| ConfigError::Yaml(e.to_string()))?;
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp-{}-{seq}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("config.yaml"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, yaml).map_err(|source| ConfigError::Io {
        path: tmp_path.display().to_string(),
        source,
    })?;
    if let Err(source) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ConfigError::Io {
            path: path.display().to_string(),
            source,
        });
    }
    Ok(())
}

impl SyncConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.version == 0 {
            return Err(ConfigError::Validation(
                "version de configuration invalide (attendu >= 1)".to_string(),
            ));
        }
        validate_loopback_bind(&self.bind)?;

        let mut remote_ids = HashSet::new();
        for remote in &self.remotes {
            validate_slug(&remote.id, "identifiant serveur distant")?;
            if !remote_ids.insert(remote.id.clone()) {
                return Err(ConfigError::Validation(format!(
                    "identifiant serveur distant en doublon : '{}'",
                    remote.id
                )));
            }
            validate_remote_url(&remote.url)?;
            if let Some(env_name) = remote.token_env.as_deref() {
                validate_env_name(env_name)?;
            }
            if let Some(env_name) = remote.oidc_secret_env.as_deref() {
                validate_env_name(env_name)?;
            }
            if let Some(issuer) = remote.oidc_issuer.as_deref() {
                if !issuer.trim().is_empty() {
                    validate_remote_url(issuer)?;
                }
            }
            if let Some(scopes) = remote.oidc_scopes.as_deref() {
                if scopes.len() > 512 || scopes.chars().any(char::is_control) {
                    return Err(ConfigError::Validation(format!(
                        "oidc_scopes invalide pour le serveur '{}'",
                        remote.id
                    )));
                }
            }
        }

        let mut target_ids = HashSet::new();
        for target in &self.targets {
            target.validate(&remote_ids)?;
            if !target_ids.insert(target.id.clone()) {
                return Err(ConfigError::Validation(format!(
                    "identifiant de cible en doublon : '{}'",
                    target.id
                )));
            }
        }
        Ok(())
    }
}

impl SyncTarget {
    pub fn validate(&self, known_remotes: &HashSet<String>) -> Result<(), ConfigError> {
        validate_slug(&self.id, "identifiant de cible")?;
        if self.name.trim().is_empty() || self.name.chars().any(char::is_control) {
            return Err(ConfigError::Validation(format!(
                "nom de cible invalide pour '{}'",
                self.id
            )));
        }
        let work_tree = self.work_tree.trim();
        validate_local_abs_path(work_tree, "work_tree", &self.id)?;
        validate_git_remote_name(&self.remote)?;
        validate_git_branch_name(&self.branch)?;

        if !(MIN_INTERVAL_SECS..=MAX_INTERVAL_SECS).contains(&self.interval_secs) {
            return Err(ConfigError::Validation(format!(
                "intervalle hors bornes ({MIN_INTERVAL_SECS}..={MAX_INTERVAL_SECS} s) pour '{}'",
                self.id
            )));
        }
        if !(MIN_DEBOUNCE_SECS..=MAX_DEBOUNCE_SECS).contains(&self.debounce_secs) {
            return Err(ConfigError::Validation(format!(
                "debounce hors bornes ({MIN_DEBOUNCE_SECS}..={MAX_DEBOUNCE_SECS} s) pour '{}'",
                self.id
            )));
        }

        if let Some(ref gd) = self.git_dir {
            let trimmed = gd.trim();
            validate_local_abs_path(trimmed, "git_dir", &self.id)?;
            ensure_disjoint_paths(Path::new(work_tree), Path::new(trimmed), &self.id)?;
        } else if self.kind == TargetKind::Vault {
            return Err(ConfigError::Validation(format!(
                "la cible vault '{}' doit définir git_dir (séparé hors du dossier cloud)",
                self.id
            )));
        }

        if let Some(ref pid) = self.project_id {
            if !pid.trim().is_empty() {
                validate_slug(pid, "project_id")?;
            }
        }
        if let Some(ref vid) = self.vault_id {
            if !vid.trim().is_empty() {
                validate_slug(vid, "vault_id")?;
            }
        }
        if let Some(ref rid) = self.remote_server_id {
            if !rid.trim().is_empty() && !known_remotes.contains(rid) {
                return Err(ConfigError::Validation(format!(
                    "serveur Trimtab distant inconnu '{}' référencé par '{}'",
                    rid, self.id
                )));
            }
        }
        Ok(())
    }
}

pub fn validate_loopback_bind(bind: &str) -> Result<std::net::SocketAddr, ConfigError> {
    let addr: std::net::SocketAddr = bind.trim().parse().map_err(|_| {
        ConfigError::Validation(format!(
            "adresse d'écoute invalide '{bind}' (attendu ex. 127.0.0.1:7421)"
        ))
    })?;
    if !addr.ip().is_loopback() {
        return Err(ConfigError::Validation(format!(
            "sécurité D010 : trimtab-sync n'écoute que sur loopback (127.0.0.1 / ::1), refus de '{bind}'"
        )));
    }
    Ok(addr)
}

pub fn validate_slug(raw: &str, label: &str) -> Result<(), ConfigError> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 {
        return Err(ConfigError::Validation(format!(
            "{label} invalide (1..=64 caractères) : '{raw}'"
        )));
    }
    let valid = s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !valid || s.starts_with('-') || s.starts_with('.') || s.contains("..") {
        return Err(ConfigError::Validation(format!(
            "{label} invalide (caractères autorisés : a-z, A-Z, 0-9, '-', '_', '.', sans '..') : '{raw}'"
        )));
    }
    Ok(())
}

/// Valide un nom de remote Git (strictement alphanumérique/point/tiret/underscore — aucun `:` ni `/`).
pub fn validate_git_remote_name(raw: &str) -> Result<(), ConfigError> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 64
        || s.starts_with('-')
        || s.starts_with('.')
        || s.contains("..")
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(ConfigError::Validation(format!(
            "nom de remote Git invalide : '{raw}'"
        )));
    }
    Ok(())
}

/// Valide un nom de branche Git court (C1 : interdit `+`, `:`, `~`, `^`, `?`, `*`, `[`, `\`, `@{`, `..`, `.lock`).
pub fn validate_git_branch_name(raw: &str) -> Result<(), ConfigError> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 128
        || s.starts_with('-')
        || s.starts_with('/')
        || s.ends_with('/')
        || s.starts_with('.')
        || s.ends_with('.')
        || s.ends_with(".lock")
        || s.contains("..")
        || s.contains("//")
        || s.contains("@{")
        || s.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '+' | ':' | '~' | '^' | '?' | '*' | '[' | '\\')
        })
    {
        return Err(ConfigError::Validation(format!(
            "nom de branche Git invalide : '{raw}'"
        )));
    }
    Ok(())
}

pub fn validate_env_name(raw: &str) -> Result<(), ConfigError> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 96 {
        return Err(ConfigError::Validation(
            "nom de variable d'environnement invalide (D010, longueur attendue 1..=96)".to_string(),
        ));
    }
    let ok = s
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    if !ok || s.starts_with(|c: char| c.is_ascii_digit()) {
        return Err(ConfigError::Validation(
            "token_env doit être un nom de variable MAJUSCULE_AVEC_UNDERSCORES (jamais un secret brut, D010)"
                .to_string(),
        ));
    }
    Ok(())
}

pub fn validate_remote_url(raw: &str) -> Result<(), ConfigError> {
    let s = raw.trim();
    let parsed = reqwest::Url::parse(s).map_err(|_| {
        ConfigError::Validation(
            "URL serveur Trimtab invalide (attendu http:// ou https://)".to_string(),
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ConfigError::Validation(
            "URL serveur Trimtab invalide : seuls http:// et https:// sont autorisés".to_string(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConfigError::Validation(
            "URL serveur Trimtab refusée (D010) : aucun identifiant en clair dans l'URL"
                .to_string(),
        ));
    }
    if parsed.host_str().is_none() || parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConfigError::Validation(
            "URL serveur Trimtab invalide : hôte requis, sans query string ni fragment".to_string(),
        ));
    }
    Ok(())
}

pub fn is_unc_path(raw: &str) -> bool {
    let s = raw.trim();
    s.starts_with(r"\\") || s.starts_with("//")
}

pub fn validate_local_abs_path(raw: &str, label: &str, target_id: &str) -> Result<(), ConfigError> {
    let s = raw.trim();
    if s.is_empty() || s.chars().any(char::is_control) {
        return Err(ConfigError::Validation(format!(
            "{label} vide ou invalide pour '{target_id}'"
        )));
    }
    if is_unc_path(s) {
        return Err(ConfigError::Validation(format!(
            "{label} réseau UNC ('\\\\serveur\\...') refusé pour '{target_id}' (chemins locaux absolus uniquement)"
        )));
    }
    let looks_windows_abs = s.len() >= 3
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && s.as_bytes().get(1) == Some(&b':')
        && matches!(s.as_bytes().get(2), Some(b'\\' | b'/'));
    if !Path::new(s).is_absolute() && !looks_windows_abs {
        return Err(ConfigError::Validation(format!(
            "{label} doit être un chemin absolu local pour '{target_id}' : '{s}'"
        )));
    }
    Ok(())
}

fn normalize_lexical_path(p: &Path) -> String {
    let raw = p.to_string_lossy().replace('\\', "/");
    let stripped = raw.strip_prefix("//?/").unwrap_or(&raw);
    let mut stack: Vec<&str> = Vec::new();
    let is_rooted = stripped.starts_with('/');
    for seg in stripped.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.len() > 1
                    || (stack.len() == 1 && !stack.first().is_some_and(|s| s.ends_with(':')))
                {
                    stack.pop();
                }
            }
            other => stack.push(other),
        }
    }
    let joined = if is_rooted {
        format!("/{}", stack.join("/"))
    } else {
        stack.join("/")
    };
    #[cfg(windows)]
    {
        joined.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        joined
    }
}

fn paths_overlap(a: &str, b: &str) -> bool {
    let a_slash = format!("{a}/");
    let b_slash = format!("{b}/");
    a == b || b.starts_with(&a_slash) || a.starts_with(&b_slash)
}

pub fn ensure_disjoint_paths(
    work_tree: &Path,
    git_dir: &Path,
    target_id: &str,
) -> Result<(), ConfigError> {
    let wt_lex = normalize_lexical_path(work_tree);
    let gd_lex = normalize_lexical_path(git_dir);
    if paths_overlap(&wt_lex, &gd_lex) {
        return Err(ConfigError::Validation(format!(
            "cible '{target_id}' : git_dir ('{}') doit être strictement disjoint de work_tree ('{}') pour éviter toute corruption cloud",
            git_dir.display(),
            work_tree.display()
        )));
    }
    if let (Ok(wt_real), Ok(gd_real)) = (fs::canonicalize(work_tree), fs::canonicalize(git_dir)) {
        let wt_c = normalize_lexical_path(&wt_real);
        let gd_c = normalize_lexical_path(&gd_real);
        if paths_overlap(&wt_c, &gd_c) {
            return Err(ConfigError::Validation(format!(
                "cible '{target_id}' : git_dir résolu est imbriqué avec work_tree"
            )));
        }
    }
    Ok(())
}

pub fn slugify_id(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "cible".to_string()
    } else if trimmed.len() > 48 {
        trimmed.chars().take(48).collect()
    } else {
        trimmed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_loopback_bind_inline_secrets_and_nested_git_dir() {
        assert!(validate_loopback_bind("0.0.0.0:7421").is_err());
        assert!(validate_loopback_bind("127.0.0.1:7421").is_ok());

        assert!(validate_env_name("ghp_1234567890abcdef").is_err());
        assert!(validate_env_name("TRIMTAB_API_TOKEN").is_ok());

        assert!(validate_remote_url("https://user:pass@trimtab.local").is_err());
        assert!(validate_remote_url("https://trimtab.example.com").is_ok());

        assert!(ensure_disjoint_paths(
            Path::new("C:/Users/Test/Drive/Vault"),
            Path::new("C:/Users/Test/Drive/Vault/.git"),
            "v1"
        )
        .is_err());
        assert!(ensure_disjoint_paths(
            Path::new("C:/Users/Test/Drive/Vault"),
            Path::new("C:/Users/Test/.trimtab-vault-git/v1.git"),
            "v1"
        )
        .is_ok());
    }
}
