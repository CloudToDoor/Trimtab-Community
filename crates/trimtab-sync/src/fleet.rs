//! Supervision Trimtab Bridge et assistant d'enrôlement 1-clic dans `trimtab-sync` (Lot M3, RFC-0002).
//!
//! - Interroge en lecture seule `/v1/system/fleet`, `/v1/system/licence` et `/v1/system/update-check`
//!   sur chaque serveur Trimtab déclaré (avec résolution `*_FILE` D010, zéro secret persisté).
//! - Calcule un niveau d'alerte synthétique (`none` / `warning` / `critical`) pour l'UI Apple HIG
//!   et l'icône System Tray Windows (`src/tray.rs`).
//! - Permet l'enrôlement 1-clic d'une instance locale via `trimtab enroll` en passant le jeton
//!   éphémère exclusivement par variable d'environnement enfant (`TRIMTAB_ENROLL_TOKEN`, jamais
//!   dans `config.yaml`, jamais dans argv/ps, jamais via shell).

use std::process::Stdio;
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::process::Command;

use crate::config::{validate_local_abs_path, validate_remote_url, RemoteServer};
use crate::oidc::{OidcTokenCache, ResolvedBearer};

const FLEET_HTTP_TIMEOUT_SECS: u64 = 5;
const ENROLL_CMD_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetAlertLevel {
    None,
    Warning,
    Critical,
}

/// État agrégé de gouvernance Trimtab Bridge, licence signée et mise à jour d'une instance Trimtab.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteFleetStatus {
    pub remote_id: String,
    pub remote_name: String,
    pub remote_url: String,
    pub reachable: bool,
    pub checked_at: String,
    pub managed: bool,
    pub source: String,
    pub compliance_state: String,
    pub fleet_id: Option<String>,
    pub instance_id: Option<String>,
    pub bridge_url: Option<String>,
    pub policy_revision: Option<u64>,
    pub expires_at: Option<String>,
    pub lease_remaining_secs: Option<i64>,
    pub expiring_soon: bool,
    pub offline_grace_mode: Option<String>,
    pub revoked: bool,
    pub signed_license_active: bool,
    pub license_edition: Option<String>,
    pub license_verification: Option<String>,
    pub license_status: Option<String>,
    pub license_licensee: Option<String>,
    pub license_expires_at: Option<String>,
    pub update_available: bool,
    pub current_version: Option<String>,
    pub latest_version: Option<String>,
    pub restrictions_count: usize,
    pub alert_level: FleetAlertLevel,
    pub alert_summary: Option<String>,
    pub last_error: Option<String>,
}

/// Demande d'enrôlement 1-clic Trimtab Bridge depuis l'UI locale `trimtab-sync`.
#[derive(Debug, Clone, Deserialize)]
pub struct LocalEnrollRequest {
    /// URL du serveur Trimtab Bridge (`https://...`, ou `http://127.0.0.1:...` en dev local).
    pub bridge_url: String,
    /// Jeton d'enrôlement à usage unique (jamais stocké sur disque par `trimtab-sync`, D010).
    #[serde(default)]
    pub token: String,
    /// Chemin optionnel de la base `trimtab.db` locale (`TRIMTAB_DB_PATH`).
    #[serde(default)]
    pub db_path: Option<String>,
    /// Chemin optionnel de la clé privée locale Ed25519 (`--key-file`).
    #[serde(default)]
    pub key_file: Option<String>,
    /// Chemin optionnel du binaire `trimtab` (défaut : `trimtab` dans `PATH`, basename vérifié).
    #[serde(default)]
    pub trimtab_bin: Option<String>,
    /// Si vrai, ne lance aucun processus et renvoie uniquement la commande CLI sécurisée à copier.
    #[serde(default)]
    pub dry_run: bool,
    /// Si vrai, autorise `http://` loopback uniquement (`TRIMTAB_ALLOW_INSECURE_BRIDGE_HTTP=1`).
    #[serde(default)]
    pub allow_insecure_loopback_http: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalEnrollResult {
    pub executed: bool,
    pub ok: bool,
    pub bridge_url: String,
    /// Commande prête à copier-coller sur un poste ou conteneur distant (jeton masqué si vide).
    pub enroll_command: String,
    pub summary: String,
    pub fleet_status: Option<Value>,
}

/// Interroge en lecture seule `/v1/system/fleet`, `/v1/system/licence` et `/v1/system/update-check`.
pub async fn inspect_remote_fleet(
    http: &reqwest::Client,
    oidc_cache: &OidcTokenCache,
    remote: &RemoteServer,
) -> RemoteFleetStatus {
    let checked_at = Timestamp::now().to_string();
    let base = remote.url.trim().trim_end_matches('/');

    let mut status = RemoteFleetStatus {
        remote_id: remote.id.clone(),
        remote_name: remote.name.clone(),
        remote_url: remote.url.clone(),
        reachable: false,
        checked_at,
        managed: false,
        source: "unmanaged".to_string(),
        compliance_state: "unmanaged".to_string(),
        fleet_id: None,
        instance_id: None,
        bridge_url: None,
        policy_revision: None,
        expires_at: None,
        lease_remaining_secs: None,
        expiring_soon: false,
        offline_grace_mode: None,
        revoked: false,
        signed_license_active: false,
        license_edition: None,
        license_verification: None,
        license_status: None,
        license_licensee: None,
        license_expires_at: None,
        update_available: false,
        current_version: None,
        latest_version: None,
        restrictions_count: 0,
        alert_level: FleetAlertLevel::None,
        alert_summary: None,
        last_error: None,
    };

    let mut bearer = match oidc_cache.resolve_bearer(http, remote).await {
        Ok(b) => b,
        Err(err) => {
            status.last_error = Some(err);
            return status;
        }
    };

    // 1. /v1/system/fleet (obligatoire pour considérer la supervision Bridge joignable)
    match fetch_json_with_oidc_retry(
        http,
        oidc_cache,
        remote,
        &format!("{base}/v1/system/fleet"),
        &mut bearer,
    )
    .await
    {
        Ok(v) => {
            status.reachable = true;
            status.managed = v.get("managed").and_then(Value::as_bool).unwrap_or(false);
            status.source = v
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("unmanaged")
                .to_string();
            status.compliance_state = v
                .get("compliance_state")
                .and_then(Value::as_str)
                .unwrap_or("unmanaged")
                .to_string();
            status.fleet_id = opt_str(&v, "fleet_id");
            status.instance_id = opt_str(&v, "instance_id");
            status.bridge_url = opt_str(&v, "bridge_url");
            status.policy_revision = v.get("policy_revision").and_then(Value::as_u64);
            status.expires_at = opt_str(&v, "expires_at");
            status.lease_remaining_secs = v.get("lease_remaining_secs").and_then(Value::as_i64);
            status.expiring_soon = v
                .get("expiring_soon")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            status.offline_grace_mode = opt_str(&v, "offline_grace_mode");
            status.revoked = v.get("revoked").and_then(Value::as_bool).unwrap_or(false);
            status.last_error = opt_str(&v, "last_error");
            if let Some(r) = v.get("restrictions") {
                status.signed_license_active = r
                    .get("signed_license_active")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                status.restrictions_count = count_restrictions(r);
            }
        }
        Err(FetchJsonError::HttpStatus(404, _)) => {
            status.last_error = Some(
                "HTTP 404 : endpoint /v1/system/fleet absent — ce serveur Trimtab est probablement en version < v1.15.0 (mettez-le à jour vers v1.15.0+ pour activer Trimtab Bridge)."
                    .to_string(),
            );
            return status;
        }
        Err(FetchJsonError::HttpStatus(401, detail)) => {
            let suffix = detail
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| format!(" ({s})"))
                .unwrap_or_default();
            status.last_error = Some(format!(
                "HTTP 401 : authentification requise{suffix} — vérifiez le profil OIDC Zitadel (oidc_secret_env / oidc_scopes) ou token_env sur ce serveur."
            ));
            return status;
        }
        Err(err) => {
            status.last_error = Some(err.into_message());
            return status;
        }
    }

    // 2. /v1/system/licence (best-effort : édition, vérification signed/declared, expiration)
    if let Ok(v) = fetch_json_with_oidc_retry(
        http,
        oidc_cache,
        remote,
        &format!("{base}/v1/system/licence"),
        &mut bearer,
    )
    .await
    {
        status.license_status = opt_str(&v, "license_status");
        if let Some(lic) = v.get("license") {
            status.license_edition = opt_str(lic, "edition");
            status.license_verification = opt_str(lic, "verification");
            status.license_licensee = opt_str(lic, "licensee");
            status.license_expires_at = opt_str(lic, "expires_at");
            if status.license_verification.as_deref() == Some("signed") {
                status.signed_license_active = true;
            }
        }
    }

    // 3. /v1/system/update-check (best-effort : nouvelle version Trimtab disponible)
    if let Ok(v) = fetch_json_with_oidc_retry(
        http,
        oidc_cache,
        remote,
        &format!("{base}/v1/system/update-check"),
        &mut bearer,
    )
    .await
    {
        status.update_available = v
            .get("update_available")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        status.current_version = opt_str(&v, "current_version");
        status.latest_version = opt_str(&v, "latest_version");
    }

    let (level, summary) = evaluate_fleet_alert(&status);
    status.alert_level = level;
    status.alert_summary = summary;
    status
}

/// Évalue la sévérité d'alerte d'une instance pour le tableau de bord et le System Tray.
pub fn evaluate_fleet_alert(st: &RemoteFleetStatus) -> (FleetAlertLevel, Option<String>) {
    if !st.reachable {
        return (FleetAlertLevel::None, None);
    }
    if st.managed {
        match st.compliance_state.as_str() {
            "revoked" => {
                return (
                    FleetAlertLevel::Critical,
                    Some(format!("{} : instance révoquée", st.remote_name)),
                );
            }
            "locked" => {
                return (
                    FleetAlertLevel::Critical,
                    Some(format!("{} : bail expiré (verrouillé)", st.remote_name)),
                );
            }
            "grace_read_only" => {
                return (
                    FleetAlertLevel::Warning,
                    Some(format!("{} : bail expiré (lecture seule)", st.remote_name)),
                );
            }
            "version_outdated" => {
                return (
                    FleetAlertLevel::Warning,
                    Some(format!(
                        "{} : mise à jour Trimtab requise par Bridge",
                        st.remote_name
                    )),
                );
            }
            _ => {}
        }
        if st.expiring_soon {
            let hours = st
                .lease_remaining_secs
                .map(|s| (s.max(0) + 3599) / 3600)
                .unwrap_or(48);
            return (
                FleetAlertLevel::Warning,
                Some(format!(
                    "{} : bail Bridge expire dans ~{hours} h",
                    st.remote_name
                )),
            );
        }
    }
    if st.license_status.as_deref() == Some("expired") {
        return (
            FleetAlertLevel::Warning,
            Some(format!("{} : licence commerciale expirée", st.remote_name)),
        );
    }
    if st.update_available {
        if let Some(ref latest) = st.latest_version {
            return (
                FleetAlertLevel::Warning,
                Some(format!("{} : Trimtab v{latest} disponible", st.remote_name)),
            );
        }
    }
    (FleetAlertLevel::None, None)
}

/// Valide la demande et exécute (ou prévisualise en `dry_run`) `trimtab enroll` localement.
pub async fn run_local_trimtab_enroll(
    req: &LocalEnrollRequest,
) -> Result<LocalEnrollResult, String> {
    let bridge_url = req.bridge_url.trim().trim_end_matches('/').to_string();
    validate_bridge_enroll_url(&bridge_url, req.allow_insecure_loopback_http)?;

    let token = req.token.trim();
    if !req.dry_run && token.is_empty() {
        return Err("jeton d'enrôlement 1-shot obligatoire pour exécuter l'enrôlement".to_string());
    }
    if token.len() > 512 || token.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(
            "jeton d'enrôlement invalide (caractères de contrôle ou espaces interdits)".to_string(),
        );
    }

    if let Some(ref db_p) = req.db_path {
        if !db_p.trim().is_empty() {
            validate_local_abs_path(db_p, "db_path", "bridge-enroll").map_err(|e| e.to_string())?;
        }
    }
    if let Some(ref key_p) = req.key_file {
        if !key_p.trim().is_empty() {
            validate_local_abs_path(key_p, "key_file", "bridge-enroll")
                .map_err(|e| e.to_string())?;
        }
    }

    let bin = resolve_trimtab_binary(req.trimtab_bin.as_deref())?;
    let shown_token = if token.is_empty() {
        "<JETON_1_SHOT>"
    } else {
        token
    };
    let mut cmd_preview = format!("trimtab enroll --bridge {bridge_url} --token {shown_token}");
    if let Some(ref key_p) = req.key_file {
        let kp = key_p.trim();
        if !kp.is_empty() {
            cmd_preview.push_str(&format!(" --key-file \"{kp}\""));
        }
    }

    if req.dry_run {
        return Ok(LocalEnrollResult {
            executed: false,
            ok: true,
            bridge_url,
            enroll_command: cmd_preview,
            summary: "Commande d'enrôlement prête à être copiée ou exécutée.".to_string(),
            fleet_status: None,
        });
    }

    let mut command = Command::new(&bin);
    crate::windows::apply_no_window(&mut command);
    command
        .arg("enroll")
        .arg("--bridge")
        .arg(&bridge_url)
        .arg("--json")
        .env("TRIMTAB_ENROLL_TOKEN", token)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    if let Some(ref db_p) = req.db_path {
        let trimmed = db_p.trim();
        if !trimmed.is_empty() {
            command.env("TRIMTAB_DB_PATH", trimmed);
        }
    }
    if let Some(ref key_p) = req.key_file {
        let trimmed = key_p.trim();
        if !trimmed.is_empty() {
            command.arg("--key-file").arg(trimmed);
        }
    }
    if req.allow_insecure_loopback_http {
        command.env("TRIMTAB_ALLOW_INSECURE_BRIDGE_HTTP", "1");
    }

    let out = tokio::time::timeout(Duration::from_secs(ENROLL_CMD_TIMEOUT_SECS), command.output())
        .await
        .map_err(|_| {
            format!("délai dépassé ({ENROLL_CMD_TIMEOUT_SECS} s) lors de `trimtab enroll`")
        })?
        .map_err(|e| {
            format!(
                "impossible d'exécuter le binaire '{bin}' ({e}). Installez `trimtab` dans le PATH ou copiez la commande pour votre conteneur Docker."
            )
        })?;

    if !out.status.success() {
        let stderr = crate::windows::decode_windows_output(&out.stderr)
            .trim()
            .to_string();
        let detail = if stderr.is_empty() {
            format!("code de sortie {:?}", out.status.code())
        } else {
            stderr
        };
        return Err(format!("échec de `trimtab enroll` : {detail}"));
    }

    let stdout = crate::windows::decode_windows_output(&out.stdout);
    let parsed: Option<Value> = serde_json::from_str(stdout.trim()).ok();
    let instance_id = parsed
        .as_ref()
        .and_then(|v| opt_str(v, "instance_id"))
        .unwrap_or_else(|| "-".to_string());
    let fleet_id = parsed
        .as_ref()
        .and_then(|v| opt_str(v, "fleet_id"))
        .unwrap_or_else(|| "-".to_string());

    Ok(LocalEnrollResult {
        executed: true,
        ok: true,
        bridge_url,
        enroll_command: cmd_preview,
        summary: format!(
            "Instance locale enrôlée avec succès sur Trimtab Bridge (flotte {fleet_id}, instance {instance_id})."
        ),
        fleet_status: parsed,
    })
}

/// Valide que l'URL Bridge est en HTTPS (ou loopback HTTP si explicitement autorisé en dev local).
pub fn validate_bridge_enroll_url(
    raw: &str,
    allow_insecure_loopback_http: bool,
) -> Result<(), String> {
    validate_remote_url(raw).map_err(|e| e.to_string())?;
    let parsed = reqwest::Url::parse(raw).map_err(|e| format!("URL Bridge invalide : {e}"))?;
    if parsed.scheme() == "https" {
        return Ok(());
    }
    let host = parsed.host_str().unwrap_or("");
    let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]");
    if parsed.scheme() == "http" && is_loopback && allow_insecure_loopback_http {
        return Ok(());
    }
    Err(
        "URL Trimtab Bridge refusée : HTTPS (TLS 1.3) est obligatoire (ou HTTP sur 127.0.0.1 uniquement en mode développement local)."
            .to_string(),
    )
}

/// Autorise uniquement un binaire nommé `trimtab` ou `trimtab.exe` (aucune exécution arbitraire).
pub fn resolve_trimtab_binary(custom: Option<&str>) -> Result<String, String> {
    let Some(raw) = custom.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok("trimtab".to_string());
    };
    if raw.chars().any(char::is_control) {
        return Err("chemin de binaire `trimtab` invalide".to_string());
    }
    if matches!(raw, "trimtab" | "trimtab.exe") {
        return Ok(raw.to_string());
    }
    validate_local_abs_path(raw, "trimtab_bin", "bridge-enroll").map_err(|e| e.to_string())?;
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    if !base.eq_ignore_ascii_case("trimtab") && !base.eq_ignore_ascii_case("trimtab.exe") {
        return Err(
            "sécurité : seul le binaire officiel `trimtab` (ou `trimtab.exe`) peut être lancé"
                .to_string(),
        );
    }
    Ok(raw.to_string())
}

enum FetchJsonError {
    HttpStatus(u16, Option<String>),
    Other(String),
}

impl FetchJsonError {
    fn into_message(self) -> String {
        match self {
            Self::HttpStatus(code, Some(detail)) if !detail.is_empty() => {
                format!("HTTP {code} ({detail})")
            }
            Self::HttpStatus(code, _) => format!("HTTP {code}"),
            Self::Other(msg) => msg,
        }
    }
}

async fn fetch_json_with_oidc_retry(
    http: &reqwest::Client,
    oidc_cache: &OidcTokenCache,
    remote: &RemoteServer,
    url: &str,
    bearer: &mut Option<ResolvedBearer>,
) -> Result<Value, FetchJsonError> {
    let first_token = bearer.as_ref().map(|b| b.token.as_str());
    match fetch_json(http, url, first_token).await {
        Ok(v) => Ok(v),
        Err(FetchJsonError::HttpStatus(401, _))
            if bearer.as_ref().is_some_and(|b| b.from_oidc_cache) =>
        {
            oidc_cache.invalidate(&remote.id);
            let refreshed = oidc_cache
                .resolve_bearer(http, remote)
                .await
                .map_err(FetchJsonError::Other)?;
            *bearer = refreshed;
            fetch_json(http, url, bearer.as_ref().map(|b| b.token.as_str())).await
        }
        Err(err) => Err(err),
    }
}

async fn fetch_json(
    http: &reqwest::Client,
    url: &str,
    bearer: Option<&str>,
) -> Result<Value, FetchJsonError> {
    let mut req = http
        .get(url)
        .timeout(Duration::from_secs(FLEET_HTTP_TIMEOUT_SECS))
        .header("X-Trimtab-Actor", "trimtab-sync")
        .header("X-Trimtab-Role", "agent");
    if let Some(tok) = bearer {
        req = req.bearer_auth(tok);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| FetchJsonError::Other(format!("instance injoignable : {e}")))?;
    if !resp.status().is_success() {
        let code = resp.status().as_u16();
        let detail = resp
            .json::<Value>()
            .await
            .ok()
            .and_then(|v| {
                v.get("message")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().chars().take(160).collect::<String>())
            })
            .filter(|s| !s.is_empty());
        return Err(FetchJsonError::HttpStatus(code, detail));
    }
    resp.json::<Value>()
        .await
        .map_err(|e| FetchJsonError::Other(format!("JSON invalide : {e}")))
}

fn opt_str(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn count_restrictions(r: &Value) -> usize {
    let mut n = 0usize;
    for arr_key in [
        "deny_http_prefixes",
        "allow_http_prefixes",
        "deny_mcp_tools",
        "allow_mcp_tools",
        "allowed_workspace_roots",
        "allowed_vault_roots",
        "allowed_design_roots",
    ] {
        n += r
            .get(arr_key)
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
    }
    n += r
        .get("mandatory_rules_count")
        .and_then(Value::as_u64)
        .and_then(|u| usize::try_from(u).ok())
        .unwrap_or(0);
    if r.get("min_rigour_profile")
        .and_then(Value::as_str)
        .is_some()
    {
        n += 1;
    }
    if r.get("forbid_local_pack_edits")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        n += 1;
    }
    if r.get("require_oidc")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        n += 1;
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_url_and_binary_validation_block_unsafe_inputs() {
        assert!(validate_bridge_enroll_url("https://bridge.example.com", false).is_ok());
        assert!(validate_bridge_enroll_url("http://bridge.example.com", false).is_err());
        assert!(validate_bridge_enroll_url("http://127.0.0.1:7430", false).is_err());
        assert!(validate_bridge_enroll_url("http://127.0.0.1:7430", true).is_ok());
        assert!(validate_bridge_enroll_url("http://bridge.example.com", true).is_err());

        assert!(resolve_trimtab_binary(None).is_ok());
        assert!(resolve_trimtab_binary(Some("trimtab")).is_ok());
        assert!(resolve_trimtab_binary(Some("trimtab.exe")).is_ok());
        assert!(resolve_trimtab_binary(Some("C:\\Program Files\\Trimtab\\trimtab.exe")).is_ok());
        #[cfg(unix)]
        assert!(resolve_trimtab_binary(Some("/usr/local/bin/trimtab")).is_ok());
        assert!(resolve_trimtab_binary(Some("powershell.exe")).is_err());
        assert!(resolve_trimtab_binary(Some("/bin/sh")).is_err());
    }
}
