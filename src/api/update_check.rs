//! Vérification légère et mise en cache d'une nouvelle version Trimtab (V1.14.0).
//!
//! - Appelle l'API publique GitHub Releases (`releases/latest`) au maximum une fois toutes les 6 h
//!   (repli négatif mis en cache 15 min en cas d'erreur réseau ou hors ligne).
//! - Désactivable explicitement par `TRIMTAB_DISABLE_UPDATE_CHECK=1` (environnements air-gapped).
//! - Fail-closed : aucune redirection HTTP suivie, corps plafonné à 128 Kio, pré-releases et
//!   brouillons ignorés, lien `release_url` confiné au dépôt `CloudToDoor/Trimtab-Community`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

const DEFAULT_RELEASES_LATEST_URL: &str =
    "https://api.github.com/repos/CloudToDoor/Trimtab-Community/releases/latest";
const ALLOWED_RELEASE_URL_PREFIX: &str =
    "https://github.com/CloudToDoor/Trimtab-Community/releases/";
const POSITIVE_CACHE_TTL: Duration = Duration::from_secs(6 * 3600);
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(15 * 60);
const HTTP_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_BODY_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateStatus {
    pub enabled: bool,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub release_url: Option<String>,
    pub published_at: Option<String>,
    pub checked_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubLatestRelease {
    tag_name: String,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

struct CachedUpdate {
    status: UpdateStatus,
    fetched_at: Instant,
    ttl: Duration,
}

#[derive(Clone)]
pub struct UpdateChecker {
    enabled: bool,
    current_version: String,
    endpoint_url: String,
    client: reqwest::Client,
    cache: Arc<Mutex<Option<CachedUpdate>>>,
}

impl UpdateChecker {
    /// Construit le vérificateur standard depuis l'environnement (`TRIMTAB_DISABLE_UPDATE_CHECK`).
    pub fn from_env() -> Self {
        let disabled = std::env::var("TRIMTAB_DISABLE_UPDATE_CHECK")
            .ok()
            .map(|v| is_truthy(&v))
            .unwrap_or(false);
        Self::with_endpoint(
            DEFAULT_RELEASES_LATEST_URL.to_string(),
            env!("CARGO_PKG_VERSION").to_string(),
            !disabled,
        )
    }

    /// Construit un vérificateur paramétrable (utile pour les tests avec serveur local).
    pub fn with_endpoint(endpoint_url: String, current_version: String, enabled: bool) -> Self {
        let client = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            enabled,
            current_version,
            endpoint_url,
            client,
            cache: Arc::new(Mutex::new(None)),
        }
    }

    /// Renvoie l'état de mise à jour (servi depuis le cache tant que le TTL est valide).
    pub async fn check(&self) -> UpdateStatus {
        if !self.enabled {
            return UpdateStatus {
                enabled: false,
                current_version: self.current_version.clone(),
                latest_version: None,
                update_available: false,
                release_url: None,
                published_at: None,
                checked_at: None,
            };
        }

        let mut guard = self.cache.lock().await;
        if let Some(cached) = guard.as_ref() {
            if cached.fetched_at.elapsed() < cached.ttl {
                return cached.status.clone();
            }
        }

        let (status, ttl) = self.fetch_fresh().await;
        *guard = Some(CachedUpdate {
            status: status.clone(),
            fetched_at: Instant::now(),
            ttl,
        });
        status
    }

    async fn fetch_fresh(&self) -> (UpdateStatus, Duration) {
        let now_iso = Timestamp::now().to_string();
        let fallback = UpdateStatus {
            enabled: true,
            current_version: self.current_version.clone(),
            latest_version: None,
            update_available: false,
            release_url: None,
            published_at: None,
            checked_at: Some(now_iso.clone()),
        };

        let ua = format!("trimtab/{}", self.current_version);
        let resp = match self
            .client
            .get(&self.endpoint_url)
            .header(reqwest::header::USER_AGENT, ua)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => r,
            Ok(_) | Err(_) => return (fallback, NEGATIVE_CACHE_TTL),
        };

        let body = match read_capped_body(resp, MAX_BODY_BYTES).await {
            Some(bytes) => bytes,
            None => return (fallback, NEGATIVE_CACHE_TTL),
        };

        let payload: GithubLatestRelease = match serde_json::from_slice(&body) {
            Ok(p) => p,
            Err(_) => return (fallback, NEGATIVE_CACHE_TTL),
        };

        if payload.draft || payload.prerelease {
            return (fallback, POSITIVE_CACHE_TTL);
        }

        let Some((maj, min, pat)) = parse_semver(&payload.tag_name) else {
            return (fallback, NEGATIVE_CACHE_TTL);
        };
        let normalized_latest = format!("{maj}.{min}.{pat}");
        let update_available = is_newer_version(&self.current_version, &normalized_latest);

        let safe_release_url = payload
            .html_url
            .filter(|u| u.starts_with(ALLOWED_RELEASE_URL_PREFIX))
            .unwrap_or_else(|| format!("{ALLOWED_RELEASE_URL_PREFIX}tag/v{normalized_latest}"));

        let status = UpdateStatus {
            enabled: true,
            current_version: self.current_version.clone(),
            latest_version: Some(normalized_latest),
            update_available,
            release_url: Some(safe_release_url),
            published_at: payload.published_at.filter(|s| s.len() <= 64),
            checked_at: Some(now_iso),
        };
        (status, POSITIVE_CACHE_TTL)
    }
}

async fn read_capped_body(mut resp: reqwest::Response, max_bytes: usize) -> Option<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        if len as usize > max_bytes {
            return None;
        }
    }
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    Some(buf)
}

fn is_truthy(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Analyse une version SemVer stable (`MAJOR.MINOR.PATCH`, préfixe `v` optionnel).
/// Refuse les pré-releases (`-rc.1`) et métadonnées de build (`+...`).
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    if stripped.contains('-') || stripped.contains('+') {
        return None;
    }
    let mut parts = stripped.split('.');
    let major = parse_part(parts.next()?)?;
    let minor = parse_part(parts.next()?)?;
    let patch = parse_part(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn parse_part(part: &str) -> Option<u64> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse::<u64>().ok()
}

/// Retourne `true` uniquement si `latest` et `current` sont des SemVer stables et `latest > current`.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    matches!(
        (parse_semver(current), parse_semver(latest)),
        (Some(cur), Some(lat)) if lat > cur
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stable_semver_and_rejects_prereleases() {
        assert_eq!(parse_semver("1.14.0"), Some((1, 14, 0)));
        assert_eq!(parse_semver("v1.14.2"), Some((1, 14, 2)));
        assert_eq!(parse_semver("1.14.0-rc.1"), None);
        assert_eq!(parse_semver("1.14"), None);
        assert_eq!(parse_semver("1.14.0.1"), None);
        assert_eq!(parse_semver("not-a-version"), None);
    }

    #[test]
    fn compares_semver_versions_accurately() {
        assert!(is_newer_version("1.13.2", "1.14.0"));
        assert!(is_newer_version("1.14.0", "1.14.1"));
        assert!(is_newer_version("1.14.9", "2.0.0"));
        assert!(!is_newer_version("1.14.0", "1.14.0"));
        assert!(!is_newer_version("1.14.0", "1.13.2"));
        assert!(!is_newer_version("1.14.0", "1.15.0-rc.1"));
    }
}
