//! Authentification automatique OIDC Zitadel JWT Profile (`urn:ietf:params:oauth:grant-type:jwt-bearer`)
//! pour `trimtab-sync` (D010, D015).
//!
//! - Résout la clé JSON Service Account (ou Application) exclusivement depuis une variable
//!   d'environnement (`<VAR>_FILE` prioritaire, zéro secret dans `config.yaml` ni dans les logs).
//! - Signe en Rust pur une assertion RS256 (`jsonwebtoken` backend `rust_crypto`, 0 C, 0 `unsafe`).
//! - Échange l'assertion sur `/oauth/v2/token` (découvert automatiquement via `/auth/config` du
//!   serveur Trimtab ou `.well-known/openid-configuration`), met en cache le JWT avec marge de
//!   sécurité avant expiration, et supporte l'invalidation immédiate sur HTTP 401.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};

use crate::config::{resolve_secret_env, RemoteServer};

const OIDC_HTTP_TIMEOUT_SECS: u64 = 10;
const ASSERTION_TTL_SECS: u64 = 300;
/// Marge de tolérance anti-dérive d'horloge (Zitadel rejette `iat` dans le futur avec `invalid assertion`).
const ASSERTION_CLOCK_SKEW_SECS: u64 = 30;
const DEFAULT_TOKEN_TTL_SECS: u64 = 300;
const TOKEN_REFRESH_MARGIN_SECS: u64 = 60;
const DEFAULT_ZITADEL_SCOPES: &str = "openid profile email urn:zitadel:iam:org:project:roles";

#[derive(Debug, Clone)]
struct CachedAccessToken {
    access_token: String,
    refresh_at: Instant,
}

#[derive(Debug, Clone)]
struct DiscoveredOidcEndpoints {
    issuer: String,
    token_endpoint: String,
    scopes: String,
}

#[derive(Debug, Deserialize)]
struct ZitadelJwtProfile {
    #[serde(default, rename = "type")]
    _profile_type: Option<String>,
    #[serde(alias = "keyId", alias = "key_id")]
    key_id: String,
    key: String,
    #[serde(default, alias = "userId", alias = "user_id")]
    user_id: Option<String>,
    #[serde(default, alias = "clientId", alias = "client_id")]
    client_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct JwtBearerClaims {
    iss: String,
    sub: String,
    aud: String,
    iat: u64,
    exp: u64,
}

#[derive(Debug, Deserialize)]
struct TrimtabAuthConfig {
    #[serde(default)]
    issuer_url: Option<String>,
    #[serde(default)]
    audience: Option<String>,
    #[serde(default)]
    token_endpoint: Option<String>,
    #[serde(default)]
    scopes: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OidcDiscoveryDoc {
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default)]
    token_endpoint: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenEndpointResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
}

/// Résultat d'une résolution d'en-tête Bearer pour un serveur Trimtab distant.
#[derive(Debug, Clone)]
pub struct ResolvedBearer {
    pub token: String,
    /// `true` si le jeton provient d'un échange OIDC JWT Profile (renouvelable sur 401).
    pub from_oidc_cache: bool,
}

/// Cache mémoire thread-safe des jetons OIDC échangés par identifiant de serveur distant.
/// Aucun jeton n'est jamais écrit sur disque ni journalisé (D010).
#[derive(Clone, Default)]
pub struct OidcTokenCache {
    tokens: Arc<Mutex<HashMap<String, CachedAccessToken>>>,
}

impl OidcTokenCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Supprime le jeton en cache pour un serveur (ex. après un HTTP 401 ou une modification config).
    pub fn invalidate(&self, remote_id: &str) {
        if let Ok(mut guard) = self.tokens.lock() {
            guard.remove(remote_id);
        }
    }

    /// Résout le jeton Bearer à utiliser pour interroger `remote` :
    /// 1. Si `oidc_secret_env` est renseigné (ou si `token_env` pointe vers un profil JSON Zitadel),
    ///    utilise le cache OIDC ou échange une nouvelle assertion RS256 auprès de Zitadel.
    /// 2. Sinon, retombe sur le jeton statique `token_env` (`*_FILE` prioritaire, D010).
    pub async fn resolve_bearer(
        &self,
        http: &reqwest::Client,
        remote: &RemoteServer,
    ) -> Result<Option<ResolvedBearer>, String> {
        let (profile_json, fallback_static_token) = if let Some(ref env_name) =
            remote.oidc_secret_env
        {
            let trimmed_env = env_name.trim();
            if trimmed_env.is_empty() {
                (None, None)
            } else {
                let raw = resolve_secret_env(trimmed_env).ok_or_else(|| {
                    format!(
                        "variable OIDC '{trimmed_env}' (ou '{trimmed_env}_FILE') absente ou fichier illisible"
                    )
                })?;
                (Some(raw), None)
            }
        } else if let Some(raw) = remote.token_env.as_deref().and_then(resolve_secret_env) {
            if looks_like_zitadel_jwt_profile(&raw) {
                (Some(raw), None)
            } else {
                (None, Some(raw))
            }
        } else {
            (None, None)
        };

        let Some(raw_json) = profile_json else {
            return Ok(fallback_static_token.map(|token| ResolvedBearer {
                token,
                from_oidc_cache: false,
            }));
        };

        // 1. Lecture cache si encore frais
        if let Ok(guard) = self.tokens.lock() {
            if let Some(cached) = guard.get(&remote.id) {
                if Instant::now() < cached.refresh_at {
                    return Ok(Some(ResolvedBearer {
                        token: cached.access_token.clone(),
                        from_oidc_cache: true,
                    }));
                }
            }
        }

        // 2. Parsing du profil JSON Zitadel + découverte endpoints + échange RS256
        let profile = parse_zitadel_profile(&raw_json)?;
        let endpoints = discover_oidc_endpoints(http, remote).await?;
        let now_secs = unix_now_secs()?;
        let assertion = sign_zitadel_jwt_assertion(&profile, &endpoints.issuer, now_secs)?;
        let token_resp = exchange_jwt_bearer(
            http,
            &endpoints.token_endpoint,
            &assertion,
            &endpoints.scopes,
        )
        .await?;

        let ttl_secs = token_resp.expires_in.unwrap_or(DEFAULT_TOKEN_TTL_SECS);
        let refresh_after = compute_refresh_delay(ttl_secs);
        let access_token = token_resp.access_token;

        if let Ok(mut guard) = self.tokens.lock() {
            guard.insert(
                remote.id.clone(),
                CachedAccessToken {
                    access_token: access_token.clone(),
                    refresh_at: Instant::now() + refresh_after,
                },
            );
        }

        Ok(Some(ResolvedBearer {
            token: access_token,
            from_oidc_cache: true,
        }))
    }
}

fn looks_like_zitadel_jwt_profile(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.starts_with('{') && trimmed.contains("\"key\"") && trimmed.contains("keyId")
}

fn parse_zitadel_profile(raw_json: &str) -> Result<ZitadelJwtProfile, String> {
    let profile: ZitadelJwtProfile = serde_json::from_str(raw_json)
        .map_err(|e| format!("profil JSON OIDC Zitadel invalide : {e}"))?;
    if profile.key_id.trim().is_empty() {
        return Err("profil JSON OIDC Zitadel invalide : champ 'keyId' manquant".to_string());
    }
    if profile.key.trim().is_empty() {
        return Err("profil JSON OIDC Zitadel invalide : champ 'key' manquant".to_string());
    }
    let subject = profile
        .user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            profile
                .client_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    if subject.is_none() {
        return Err(
            "profil JSON OIDC Zitadel invalide : champ 'userId' ou 'clientId' manquant".to_string(),
        );
    }
    Ok(profile)
}

fn sign_zitadel_jwt_assertion(
    profile: &ZitadelJwtProfile,
    issuer: &str,
    now_secs: u64,
) -> Result<String, String> {
    let subject = profile
        .user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            profile
                .client_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| "sujet OIDC manquant dans le profil Zitadel".to_string())?;

    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(profile.key_id.trim().to_string());
    header.typ = Some("JWT".to_string());

    let issued_at = now_secs.saturating_sub(ASSERTION_CLOCK_SKEW_SECS);
    let claims = JwtBearerClaims {
        iss: subject.to_string(),
        sub: subject.to_string(),
        aud: issuer.trim().trim_end_matches('/').to_string(),
        iat: issued_at,
        exp: now_secs.saturating_add(ASSERTION_TTL_SECS),
    };

    let der = pem_to_der(&profile.key)?;
    let enc_key = EncodingKey::from_rsa_der(&der);

    encode(&header, &claims, &enc_key)
        .map_err(|e| format!("signature RS256 de l'assertion OIDC Zitadel en échec : {e}"))
}

/// Décode un bloc PEM (`-----BEGIN RSA PRIVATE KEY-----` ou `-----BEGIN PRIVATE KEY-----`) en DER brut.
fn pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    let mut b64 = String::with_capacity(pem.len());
    let mut in_body = false;
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") && trimmed.ends_with("-----") {
            in_body = true;
            continue;
        }
        if trimmed.starts_with("-----END ") && trimmed.ends_with("-----") {
            break;
        }
        if in_body && !trimmed.is_empty() {
            b64.push_str(trimmed);
        }
    }
    if b64.is_empty() {
        return Err("clé privée RSA PEM vide ou malformée dans le profil OIDC Zitadel".to_string());
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| format!("décodage base64 de la clé privée OIDC Zitadel invalide : {e}"))
}

async fn discover_oidc_endpoints(
    http: &reqwest::Client,
    remote: &RemoteServer,
) -> Result<DiscoveredOidcEndpoints, String> {
    let base = remote.url.trim().trim_end_matches('/');
    let mut issuer = remote
        .oidc_issuer
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_end_matches('/').to_string());
    let mut token_endpoint: Option<String> = None;
    let mut scopes = remote
        .oidc_scopes
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            std::env::var("TRIMTAB_SYNC_OIDC_SCOPES")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        });
    let mut discovered_audience: Option<String> = None;

    // 1. Découverte prioritaire via `/auth/config` du serveur Trimtab distant
    if issuer.is_none() || token_endpoint.is_none() || scopes.is_none() {
        let auth_cfg_url = format!("{base}/auth/config");
        if let Ok(resp) = http
            .get(&auth_cfg_url)
            .timeout(Duration::from_secs(OIDC_HTTP_TIMEOUT_SECS))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(cfg) = resp.json::<TrimtabAuthConfig>().await {
                    if issuer.is_none() {
                        issuer = cfg
                            .issuer_url
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(|s| s.trim_end_matches('/').to_string());
                    }
                    if token_endpoint.is_none() {
                        token_endpoint = cfg
                            .token_endpoint
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string);
                    }
                    if discovered_audience.is_none() {
                        discovered_audience = cfg
                            .audience
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string);
                    }
                    if scopes.is_none() {
                        scopes = cfg
                            .scopes
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string);
                    }
                }
            }
        }
    }

    let mut resolved_issuer = issuer.ok_or_else(|| {
        format!(
            "impossible de déterminer l'émetteur OIDC pour '{}' (renseignez oidc_issuer ou vérifiez {base}/auth/config)",
            remote.name
        )
    })?;

    // 2. Repli `.well-known/openid-configuration` si token_endpoint non fourni
    if token_endpoint.is_none() {
        let well_known = format!("{resolved_issuer}/.well-known/openid-configuration");
        if let Ok(resp) = http
            .get(&well_known)
            .timeout(Duration::from_secs(OIDC_HTTP_TIMEOUT_SECS))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(doc) = resp.json::<OidcDiscoveryDoc>().await {
                    if let Some(iss) = doc
                        .issuer
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        resolved_issuer = iss.trim_end_matches('/').to_string();
                    }
                    token_endpoint = doc
                        .token_endpoint
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string);
                }
            }
        }
    }

    let resolved_token_endpoint =
        token_endpoint.unwrap_or_else(|| format!("{resolved_issuer}/oauth/v2/token"));
    let base_scopes = scopes.unwrap_or_else(|| DEFAULT_ZITADEL_SCOPES.to_string());
    let resolved_scopes =
        append_zitadel_audience_scope(&base_scopes, discovered_audience.as_deref());

    Ok(DiscoveredOidcEndpoints {
        issuer: resolved_issuer,
        token_endpoint: resolved_token_endpoint,
        scopes: resolved_scopes,
    })
}

/// Pour Zitadel (`jwt-bearer` Service Account), ajoute automatiquement le scope d'audience
/// projet `urn:zitadel:iam:org:project:id:<audience>:aud` lorsqu'un identifiant d'audience
/// est annoncé par `/auth/config` et qu'aucun scope `:aud` n'est encore présent.
fn append_zitadel_audience_scope(scopes: &str, audience: Option<&str>) -> String {
    let trimmed_scopes = scopes.trim();
    let Some(aud) = audience.map(str::trim).filter(|s| !s.is_empty()) else {
        return trimmed_scopes.to_string();
    };
    if !trimmed_scopes.contains("urn:zitadel:")
        || trimmed_scopes
            .split_whitespace()
            .any(|tok| tok.starts_with("urn:zitadel:iam:org:project:id:") && tok.ends_with(":aud"))
        || aud.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return trimmed_scopes.to_string();
    }
    format!("{trimmed_scopes} urn:zitadel:iam:org:project:id:{aud}:aud")
}

async fn exchange_jwt_bearer(
    http: &reqwest::Client,
    token_endpoint: &str,
    assertion: &str,
    scopes: &str,
) -> Result<TokenEndpointResponse, String> {
    let body = encode_form_urlencoded(&[
        ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
        ("assertion", assertion),
        ("scope", scopes),
    ]);

    let resp = http
        .post(token_endpoint)
        .timeout(Duration::from_secs(OIDC_HTTP_TIMEOUT_SECS))
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(body)
        .send()
        .await
        .map_err(|e| format!("échange OIDC Zitadel injoignable ({token_endpoint}) : {e}"))?;

    let status = resp.status();
    if !status.is_success() {
        let err_snippet = resp
            .text()
            .await
            .ok()
            .map(|t| t.chars().take(180).collect::<String>())
            .unwrap_or_default();
        return Err(format!(
            "échange OIDC Zitadel refusé (HTTP {}) : {}",
            status.as_u16(),
            err_snippet.trim()
        ));
    }

    let parsed: TokenEndpointResponse = resp
        .json()
        .await
        .map_err(|e| format!("réponse JSON token OIDC Zitadel invalide : {e}"))?;
    if parsed.access_token.trim().is_empty() {
        return Err("réponse OIDC Zitadel sans access_token".to_string());
    }
    Ok(parsed)
}

fn compute_refresh_delay(expires_in_secs: u64) -> Duration {
    let safe_secs = if expires_in_secs > TOKEN_REFRESH_MARGIN_SECS * 2 {
        expires_in_secs.saturating_sub(TOKEN_REFRESH_MARGIN_SECS)
    } else {
        (expires_in_secs / 2).max(10)
    };
    Duration::from_secs(safe_secs)
}

fn unix_now_secs() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| format!("horloge système invalide : {e}"))
}

fn encode_form_urlencoded(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        percent_encode_into(k, &mut out);
        out.push('=');
        percent_encode_into(v, &mut out);
    }
    out
}

fn percent_encode_into(input: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            let hi = usize::from(b >> 4);
            let lo = usize::from(b & 0x0F);
            out.push(char::from(HEX.get(hi).copied().unwrap_or(b'0')));
            out.push(char::from(HEX.get(lo).copied().unwrap_or(b'0')));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_jwt_bearer_form_body_and_computes_refresh_margin() {
        let encoded = encode_form_urlencoded(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", "aaa.bbb.ccc"),
            ("scope", "openid profile urn:zitadel:iam:org:project:roles"),
        ]);
        assert!(
            encoded.contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer")
        );
        assert!(encoded.contains("assertion=aaa.bbb.ccc"));
        assert!(
            encoded.contains("scope=openid+profile+urn%3Azitadel%3Aiam%3Aorg%3Aproject%3Aroles")
        );

        assert_eq!(compute_refresh_delay(3600), Duration::from_secs(3540));
        assert_eq!(compute_refresh_delay(90), Duration::from_secs(45));
        assert_eq!(compute_refresh_delay(5), Duration::from_secs(10));
    }

    #[test]
    fn rejects_incomplete_zitadel_profile_json() {
        assert!(parse_zitadel_profile("{}").is_err());
        assert!(parse_zitadel_profile(r#"{"keyId":"k1","key":"pem"}"#).is_err());
        let ok = parse_zitadel_profile(
            r#"{"type":"serviceaccount","keyId":"k1","key":"pem","userId":"402955"}"#,
        );
        assert!(ok.is_ok());
    }

    #[test]
    fn appends_zitadel_project_audience_scope_when_discovered() {
        let s = append_zitadel_audience_scope(
            "openid profile email urn:zitadel:iam:org:project:roles",
            Some("402944999999999999"),
        );
        assert!(s.contains("urn:zitadel:iam:org:project:id:402944999999999999:aud"));

        // Ne duplique pas si déjà présent
        let s2 = append_zitadel_audience_scope(&s, Some("402944999999999999"));
        assert_eq!(s2, s);
    }
}
