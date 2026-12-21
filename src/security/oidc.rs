//! Validation cryptographique OIDC / JWKS native (compatible Zitadel, Keycloak et tout IdP OIDC, D010).
//! Conçu pour matériel contraint (D015) : cache JWKS borné en mémoire avec TTL et rotation sécurisée des clés.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::{Jwk, JwkSet, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use reqwest::{redirect::Policy, Client};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};

use crate::security::{ActorRole, OidcConfig};

const DEFAULT_JWKS_TTL: Duration = Duration::from_secs(300);
const DEFAULT_REFRESH_COOLDOWN: Duration = Duration::from_secs(10);
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);
const USERINFO_HTTP_TIMEOUT: Duration = Duration::from_secs(2);
const USERINFO_CACHE_TTL: Duration = Duration::from_secs(600);
const USERINFO_ROLE_CACHE_TTL: Duration = Duration::from_secs(30);
const USERINFO_NEGATIVE_TTL: Duration = Duration::from_secs(30);
const MAX_USERINFO_CACHE_ENTRIES: usize = 64;
const JWT_LEEWAY_SECS: u64 = 30;

/// Identité vérifiée cryptographiquement à partir d'un jeton JWT OIDC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOidcIdentity {
    pub actor: String,
    pub role: ActorRole,
    pub session_id: Option<String>,
    pub subject: Option<String>,
    /// Horodatage d'expiration Unix (`exp`, secondes) issu du JWT vérifié.
    pub expires_at: Option<u64>,
    /// Groupes et rôles déclarés par le fournisseur (claim `groups_claim` + `role_claim`, V1.8.1).
    pub groups: Vec<String>,
}

#[derive(Debug, Error)]
pub enum OidcError {
    #[error("OIDC désactivé dans la configuration")]
    Disabled,
    #[error("en-tête Authorization Bearer manquant ou malformé")]
    MissingBearerToken,
    #[error("en-tête JWT invalide : {0}")]
    InvalidHeader(String),
    #[error("algorithme JWT non autorisé (seuls les algorithmes asymétriques JWKS sont acceptés)")]
    UnsupportedAlgorithm,
    #[error("configuration OIDC incomplète : {0}")]
    InvalidConfig(String),
    #[error("impossible de joindre le fournisseur OIDC : {0}")]
    Http(String),
    #[error("réponse de découverte OIDC ou JWKS invalide : {0}")]
    InvalidJwks(String),
    #[error("clé de signature JWKS introuvable pour le jeton")]
    KeyNotFound,
    #[error("jeton OIDC invalide ou expiré")]
    InvalidToken,
    #[error("aucun rôle OIDC reconnu (human, agent ou viewer) trouvé pour cette identité")]
    MissingRole,
}

/// Points de terminaison publics découverts via `.well-known/openid-configuration`
/// pour le flux OIDC Authorization Code + PKCE de l'interface web (zéro secret).
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct OidcPublicEndpoints {
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub end_session_endpoint: Option<String>,
    pub userinfo_endpoint: Option<String>,
}

#[derive(Debug, Clone)]
struct CachedUserInfo {
    actor: Option<String>,
    role: Option<ActorRole>,
    groups: Vec<String>,
    fetched_at: Instant,
}

#[derive(Debug, Default)]
struct JwksCacheState {
    resolved_jwks_url: Option<String>,
    public_endpoints: Option<OidcPublicEndpoints>,
    jwks: Option<JwkSet>,
    fetched_at: Option<Instant>,
    last_refresh_attempt: Option<Instant>,
    userinfo_cache: HashMap<String, CachedUserInfo>,
}

/// Vérificateur JWT/JWKS partagé entre les handlers HTTP et MCP.
#[derive(Debug, Clone)]
pub struct OidcVerifier {
    config: Arc<OidcConfig>,
    http: Client,
    cache: Arc<RwLock<JwksCacheState>>,
    refresh_lock: Arc<Mutex<()>>,
    ttl: Duration,
    refresh_cooldown: Duration,
}

impl OidcVerifier {
    pub fn new(config: OidcConfig) -> Result<Self, OidcError> {
        let http = Client::builder()
            .timeout(HTTP_TIMEOUT)
            .redirect(Policy::none())
            .build()
            .map_err(|e| OidcError::Http(e.to_string()))?;
        Ok(Self {
            config: Arc::new(config),
            http,
            cache: Arc::new(RwLock::new(JwksCacheState::default())),
            refresh_lock: Arc::new(Mutex::new(())),
            ttl: DEFAULT_JWKS_TTL,
            refresh_cooldown: DEFAULT_REFRESH_COOLDOWN,
        })
    }

    /// Ajuste le cooldown de rafraîchissement (utile pour les tests de rotation de clés).
    pub fn with_refresh_cooldown(mut self, cooldown: Duration) -> Self {
        self.refresh_cooldown = cooldown;
        self
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn config(&self) -> &OidcConfig {
        &self.config
    }

    /// Résout et met en cache les endpoints publics OIDC (`.well-known/openid-configuration`)
    /// pour le flux PKCE navigateur. Repli silencieux si l'IdP est momentanément injoignable.
    pub async fn discover_public_endpoints(&self) -> OidcPublicEndpoints {
        if !self.config.enabled {
            return OidcPublicEndpoints::default();
        }
        {
            let guard = self.cache.read().await;
            if let Some(ep) = &guard.public_endpoints {
                return ep.clone();
            }
        }
        let Ok(doc) = self.fetch_discovery_doc().await else {
            return OidcPublicEndpoints::default();
        };
        let endpoints = OidcPublicEndpoints {
            authorization_endpoint: clean_opt(doc.authorization_endpoint),
            token_endpoint: clean_opt(doc.token_endpoint),
            end_session_endpoint: clean_opt(doc.end_session_endpoint),
            userinfo_endpoint: clean_opt(doc.userinfo_endpoint),
        };
        let mut guard = self.cache.write().await;
        if guard.resolved_jwks_url.is_none() {
            let trimmed = doc.jwks_uri.trim();
            if !trimmed.is_empty() {
                guard.resolved_jwks_url = Some(trimmed.to_string());
            }
        }
        guard.public_endpoints = Some(endpoints.clone());
        endpoints
    }

    /// Valide cryptographiquement un jeton Bearer JWT via le JWKS du fournisseur OIDC.
    pub async fn verify_bearer_token(
        &self,
        token: &str,
    ) -> Result<VerifiedOidcIdentity, OidcError> {
        if !self.config.enabled {
            return Err(OidcError::Disabled);
        }

        let header = decode_header(token).map_err(|e| OidcError::InvalidHeader(e.to_string()))?;
        if !is_allowed_asymmetric_alg(header.alg) {
            return Err(OidcError::UnsupportedAlgorithm);
        }

        let jwk = self.resolve_jwk(header.kid.as_deref(), header.alg).await?;
        let decoding_key =
            DecodingKey::from_jwk(&jwk).map_err(|e| OidcError::InvalidJwks(e.to_string()))?;

        let mut validation = Validation::new(header.alg);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = JWT_LEEWAY_SECS;

        if let Some(issuer) = self
            .config
            .issuer_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            validation.set_issuer(&[issuer]);
        }
        let expected_audience = self
            .config
            .audience
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.config
                    .client_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        if let Some(audience) = expected_audience {
            validation.set_audience(&[audience]);
        } else {
            validation.validate_aud = false;
        }

        let token_data = decode::<Map<String, Value>>(token, &decoding_key, &validation)
            .map_err(|_| OidcError::InvalidToken)?;

        let jwt_role = extract_role_from_claims(&token_data.claims, &self.config);
        let subject = claim_non_empty_str(&token_data.claims, "sub");
        let mut actor = extract_preferred_actor(&token_data.claims, subject.as_deref())
            .or_else(|| subject.clone())
            .unwrap_or_else(|| "oidc-user".to_string());
        let mut groups = extract_groups_from_claims(&token_data.claims, &self.config);
        let session_id = claim_non_empty_str(&token_data.claims, "sid");
        let expires_at = token_data.claims.get("exp").and_then(Value::as_u64);

        let need_actor = !has_readable_actor_claim(&token_data.claims, subject.as_deref());
        let need_role = jwt_role.is_none();

        let userinfo = if need_actor || need_role {
            match subject.as_deref() {
                Some(sub) => self.resolve_userinfo(sub, token, need_role).await,
                None if need_role => self.fetch_userinfo_uncached(token).await,
                None => None,
            }
        } else {
            None
        };

        if need_actor {
            if let Some(resolved_actor) = userinfo.as_ref().and_then(|u| u.actor.clone()) {
                actor = resolved_actor;
            }
        }

        // Sécurité fail-closed :
        // - Si le JWT porte déjà un rôle reconnu, `userinfo` ne peut jamais l'élever ni le remplacer.
        // - Si le JWT est dépourvu de rôle (ex. Machine User `client_credentials` Zitadel),
        //   on résout en secours via `userinfo_endpoint` (cache borné TTL 30 s) et on refuse en 403
        //   si aucun rôle reconnu n'est trouvé.
        let role = match jwt_role {
            Some(r) => r,
            None => {
                if let Some(ui) = userinfo.as_ref() {
                    for g in &ui.groups {
                        if !g.is_empty() && !groups.iter().any(|cur| cur.eq_ignore_ascii_case(g)) {
                            groups.push(g.clone());
                        }
                    }
                }
                userinfo
                    .as_ref()
                    .and_then(|u| u.role)
                    .ok_or(OidcError::MissingRole)?
            }
        };

        Ok(VerifiedOidcIdentity {
            actor,
            role,
            session_id,
            subject,
            expires_at,
            groups,
        })
    }

    /// Interroge `userinfo_endpoint` avec un cache mémoire borné EROM (`MAX_USERINFO_CACHE_ENTRIES`).
    /// - Lorsque seul le nom d'affichage est manquant (`need_role == false`), TTL 600 s (négatif 30 s).
    /// - Lorsque les rôles projet sont résolus en secours (`need_role == true`, ex. Machine User
    ///   `client_credentials`), TTL court de 30 s afin de refléter rapidement toute révocation.
    async fn resolve_userinfo(
        &self,
        subject: &str,
        token: &str,
        need_role: bool,
    ) -> Option<CachedUserInfo> {
        {
            let guard = self.cache.read().await;
            if let Some(entry) = guard.userinfo_cache.get(subject) {
                let ttl = if need_role {
                    USERINFO_ROLE_CACHE_TTL
                } else if entry.actor.is_some() {
                    USERINFO_CACHE_TTL
                } else {
                    USERINFO_NEGATIVE_TTL
                };
                if entry.fetched_at.elapsed() < ttl {
                    return Some(entry.clone());
                }
            }
        }

        let userinfo_url = self.resolve_userinfo_endpoint().await?;
        let fetched = self
            .fetch_userinfo_profile(&userinfo_url, Some(subject), token)
            .await;

        let entry = match fetched {
            Some(ui) => ui,
            None => CachedUserInfo {
                actor: None,
                role: None,
                groups: Vec::new(),
                fetched_at: Instant::now(),
            },
        };

        let mut guard = self.cache.write().await;
        if guard.userinfo_cache.len() >= MAX_USERINFO_CACHE_ENTRIES
            && !guard.userinfo_cache.contains_key(subject)
        {
            guard.userinfo_cache.retain(|_, v| {
                let ttl = if v.actor.is_some() || v.role.is_some() {
                    USERINFO_CACHE_TTL
                } else {
                    USERINFO_NEGATIVE_TTL
                };
                v.fetched_at.elapsed() < ttl
            });
            if guard.userinfo_cache.len() >= MAX_USERINFO_CACHE_ENTRIES {
                if let Some(oldest_key) = guard
                    .userinfo_cache
                    .iter()
                    .min_by_key(|(_, v)| v.fetched_at)
                    .map(|(k, _)| k.clone())
                {
                    guard.userinfo_cache.remove(&oldest_key);
                }
            }
        }
        guard
            .userinfo_cache
            .insert(subject.to_string(), entry.clone());
        Some(entry)
    }

    async fn fetch_userinfo_uncached(&self, token: &str) -> Option<CachedUserInfo> {
        let userinfo_url = self.resolve_userinfo_endpoint().await?;
        self.fetch_userinfo_profile(&userinfo_url, None, token)
            .await
    }

    async fn resolve_userinfo_endpoint(&self) -> Option<String> {
        let cached = {
            let guard = self.cache.read().await;
            guard
                .public_endpoints
                .as_ref()
                .and_then(|ep| ep.userinfo_endpoint.clone())
        };
        match cached {
            Some(url) => Some(url),
            None => self.discover_public_endpoints().await.userinfo_endpoint,
        }
    }

    async fn fetch_userinfo_profile(
        &self,
        userinfo_url: &str,
        expected_subject: Option<&str>,
        token: &str,
    ) -> Option<CachedUserInfo> {
        let resp = self
            .http
            .get(userinfo_url)
            .bearer_auth(token)
            .timeout(USERINFO_HTTP_TIMEOUT)
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let profile = resp.json::<Map<String, Value>>().await.ok()?;
        // OIDC Core §5.3.4 : vérifier que le `sub` retourné correspond au `sub` du JWT validé.
        if let (Some(expected), Some(resp_sub)) =
            (expected_subject, claim_non_empty_str(&profile, "sub"))
        {
            if resp_sub != expected {
                return None;
            }
        }
        Some(CachedUserInfo {
            actor: extract_preferred_actor(&profile, expected_subject),
            role: extract_role_from_claims(&profile, &self.config),
            groups: extract_groups_from_claims(&profile, &self.config),
            fetched_at: Instant::now(),
        })
    }

    async fn resolve_jwk(&self, kid: Option<&str>, alg: Algorithm) -> Result<Jwk, OidcError> {
        // 1. Lecture rapide depuis le cache si encore frais.
        {
            let guard = self.cache.read().await;
            if let (Some(jwks), Some(fetched_at)) = (&guard.jwks, guard.fetched_at) {
                if fetched_at.elapsed() < self.ttl {
                    if let Some(jwk) = find_matching_jwk(jwks, kid, alg) {
                        return Ok(jwk);
                    }
                }
            }
        }

        // 2. Rafraîchissement réseau protégé par cooldown anti-flood sur `kid` forgé,
        //    sans conserver le verrou RwLock en écriture pendant l'I/O réseau.
        let refreshed = self.refresh_jwks_if_allowed().await?;
        find_matching_jwk(&refreshed, kid, alg).ok_or(OidcError::KeyNotFound)
    }

    async fn refresh_jwks_if_allowed(&self) -> Result<JwkSet, OidcError> {
        let _refresh_guard = self.refresh_lock.lock().await;

        let cached_url = {
            let mut guard = self.cache.write().await;
            let cache_fresh = guard.fetched_at.is_some_and(|ts| ts.elapsed() < self.ttl);
            let in_cooldown = guard
                .last_refresh_attempt
                .is_some_and(|ts| ts.elapsed() < self.refresh_cooldown);

            if cache_fresh && in_cooldown {
                if let Some(jwks) = &guard.jwks {
                    return Ok(jwks.clone());
                }
            }

            guard.last_refresh_attempt = Some(Instant::now());
            guard.resolved_jwks_url.clone()
        };

        let (jwks_url, discovered_endpoints) = match cached_url {
            Some(url) => (url, None),
            None => self.discover_jwks_url().await?,
        };

        let resp = self
            .http
            .get(&jwks_url)
            .send()
            .await
            .map_err(|e| OidcError::Http(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(OidcError::Http(format!(
                "statut HTTP {} lors de la récupération JWKS",
                resp.status().as_u16()
            )));
        }

        let jwks: JwkSet = resp
            .json()
            .await
            .map_err(|e| OidcError::InvalidJwks(e.to_string()))?;

        let mut guard = self.cache.write().await;
        if guard.resolved_jwks_url.is_none() {
            guard.resolved_jwks_url = Some(jwks_url);
        }
        if guard.public_endpoints.is_none() && discovered_endpoints.is_some() {
            guard.public_endpoints = discovered_endpoints;
        }
        guard.jwks = Some(jwks.clone());
        guard.fetched_at = Some(Instant::now());
        Ok(jwks)
    }

    async fn discover_jwks_url(&self) -> Result<(String, Option<OidcPublicEndpoints>), OidcError> {
        if let Some(explicit) = self
            .config
            .jwks_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok((explicit.to_string(), None));
        }

        let doc = self.fetch_discovery_doc().await?;
        let trimmed = doc.jwks_uri.trim();
        if trimmed.is_empty() {
            return Err(OidcError::InvalidJwks(
                "champ jwks_uri vide dans openid-configuration".to_string(),
            ));
        }
        let endpoints = OidcPublicEndpoints {
            authorization_endpoint: clean_opt(doc.authorization_endpoint),
            token_endpoint: clean_opt(doc.token_endpoint),
            end_session_endpoint: clean_opt(doc.end_session_endpoint),
            userinfo_endpoint: clean_opt(doc.userinfo_endpoint),
        };
        Ok((trimmed.to_string(), Some(endpoints)))
    }

    async fn fetch_discovery_doc(&self) -> Result<OidcDiscoveryDoc, OidcError> {
        let issuer = self
            .config
            .issuer_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                OidcError::InvalidConfig(
                    "TRIMTAB_OIDC_ISSUER ou TRIMTAB_OIDC_JWKS_URL requis".to_string(),
                )
            })?;

        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );
        let resp = self
            .http
            .get(&discovery_url)
            .send()
            .await
            .map_err(|e| OidcError::Http(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(OidcError::Http(format!(
                "statut HTTP {} sur openid-configuration",
                resp.status().as_u16()
            )));
        }
        let doc = resp
            .json::<OidcDiscoveryDoc>()
            .await
            .map_err(|e| OidcError::InvalidJwks(e.to_string()))?;
        // OIDC Discovery §4.3 : si `issuer` est présent dans le document, il doit correspondre
        // à l'émetteur configuré.
        if let Some(doc_issuer) = doc
            .issuer
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if doc_issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
                return Err(OidcError::InvalidJwks(format!(
                    "issuer découvert '{doc_issuer}' divergent de '{issuer}'"
                )));
            }
        }
        let allow_http = issuer.to_ascii_lowercase().starts_with("http://");
        validate_oidc_endpoint_url(&doc.jwks_uri, allow_http, "jwks_uri")?;
        if let Some(ui) = doc
            .userinfo_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            validate_oidc_endpoint_url(ui, allow_http, "userinfo_endpoint")?;
        }
        Ok(doc)
    }
}

fn validate_oidc_endpoint_url(raw: &str, allow_http: bool, field: &str) -> Result<(), OidcError> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let valid_scheme =
        lower.starts_with("https://") || (allow_http && lower.starts_with("http://"));
    if !valid_scheme || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(OidcError::InvalidJwks(format!(
            "URL '{field}' non autorisée dans openid-configuration"
        )));
    }
    Ok(())
}

fn clean_opt(value: Option<String>) -> Option<String> {
    value
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[derive(Debug, Deserialize)]
struct OidcDiscoveryDoc {
    #[serde(default)]
    issuer: Option<String>,
    jwks_uri: String,
    #[serde(default)]
    authorization_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint: Option<String>,
    #[serde(default)]
    end_session_endpoint: Option<String>,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
}

fn is_allowed_asymmetric_alg(alg: Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA
    )
}

fn jwk_matches_signing_alg(jwk: &Jwk, alg: Algorithm) -> bool {
    if let Some(use_) = &jwk.common.public_key_use {
        if *use_ != PublicKeyUse::Signature {
            return false;
        }
    }
    if let Some(key_alg) = jwk.common.key_algorithm {
        let expected = match alg {
            Algorithm::RS256 => KeyAlgorithm::RS256,
            Algorithm::RS384 => KeyAlgorithm::RS384,
            Algorithm::RS512 => KeyAlgorithm::RS512,
            Algorithm::PS256 => KeyAlgorithm::PS256,
            Algorithm::PS384 => KeyAlgorithm::PS384,
            Algorithm::PS512 => KeyAlgorithm::PS512,
            Algorithm::ES256 => KeyAlgorithm::ES256,
            Algorithm::ES384 => KeyAlgorithm::ES384,
            Algorithm::EdDSA => KeyAlgorithm::EdDSA,
            _ => return false,
        };
        if key_alg != expected {
            return false;
        }
    }
    true
}

fn find_matching_jwk(jwks: &JwkSet, kid: Option<&str>, alg: Algorithm) -> Option<Jwk> {
    if let Some(expected_kid) = kid {
        return jwks
            .keys
            .iter()
            .find(|k| {
                k.common.key_id.as_deref() == Some(expected_kid) && jwk_matches_signing_alg(k, alg)
            })
            .cloned();
    }
    let eligible: Vec<&Jwk> = jwks
        .keys
        .iter()
        .filter(|k| jwk_matches_signing_alg(k, alg))
        .collect();
    if eligible.len() == 1 {
        return eligible.first().copied().cloned();
    }
    None
}

fn has_readable_actor_claim(claims: &Map<String, Value>, subject: Option<&str>) -> bool {
    extract_preferred_actor(claims, subject).is_some_and(|actor| {
        !is_opaque_identifier(&actor)
            && subject.is_none_or(|s| s != actor || !is_opaque_identifier(s))
    })
}

/// Détecte les identifiants techniques opaques qu'il ne faut pas privilégier devant un nom lisible :
/// - identifiant purement numérique (>= 8 chiffres, ex. Zitadel `sub`) ;
/// - identifiant Zitadel de type `123456789012345678@domaine` ;
/// - UUID canonique (`8-4-4-4-12` hexadécimal) ;
/// - sujet fédéré avec préfixe fournisseur (`auth0|...`, `google-oauth2|...`, `samlp|...`).
fn is_opaque_identifier(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.len() >= 8 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some((local, _domain)) = trimmed.split_once('@') {
        if local.len() >= 8 && local.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
    }
    if is_uuid_like(trimmed) {
        return true;
    }
    if let Some((prefix, rest)) = trimmed.split_once('|') {
        if !prefix.is_empty() && rest.len() >= 6 {
            return true;
        }
    }
    false
}

fn is_uuid_like(value: &str) -> bool {
    if value.len() != 36 {
        return false;
    }
    let mut parts = value.split('-');
    let expected_lens = [8usize, 4, 4, 4, 12];
    for expected in expected_lens {
        let Some(seg) = parts.next() else {
            return false;
        };
        if seg.len() != expected || !seg.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
    }
    parts.next().is_none()
}

fn extract_preferred_actor(claims: &Map<String, Value>, _subject: Option<&str>) -> Option<String> {
    let candidates = [
        claim_non_empty_str(claims, "preferred_username"),
        claim_non_empty_str(claims, "nickname"),
        claim_non_empty_str(claims, "name"),
        claim_non_empty_str(claims, "given_name"),
        claim_non_empty_str(claims, "email"),
        claim_non_empty_str(claims, "username"),
    ];

    // Préférer un identifiant humain lisible (ignorer tout identifiant technique opaque ou
    // redondant avec un `sub` opaque s'il existe un claim plus parlant).
    let mut fallback: Option<String> = None;
    for candidate in candidates.into_iter().flatten() {
        let opaque = is_opaque_identifier(&candidate);
        if !opaque {
            return Some(candidate);
        }
        if fallback.is_none() {
            fallback = Some(candidate);
        }
    }
    fallback
}

fn claim_non_empty_str(claims: &Map<String, Value>, key: &str) -> Option<String> {
    claims
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Retourne les valeurs de claims pouvant porter les rôles projet OIDC :
/// 1. `config.role_claim` (ex. `urn:zitadel:iam:org:project:roles`, `roles`, `realm_access.roles`) ;
/// 2. `urn:zitadel:iam:org:project:<audience>:roles` (claim qualifié Zitadel pour l'audience attendue) ;
/// 3. `urn:zitadel:iam:org:projects:roles` (claim multi-projets Zitadel).
fn collect_role_claim_values<'a>(
    claims: &'a Map<String, Value>,
    config: &OidcConfig,
) -> Vec<&'a Value> {
    let mut values: Vec<&'a Value> = Vec::new();
    let role_claim = config.role_claim.trim();
    if !role_claim.is_empty() {
        if let Some(val) = lookup_claim_value(claims, role_claim) {
            values.push(val);
        }
    }

    let expected_aud = config
        .audience
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            config
                .client_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    if let Some(aud) = expected_aud {
        let qualified = format!("urn:zitadel:iam:org:project:{aud}:roles");
        if qualified != role_claim {
            if let Some(val) = claims.get(&qualified) {
                values.push(val);
            }
        }
    }

    const ZITADEL_PROJECTS_ROLES: &str = "urn:zitadel:iam:org:projects:roles";
    if role_claim != ZITADEL_PROJECTS_ROLES {
        if let Some(val) = claims.get(ZITADEL_PROJECTS_ROLES) {
            values.push(val);
        }
    }

    values
}

/// Extrait le rôle OIDC (`human`, `agent` ou `viewer`) en mode *fail-closed* strict (D010, D027).
/// Retourne `None` lorsqu'aucun rôle reconnu n'est présent (jamais de repli implicite sur `agent`).
/// Précédence lorsque plusieurs rôles coexistent : `human > agent > viewer`.
/// Prend en charge tableaux JSON (`["human"]`), chaînes (`"viewer"`), chemins imbriqués
/// (`realm_access.roles`) et formats objet Zitadel (`urn:zitadel:iam:org:project:roles`,
/// `urn:zitadel:iam:org:project:<audience>:roles`, `urn:zitadel:iam:org:projects:roles`).
pub fn extract_role_from_claims(
    claims: &Map<String, Value>,
    config: &OidcConfig,
) -> Option<ActorRole> {
    let values = collect_role_claim_values(claims, config);
    if values.is_empty() {
        return None;
    }

    let human_val = config.human_role_value.trim();
    let agent_val = config.agent_role_value.trim();
    let viewer_val = config.viewer_role_value.trim();

    let has_human =
        !human_val.is_empty() && values.iter().any(|val| value_contains_role(val, human_val));
    let has_agent =
        !agent_val.is_empty() && values.iter().any(|val| value_contains_role(val, agent_val));
    let has_viewer = !viewer_val.is_empty()
        && values
            .iter()
            .any(|val| value_contains_role(val, viewer_val));

    if has_human {
        Some(ActorRole::Human)
    } else if has_agent {
        Some(ActorRole::Agent)
    } else if has_viewer {
        Some(ActorRole::Viewer)
    } else {
        None
    }
}

/// Collecte les groupes (claim `groups_claim`) et les rôles (claim `role_claim` + claims Zitadel
/// qualifiés) en liste normalisée et dédoublonnée (V1.8.1, groupe `administrateur`).
pub fn extract_groups_from_claims(claims: &Map<String, Value>, config: &OidcConfig) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut values: Vec<&Value> = Vec::new();
    let groups_path = config.groups_claim.trim();
    if !groups_path.is_empty() {
        if let Some(value) = lookup_claim_value(claims, groups_path) {
            values.push(value);
        }
    }
    values.extend(collect_role_claim_values(claims, config));

    for value in values {
        let names: Vec<String> = match value {
            Value::String(s) => vec![s.trim().to_string()],
            Value::Array(items) => items
                .iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_string())
                .collect(),
            Value::Object(map) => map.keys().map(|k| k.trim().to_string()).collect(),
            _ => Vec::new(),
        };
        for name in names {
            if !name.is_empty() && !out.iter().any(|g| g.eq_ignore_ascii_case(&name)) {
                out.push(name);
            }
        }
    }
    out
}

fn lookup_claim_value<'a>(claims: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    // Recherche directe d'abord (ex. `urn:zitadel:iam:org:project:roles` contenant des `:`).
    if let Some(direct) = claims.get(path) {
        return Some(direct);
    }

    // Repli sur chemin séparé par des points (ex. `realm_access.roles`).
    let mut parts = path.split('.');
    let first = parts.next()?;
    let mut current = claims.get(first)?;
    for segment in parts {
        current = current.as_object()?.get(segment)?;
    }
    Some(current)
}

fn value_contains_role(value: &Value, expected: &str) -> bool {
    match value {
        Value::String(s) => s.trim().eq_ignore_ascii_case(expected),
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .any(|s| s.trim().eq_ignore_ascii_case(expected)),
        Value::Object(map) => map.keys().any(|k| k.trim().eq_ignore_ascii_case(expected)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::security::{ActorRole, OidcConfig};

    use super::{extract_preferred_actor, extract_role_from_claims, has_readable_actor_claim};

    #[test]
    fn extracts_roles_for_zitadel_object_array_and_nested_claims() {
        let zitadel_cfg = OidcConfig {
            audience: Some("proj-42".to_string()),
            role_claim: "urn:zitadel:iam:org:project:roles".to_string(),
            ..OidcConfig::default()
        };
        let human_claims = json!({
            "urn:zitadel:iam:org:project:roles": {
                "human": { "12345": "trimtab.local" }
            }
        });
        assert_eq!(
            extract_role_from_claims(human_claims.as_object().expect("obj"), &zitadel_cfg),
            Some(ActorRole::Human)
        );

        // Précédence explicite : human > agent > viewer
        let dual_claims = json!({
            "urn:zitadel:iam:org:project:roles": {
                "human": {},
                "agent": {}
            }
        });
        assert_eq!(
            extract_role_from_claims(dual_claims.as_object().expect("obj"), &zitadel_cfg),
            Some(ActorRole::Human)
        );

        let keycloak_cfg = OidcConfig {
            role_claim: "realm_access.roles".to_string(),
            ..OidcConfig::default()
        };
        let kc_claims = json!({
            "realm_access": { "roles": ["human", "member"] }
        });
        assert_eq!(
            extract_role_from_claims(kc_claims.as_object().expect("obj"), &keycloak_cfg),
            Some(ActorRole::Human)
        );

        // Rôle `viewer` lecture seule (D027 / D443)
        let viewer_zitadel = json!({
            "urn:zitadel:iam:org:project:roles": {
                "viewer": { "12345": "trimtab.local" }
            }
        });
        assert_eq!(
            extract_role_from_claims(viewer_zitadel.as_object().expect("obj"), &zitadel_cfg),
            Some(ActorRole::Viewer)
        );

        // Claims Zitadel qualifié par audience et multi-projets
        let qualified_viewer = json!({
            "urn:zitadel:iam:org:project:proj-42:roles": {
                "viewer": { "12345": "trimtab.local" }
            }
        });
        assert_eq!(
            extract_role_from_claims(qualified_viewer.as_object().expect("obj"), &zitadel_cfg),
            Some(ActorRole::Viewer)
        );

        let projects_viewer = json!({
            "urn:zitadel:iam:org:projects:roles": {
                "viewer": { "12345": "trimtab.local" }
            }
        });
        assert_eq!(
            extract_role_from_claims(projects_viewer.as_object().expect("obj"), &zitadel_cfg),
            Some(ActorRole::Viewer)
        );

        // Précédence human > agent > viewer
        let viewer_and_human = json!({
            "realm_access": { "roles": ["human", "viewer"] }
        });
        assert_eq!(
            extract_role_from_claims(viewer_and_human.as_object().expect("obj"), &keycloak_cfg),
            Some(ActorRole::Human)
        );

        let viewer_and_agent = json!({
            "realm_access": { "roles": ["agent", "viewer"] }
        });
        assert_eq!(
            extract_role_from_claims(viewer_and_agent.as_object().expect("obj"), &keycloak_cfg),
            Some(ActorRole::Agent)
        );

        let custom_viewer_cfg = OidcConfig {
            role_claim: "realm_access.roles".to_string(),
            viewer_role_value: "observateur".to_string(),
            ..OidcConfig::default()
        };
        let custom_viewer_claims = json!({
            "realm_access": { "roles": ["observateur"] }
        });
        assert_eq!(
            extract_role_from_claims(
                custom_viewer_claims.as_object().expect("obj"),
                &custom_viewer_cfg
            ),
            Some(ActorRole::Viewer)
        );

        // Fail-closed strict : aucun rôle reconnu => None (jamais Agent par défaut)
        let empty_claims = json!({});
        assert_eq!(
            extract_role_from_claims(
                empty_claims.as_object().expect("obj"),
                &OidcConfig::default()
            ),
            None
        );

        let unknown_role_claims = json!({
            "urn:zitadel:iam:org:project:roles": { "unknown": {} }
        });
        assert_eq!(
            extract_role_from_claims(unknown_role_claims.as_object().expect("obj"), &zitadel_cfg),
            None
        );
    }

    #[test]
    fn prefers_readable_name_over_opaque_uuid_and_zitadel_numeric_login() {
        let zitadel_opaque = json!({
            "sub": "312987465123456789",
            "preferred_username": "312987465123456789@org.example.local",
            "name": "Thibaut Choppy",
            "email": "thibaut@example.local"
        });
        assert_eq!(
            extract_preferred_actor(
                zitadel_opaque.as_object().expect("obj"),
                Some("312987465123456789")
            )
            .as_deref(),
            Some("Thibaut Choppy")
        );

        let uuid_only = json!({
            "sub": "550e8400-e29b-41d4-a716-446655440000",
            "preferred_username": "550e8400-e29b-41d4-a716-446655440000"
        });
        assert!(!has_readable_actor_claim(
            uuid_only.as_object().expect("obj"),
            Some("550e8400-e29b-41d4-a716-446655440000")
        ));

        let uuid_with_email = json!({
            "sub": "550e8400-e29b-41d4-a716-446655440000",
            "preferred_username": "550e8400-e29b-41d4-a716-446655440000",
            "email": "alice@example.local"
        });
        assert_eq!(
            extract_preferred_actor(
                uuid_with_email.as_object().expect("obj"),
                Some("550e8400-e29b-41d4-a716-446655440000")
            )
            .as_deref(),
            Some("alice@example.local")
        );
    }
}
