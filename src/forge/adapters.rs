//! Trait `ForgeAdapter` et adaptateurs prioritaires V1 (Forgejo, GitHub, Generic Git — D008, D014).

use axum::http::HeaderMap;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;

use crate::forge::adapters_ext::{
    AzureDevopsAdapter, BitbucketAdapter, GiteaLikeAdapter, GitlabAdapter,
};
use crate::forge::{CanonicalForgeEventKind, ForgeError, GitProviderKind};

type HmacSha256 = Hmac<Sha256>;

/// Événement webhook normalisé indépendant de la forge source (D005, D008).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedForgeEvent {
    pub provider: GitProviderKind,
    pub repo_full_name: String,
    pub kind: CanonicalForgeEventKind,
    pub ref_name: String,
    pub commit_sha: String,
    pub ci_passed: Option<bool>,
    pub release_tag: Option<String>,
    pub release_name: Option<String>,
    pub release_body: Option<String>,
    pub delivery_id: Option<String>,
}

/// Trait générique complet pour tout provider Git (D008, D014).
pub trait ForgeAdapter: Send + Sync {
    fn provider(&self) -> GitProviderKind;

    /// Vérifie la signature cryptographique ou le secret du webhook.
    fn verify_webhook(
        &self,
        headers: &HeaderMap,
        raw_body: &[u8],
        secret: &str,
    ) -> Result<(), ForgeError>;

    /// Normalise le payload brut en événement canonique Trimtab.
    fn parse_webhook(
        &self,
        headers: &HeaderMap,
        raw_body: &[u8],
    ) -> Result<NormalizedForgeEvent, ForgeError>;
}

/// Résout l'adaptateur actif pour chacun des 9 providers Git supportés (D008, Lot 4a + 4b).
pub fn adapter_for(provider: GitProviderKind) -> Result<Box<dyn ForgeAdapter>, ForgeError> {
    match provider {
        GitProviderKind::Forgejo => Ok(Box::new(ForgejoAdapter)),
        GitProviderKind::Gitea => Ok(Box::new(GiteaLikeAdapter::new(GitProviderKind::Gitea))),
        GitProviderKind::Codeberg => Ok(Box::new(GiteaLikeAdapter::new(GitProviderKind::Codeberg))),
        GitProviderKind::Gogs => Ok(Box::new(GiteaLikeAdapter::new(GitProviderKind::Gogs))),
        GitProviderKind::Gitlab => Ok(Box::new(GitlabAdapter)),
        GitProviderKind::Github => Ok(Box::new(GithubAdapter)),
        GitProviderKind::Bitbucket => Ok(Box::new(BitbucketAdapter)),
        GitProviderKind::AzureDevops => Ok(Box::new(AzureDevopsAdapter)),
        GitProviderKind::GenericGit => Ok(Box::new(GenericGitAdapter)),
    }
}

/// Compare deux jetons secrets en temps constant via HMAC-SHA256 à clé éphémère aléatoire (CWE-327).
pub(crate) fn constant_time_token_eq(expected: &str, provided: &str) -> Result<(), ForgeError> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|_| ForgeError::InvalidWebhookSignature)?;
    let mut mac_expected =
        HmacSha256::new_from_slice(&key).map_err(|_| ForgeError::InvalidWebhookSignature)?;
    mac_expected.update(expected.as_bytes());
    let expected_tag = mac_expected.finalize().into_bytes();

    let mut mac_provided =
        HmacSha256::new_from_slice(&key).map_err(|_| ForgeError::InvalidWebhookSignature)?;
    mac_provided.update(provided.as_bytes());
    mac_provided
        .verify_slice(&expected_tag)
        .map_err(|_| ForgeError::InvalidWebhookSignature)
}

/// Vérifie une signature HMAC-SHA256 hex (avec ou sans préfixe `sha256=`) en temps constant.
pub fn verify_hmac_sha256(
    secret: &str,
    raw_body: &[u8],
    provided_signature: &str,
) -> Result<(), ForgeError> {
    let hex_part = provided_signature
        .trim()
        .strip_prefix("sha256=")
        .unwrap_or(provided_signature.trim());
    let provided_bytes = hex::decode(hex_part).map_err(|_| ForgeError::InvalidWebhookSignature)?;

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| ForgeError::InvalidWebhookSignature)?;
    mac.update(raw_body);
    mac.verify_slice(&provided_bytes)
        .map_err(|_| ForgeError::InvalidWebhookSignature)
}

/// Calcule la signature HMAC-SHA256 hex d'un payload (utile pour les tests et clients).
pub fn compute_hmac_sha256_hex(secret: &str, raw_body: &[u8]) -> Result<String, ForgeError> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| ForgeError::InvalidWebhookSignature)?;
    mac.update(raw_body);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

// ---------------------------------------------------------------------------
// 1. Forgejo (local-first primaire)
// ---------------------------------------------------------------------------

pub struct ForgejoAdapter;

impl ForgeAdapter for ForgejoAdapter {
    fn provider(&self) -> GitProviderKind {
        GitProviderKind::Forgejo
    }

    fn verify_webhook(
        &self,
        headers: &HeaderMap,
        raw_body: &[u8],
        secret: &str,
    ) -> Result<(), ForgeError> {
        let sig = header_str(headers, "x-forgejo-signature")
            .or_else(|| header_str(headers, "x-gitea-signature"))
            .or_else(|| header_str(headers, "x-hub-signature-256"))
            .ok_or(ForgeError::InvalidWebhookSignature)?;
        verify_hmac_sha256(secret, raw_body, sig)
    }

    fn parse_webhook(
        &self,
        headers: &HeaderMap,
        raw_body: &[u8],
    ) -> Result<NormalizedForgeEvent, ForgeError> {
        let event_name = header_str(headers, "x-forgejo-event")
            .or_else(|| header_str(headers, "x-gitea-event"))
            .unwrap_or("push");
        let delivery_id = header_str(headers, "x-forgejo-delivery")
            .or_else(|| header_str(headers, "x-gitea-delivery"))
            .map(str::to_string);
        let body: Value = serde_json::from_slice(raw_body)
            .map_err(|e| ForgeError::InvalidPayload(e.to_string()))?;
        parse_git_forge_json(GitProviderKind::Forgejo, event_name, delivery_id, &body)
    }
}

// ---------------------------------------------------------------------------
// 2. GitHub
// ---------------------------------------------------------------------------

pub struct GithubAdapter;

impl ForgeAdapter for GithubAdapter {
    fn provider(&self) -> GitProviderKind {
        GitProviderKind::Github
    }

    fn verify_webhook(
        &self,
        headers: &HeaderMap,
        raw_body: &[u8],
        secret: &str,
    ) -> Result<(), ForgeError> {
        let sig = header_str(headers, "x-hub-signature-256")
            .ok_or(ForgeError::InvalidWebhookSignature)?;
        verify_hmac_sha256(secret, raw_body, sig)
    }

    fn parse_webhook(
        &self,
        headers: &HeaderMap,
        raw_body: &[u8],
    ) -> Result<NormalizedForgeEvent, ForgeError> {
        let event_name = header_str(headers, "x-github-event").unwrap_or("push");
        let delivery_id = header_str(headers, "x-github-delivery").map(str::to_string);
        let body: Value = serde_json::from_slice(raw_body)
            .map_err(|e| ForgeError::InvalidPayload(e.to_string()))?;
        parse_git_forge_json(GitProviderKind::Github, event_name, delivery_id, &body)
    }
}

// ---------------------------------------------------------------------------
// 3. Generic Git (hook post-receive / CI maison)
// ---------------------------------------------------------------------------

pub struct GenericGitAdapter;

#[derive(Debug, Deserialize)]
struct GenericWebhookPayload {
    event: CanonicalForgeEventKind,
    repo: String,
    ref_name: String,
    commit_sha: String,
    #[serde(default)]
    ci_passed: Option<bool>,
    #[serde(default)]
    release_tag: Option<String>,
    #[serde(default)]
    release_name: Option<String>,
    #[serde(default)]
    release_body: Option<String>,
    #[serde(default)]
    delivery_id: Option<String>,
}

impl ForgeAdapter for GenericGitAdapter {
    fn provider(&self) -> GitProviderKind {
        GitProviderKind::GenericGit
    }

    fn verify_webhook(
        &self,
        headers: &HeaderMap,
        raw_body: &[u8],
        secret: &str,
    ) -> Result<(), ForgeError> {
        if let Some(sig) = header_str(headers, "x-trimtab-signature-256") {
            return verify_hmac_sha256(secret, raw_body, sig);
        }
        if let Some(token) = header_str(headers, "x-trimtab-webhook-secret") {
            return constant_time_token_eq(secret, token);
        }
        Err(ForgeError::InvalidWebhookSignature)
    }

    fn parse_webhook(
        &self,
        _headers: &HeaderMap,
        raw_body: &[u8],
    ) -> Result<NormalizedForgeEvent, ForgeError> {
        let payload: GenericWebhookPayload = serde_json::from_slice(raw_body)
            .map_err(|e| ForgeError::InvalidPayload(e.to_string()))?;
        if payload.repo.trim().is_empty() || payload.ref_name.trim().is_empty() {
            return Err(ForgeError::InvalidPayload(
                "les champs 'repo' et 'ref_name' sont obligatoires".to_string(),
            ));
        }
        Ok(NormalizedForgeEvent {
            provider: GitProviderKind::GenericGit,
            repo_full_name: payload.repo,
            kind: payload.event,
            ref_name: payload.ref_name,
            commit_sha: payload.commit_sha,
            ci_passed: payload.ci_passed,
            release_tag: payload.release_tag,
            release_name: payload.release_name,
            release_body: payload.release_body,
            delivery_id: payload.delivery_id,
        })
    }
}

/// Normalise les payloads JSON compatibles Forgejo / Gitea / Codeberg / Gogs / GitHub.
pub(crate) fn parse_git_forge_json(
    provider: GitProviderKind,
    event_name: &str,
    delivery_id: Option<String>,
    body: &Value,
) -> Result<NormalizedForgeEvent, ForgeError> {
    let repo_full_name = body
        .get("repository")
        .and_then(|r| r.get("full_name"))
        .and_then(Value::as_str)
        .ok_or_else(|| ForgeError::InvalidPayload("repository.full_name manquant".to_string()))?
        .to_string();

    match event_name {
        "push" => {
            let ref_name = json_str(body, "ref")
                .unwrap_or("refs/heads/main")
                .to_string();
            let commit_sha = json_str(body, "after").unwrap_or("").to_string();
            let kind = if ref_name.starts_with("refs/tags/") {
                CanonicalForgeEventKind::TagCreated
            } else {
                CanonicalForgeEventKind::Push
            };
            Ok(NormalizedForgeEvent {
                provider,
                repo_full_name,
                kind,
                ref_name,
                commit_sha,
                ci_passed: None,
                release_tag: None,
                release_name: None,
                release_body: None,
                delivery_id,
            })
        }
        "status" | "workflow_run" | "check_suite" => {
            let (state_str, ref_name, commit_sha) = if event_name == "workflow_run" {
                let wr = body.get("workflow_run").unwrap_or(body);
                let concl = json_str(wr, "conclusion").unwrap_or("pending");
                let branch = json_str(wr, "head_branch").unwrap_or("main");
                let sha = json_str(wr, "head_sha").unwrap_or("");
                (concl, format!("refs/heads/{branch}"), sha.to_string())
            } else {
                let st = json_str(body, "state").unwrap_or("pending");
                let branch = body
                    .get("branches")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(|b| b.get("name"))
                    .and_then(Value::as_str)
                    .or_else(|| json_str(body, "target_branch"))
                    .unwrap_or("main");
                let sha = json_str(body, "sha")
                    .or_else(|| json_str(body, "commit_sha"))
                    .unwrap_or("");
                (st, format!("refs/heads/{branch}"), sha.to_string())
            };
            let ci_passed = Some(matches!(state_str, "success" | "passed"));
            Ok(NormalizedForgeEvent {
                provider,
                repo_full_name,
                kind: CanonicalForgeEventKind::PipelineFinished,
                ref_name,
                commit_sha,
                ci_passed,
                release_tag: None,
                release_name: None,
                release_body: None,
                delivery_id,
            })
        }
        "release" => {
            let rel = body.get("release").unwrap_or(body);
            let tag = json_str(rel, "tag_name")
                .ok_or_else(|| ForgeError::InvalidPayload("release.tag_name manquant".to_string()))?
                .to_string();
            let commit_sha = json_str(rel, "target_commitish").unwrap_or("").to_string();
            Ok(NormalizedForgeEvent {
                provider,
                repo_full_name,
                kind: CanonicalForgeEventKind::ReleasePublished,
                ref_name: format!("refs/tags/{tag}"),
                commit_sha,
                ci_passed: None,
                release_tag: Some(tag),
                release_name: json_str(rel, "name").map(str::to_string),
                release_body: json_str(rel, "body").map(str::to_string),
                delivery_id,
            })
        }
        "pull_request" => {
            let pr = body.get("pull_request").unwrap_or(body);
            let merged = pr.get("merged").and_then(Value::as_bool).unwrap_or(false);
            if !merged {
                return Err(ForgeError::IgnoredEvent(
                    "pull_request non fusionnée".to_string(),
                ));
            }
            let base_ref = pr
                .get("base")
                .and_then(|b| b.get("ref"))
                .and_then(Value::as_str)
                .unwrap_or("main");
            let sha = json_str(pr, "merge_commit_sha").unwrap_or("").to_string();
            Ok(NormalizedForgeEvent {
                provider,
                repo_full_name,
                kind: CanonicalForgeEventKind::PullRequestMerged,
                ref_name: format!("refs/heads/{base_ref}"),
                commit_sha: sha,
                ci_passed: None,
                release_tag: None,
                release_name: None,
                release_body: None,
                delivery_id,
            })
        }
        other => Err(ForgeError::IgnoredEvent(format!(
            "événement non géré : '{other}'"
        ))),
    }
}

pub(crate) fn header_str<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    headers
        .get(key)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub(crate) fn json_str<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderMap;

    use crate::forge::{CanonicalForgeEventKind, GitProviderKind};

    use super::{adapter_for, compute_hmac_sha256_hex};

    #[test]
    fn verifies_forgejo_hmac_and_parses_ci_status() {
        let adapter = adapter_for(GitProviderKind::Forgejo).expect("adapter");
        let payload = br#"{"repository":{"full_name":"org/app"},"state":"success","sha":"abc123","branches":[{"name":"main"}]}"#;
        let sig = compute_hmac_sha256_hex("my-secret", payload).expect("sig");

        let mut headers = HeaderMap::new();
        headers.insert("x-forgejo-signature", sig.parse().expect("hdr"));
        headers.insert("x-forgejo-event", "status".parse().expect("hdr"));

        adapter
            .verify_webhook(&headers, payload, "my-secret")
            .expect("valid sig");
        assert!(adapter
            .verify_webhook(&headers, payload, "wrong-secret")
            .is_err());

        let ev = adapter.parse_webhook(&headers, payload).expect("parse");
        assert_eq!(ev.kind, CanonicalForgeEventKind::PipelineFinished);
        assert_eq!(ev.ci_passed, Some(true));
        assert_eq!(ev.ref_name, "refs/heads/main");
        assert_eq!(ev.commit_sha, "abc123");
    }
}
