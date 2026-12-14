//! Transport Git 100 % éphémère (`fetch -> push ciblé -> clean`, D012)
//! avec garde-fou strict anti-force-push sur divergence miroir (D013).

use std::path::Path;
use std::process::Command;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use reqwest::Client;
use serde_json::json;

use crate::forge::{EphemeralWorkspace, ForgeError, GitProviderKind};
use crate::pack::repos::{MirrorDef, RepoDef};
use crate::security::resolve_secret;

/// Résultat typé d'une tentative de réplication Git vers un miroir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportOutcome {
    Synced {
        synced_sha: String,
    },
    /// Divergence détectée (`non-fast-forward` / `rejected`) : aucun force-push autorisé (D013).
    Diverged {
        details: String,
    },
    /// Erreur transitoire (réseau, auth, timeout) : éligible aux retries.
    TransientError {
        details: String,
    },
}

/// Exécute `fetch -> push ciblé (sans --force) -> clean` dans un `EphemeralWorkspace` (D012/D013).
pub fn replicate_ref_ephemeral(
    work_dir: &Path,
    project_id: &str,
    repo: &RepoDef,
    mirror: &MirrorDef,
    ref_name: &str,
) -> Result<TransportOutcome, ForgeError> {
    let ws =
        EphemeralWorkspace::create(work_dir, project_id, &format!("{}_{}", repo.id, mirror.id))?;
    let source_token = resolve_opt_secret(repo.source.token_env.as_deref())?;
    let mirror_token = resolve_opt_secret(mirror.token_env.as_deref())?;

    // 1. Initialise un dépôt bare temporaire dans l'espace éphémère.
    let init_out = git_base(ws.path(), None, None, None)
        .arg("init")
        .arg("--bare")
        .output()?;
    if !init_out.status.success() {
        return Ok(TransportOutcome::TransientError {
            details: sanitize_git_stderr(&init_out.stderr, &[], 4),
        });
    }

    // 2. Fetch ciblé de la seule référence concernée depuis la forge source.
    let refspec = format!("{ref_name}:{ref_name}");
    let fetch_out = git_base(
        ws.path(),
        Some(&repo.source.clone_url),
        Some(repo.source.provider),
        source_token.as_deref(),
    )
    .arg("fetch")
    .arg("--no-tags")
    .arg(&repo.source.clone_url)
    .arg(&refspec)
    .output()?;
    if !fetch_out.status.success() {
        return Ok(TransportOutcome::TransientError {
            details: format!(
                "fetch source échoué : {}",
                sanitize_git_stderr(&fetch_out.stderr, &[source_token.as_deref()], 4)
            ),
        });
    }

    let synced_sha = resolve_local_ref_sha(ws.path(), ref_name).unwrap_or_default();

    // 3. Push strictement fast-forward vers le miroir (JAMAIS `--force` — D013).
    let push_out = git_base(
        ws.path(),
        Some(&mirror.clone_url),
        Some(mirror.provider),
        mirror_token.as_deref(),
    )
    .arg("push")
    .arg(&mirror.clone_url)
    .arg(&refspec)
    .output()?;

    if push_out.status.success() {
        return Ok(TransportOutcome::Synced { synced_sha });
    }

    let stderr = sanitize_git_stderr(&push_out.stderr, &[mirror_token.as_deref()], 4);
    if is_divergence_stderr(&stderr) {
        return Ok(TransportOutcome::Diverged { details: stderr });
    }

    Ok(TransportOutcome::TransientError { details: stderr })
    // `ws` est garanti nettoyé au Drop ici (D012).
}

/// Synchronise optionnellement une release vers l'API GitHub après réplication du tag.
pub async fn sync_github_release(
    http: &Client,
    mirror: &MirrorDef,
    tag: &str,
    name: Option<&str>,
    body: Option<&str>,
) -> Result<(), String> {
    if !mirror.sync_releases || mirror.provider != GitProviderKind::Github {
        return Ok(());
    }
    let token = resolve_opt_secret(mirror.token_env.as_deref())
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "jeton GitHub manquant pour la synchronisation de release".to_string())?;

    let api_base = mirror
        .base_url
        .as_deref()
        .unwrap_or("https://api.github.com")
        .trim_end_matches('/');
    let url = format!("{api_base}/repos/{}/releases", mirror.repo);

    let resp = http
        .post(&url)
        .bearer_auth(token)
        .header("user-agent", "trimtab")
        .header("accept", "application/vnd.github+json")
        .json(&json!({
            "tag_name": tag,
            "name": name.unwrap_or(tag),
            "body": body.unwrap_or("")
        }))
        .send()
        .await
        .map_err(|e| e.to_string())?;

    let status = resp.status();
    // 201 Created ou 422 (release déjà existante sur ce tag) sont considérés idempotents.
    if status.is_success() || status.as_u16() == 422 {
        return Ok(());
    }
    let text = resp.text().await.unwrap_or_default();
    let short: String = text.chars().take(200).collect();
    Err(format!(
        "API GitHub release HTTP {} : {}",
        status.as_u16(),
        short
    ))
}

/// Construit la valeur `http.extraHeader=Authorization: Basic <base64>` pour Git Smart HTTP.
/// - GitHub / Forgejo / Gitea / Codeberg / Generic Git : `x-access-token:<tok>`
/// - GitLab : `oauth2:<tok>`
///
/// Ne journalise jamais le jeton ni sa forme encodée (D010/D015).
pub fn git_http_basic_auth_header(
    clone_url: &str,
    provider: Option<GitProviderKind>,
    token: &str,
) -> Option<String> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }
    let user = git_http_username(clone_url, provider);
    let encoded = BASE64_STANDARD.encode(format!("{user}:{trimmed}"));
    Some(format!("http.extraHeader=Authorization: Basic {encoded}"))
}

fn git_http_username(clone_url: &str, provider: Option<GitProviderKind>) -> &'static str {
    match provider {
        Some(GitProviderKind::Gitlab) => "oauth2",
        Some(_) => "x-access-token",
        None => {
            if clone_url.to_ascii_lowercase().contains("gitlab") {
                "oauth2"
            } else {
                "x-access-token"
            }
        }
    }
}

/// Injecte l'en-tête Git Smart HTTP Basic sans passer par un prompt interactif ni exposer le jeton.
/// Désactive également tout gestionnaire d'identifiants OS (`credential.helper=` + `GCM_INTERACTIVE=never`)
/// afin d'empêcher tout prompt graphique (Windows GCM) ou fuite de trousseau local (D010).
pub fn apply_git_http_auth(
    cmd: &mut Command,
    clone_url: &str,
    provider: Option<GitProviderKind>,
    token: Option<&str>,
) {
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("GCM_INTERACTIVE", "never");
    cmd.arg("-c").arg("credential.helper=");
    if let Some(tok) = token {
        if let Some(header_cfg) = git_http_basic_auth_header(clone_url, provider, tok) {
            cmd.arg("-c").arg(header_cfg);
        }
    }
}

/// Compacte la sortie d'erreur Git en masquant tout jeton brut ou encodé en Basic base64 (D010).
pub fn sanitize_git_stderr(bytes: &[u8], secrets: &[Option<&str>], max_lines: usize) -> String {
    let mut text = String::from_utf8_lossy(bytes)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(max_lines)
        .collect::<Vec<_>>()
        .join(" | ");

    for secret in secrets.iter().flatten() {
        let trimmed = secret.trim();
        if trimmed.is_empty() {
            continue;
        }
        text = text.replace(trimmed, "***");
        for user in ["x-access-token", "oauth2"] {
            let encoded = BASE64_STANDARD.encode(format!("{user}:{trimmed}"));
            text = text.replace(&encoded, "***");
        }
    }
    text
}

fn git_base(
    repo_dir: &Path,
    clone_url: Option<&str>,
    provider: Option<GitProviderKind>,
    token: Option<&str>,
) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo_dir);
    apply_git_http_auth(&mut cmd, clone_url.unwrap_or(""), provider, token);
    cmd
}

fn resolve_local_ref_sha(repo_dir: &Path, ref_name: &str) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .arg("rev-parse")
        .arg(ref_name)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if sha.is_empty() {
        None
    } else {
        Some(sha)
    }
}

fn resolve_opt_secret(env_name: Option<&str>) -> Result<Option<String>, ForgeError> {
    match env_name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(var) => Ok(resolve_secret(var)?),
        None => Ok(None),
    }
}

/// Détecte les rejets Git liés à un historique miroir divergent (D013).
pub fn is_divergence_stderr(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("non-fast-forward")
        || lower.contains("fetch first")
        || lower.contains("cannot lock ref")
        || (lower.contains("rejected") && lower.contains("updates were rejected"))
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;

    use crate::forge::GitProviderKind;

    use super::{git_http_basic_auth_header, sanitize_git_stderr};

    #[test]
    fn builds_basic_auth_header_for_github_forgejo_and_gitlab() {
        let gh = git_http_basic_auth_header(
            "https://github.com/org/repo.git",
            Some(GitProviderKind::Github),
            "ghp_secret123",
        )
        .expect("gh header");
        let expected_gh = format!(
            "http.extraHeader=Authorization: Basic {}",
            BASE64_STANDARD.encode("x-access-token:ghp_secret123")
        );
        assert_eq!(gh, expected_gh);
        assert!(!gh.to_ascii_lowercase().contains("bearer"));

        let fj = git_http_basic_auth_header(
            "https://git.local/org/repo.git",
            Some(GitProviderKind::Forgejo),
            "fj_tok",
        )
        .expect("fj header");
        assert_eq!(
            fj,
            format!(
                "http.extraHeader=Authorization: Basic {}",
                BASE64_STANDARD.encode("x-access-token:fj_tok")
            )
        );

        let gl = git_http_basic_auth_header(
            "https://gitlab.example.com/org/repo.git",
            Some(GitProviderKind::Gitlab),
            "glpat_abc",
        )
        .expect("gl header");
        assert_eq!(
            gl,
            format!(
                "http.extraHeader=Authorization: Basic {}",
                BASE64_STANDARD.encode("oauth2:glpat_abc")
            )
        );

        let gl_inferred =
            git_http_basic_auth_header("https://gitlab.internal/org/repo.git", None, "glpat_xyz")
                .expect("gl inferred");
        assert_eq!(
            gl_inferred,
            format!(
                "http.extraHeader=Authorization: Basic {}",
                BASE64_STANDARD.encode("oauth2:glpat_xyz")
            )
        );

        assert!(
            git_http_basic_auth_header("https://github.com/org/repo.git", None, "  ").is_none()
        );
    }

    #[test]
    fn sanitizes_raw_and_base64_tokens_from_git_stderr() {
        let tok = "super_secret_pat_42";
        let b64 = BASE64_STANDARD.encode(format!("x-access-token:{tok}"));
        let raw = format!("fatal: auth failed for {tok}\nAuthorization: Basic {b64}\n");
        let clean = sanitize_git_stderr(raw.as_bytes(), &[Some(tok)], 4);
        assert!(!clean.contains(tok));
        assert!(!clean.contains(&b64));
        assert!(clean.contains("***"));
    }
}
