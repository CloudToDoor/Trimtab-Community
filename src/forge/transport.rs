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

/// Valide une référence Git de réplication (ex. `refs/heads/main`, `refs/tags/v1.0.0`, D010).
/// Empêche toute injection d'option (`-`) ou caractères spéciaux dans `git fetch`/`push`/`rev-parse`.
pub fn validate_git_ref_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("référence Git vide".to_string());
    }
    if trimmed.starts_with('-')
        || trimmed.contains('\0')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(format!("référence Git invalide : '{trimmed}'"));
    }
    if !(trimmed.starts_with("refs/heads/") || trimmed.starts_with("refs/tags/")) {
        return Err(format!(
            "référence Git refusée (préfixe refs/heads/ ou refs/tags/ requis) : '{trimmed}'"
        ));
    }
    if trimmed.contains("..")
        || trimmed.contains("@{")
        || trimmed.contains("//")
        || trimmed.ends_with('/')
        || trimmed.ends_with('.')
        || trimmed.ends_with(".lock")
        || trimmed
            .chars()
            .any(|c| matches!(c, ':' | '\\' | '~' | '^' | '?' | '*' | '['))
    {
        return Err(format!("référence Git malformée : '{trimmed}'"));
    }
    let suffix = trimmed
        .strip_prefix("refs/heads/")
        .or_else(|| trimmed.strip_prefix("refs/tags/"))
        .unwrap_or("");
    if suffix.is_empty() || suffix.starts_with('.') || suffix.starts_with('-') {
        return Err(format!("nom de branche/tag Git invalide : '{trimmed}'"));
    }
    Ok(trimmed.to_string())
}

/// Exécute `fetch -> push ciblé (sans --force) -> clean` dans un `EphemeralWorkspace` (D012/D013).
pub fn replicate_ref_ephemeral(
    work_dir: &Path,
    project_id: &str,
    repo: &RepoDef,
    mirror: &MirrorDef,
    ref_name: &str,
) -> Result<TransportOutcome, ForgeError> {
    let clean_ref = validate_git_ref_name(ref_name).map_err(ForgeError::InvalidPayload)?;
    let source_url = validate_transport_url(&repo.source.clone_url)?;
    let mirror_url = validate_transport_url(&mirror.clone_url)?;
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
    let refspec = format!("{clean_ref}:{clean_ref}");
    let fetch_out = git_base(
        ws.path(),
        Some(&source_url),
        Some(repo.source.provider),
        source_token.as_deref(),
    )
    .arg("fetch")
    .arg("--no-tags")
    .arg("--")
    .arg(&source_url)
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

    let synced_sha = resolve_local_ref_sha(ws.path(), &clean_ref).unwrap_or_default();

    // 3. Push strictement fast-forward vers le miroir (JAMAIS `--force` — D013).
    let push_out = git_base(
        ws.path(),
        Some(&mirror_url),
        Some(mirror.provider),
        mirror_token.as_deref(),
    )
    .arg("push")
    .arg("--")
    .arg(&mirror_url)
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

/// Injecte l'en-tête Git Smart HTTP Basic sans passer par un prompt interactif ni exposer le jeton,
/// et applique les options de durcissement Git (D010 : zéro `ext::`, zéro symlink, zéro fsmonitor).
pub fn apply_git_http_auth(
    cmd: &mut Command,
    clone_url: &str,
    provider: Option<GitProviderKind>,
    token: Option<&str>,
) {
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("GCM_INTERACTIVE", "never");
    cmd.env(
        "GIT_SSH_COMMAND",
        "ssh -o BatchMode=yes -o ConnectTimeout=15",
    );
    cmd.arg("-c").arg("credential.helper=");
    cmd.arg("-c").arg("protocol.ext.allow=never");
    cmd.arg("-c").arg("core.symlinks=false");
    cmd.arg("-c").arg("core.fsmonitor=false");
    if !clone_url.trim().to_ascii_lowercase().starts_with("file://") && !allow_file_git_urls() {
        cmd.arg("-c").arg("protocol.file.allow=never");
    }
    if let Some(tok) = token {
        if let Some(header_cfg) = git_http_basic_auth_header(clone_url, provider, tok) {
            cmd.arg("-c").arg(header_cfg);
        }
    }
}

fn validate_transport_url(raw: &str) -> Result<String, ForgeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.contains('\0')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ForgeError::InvalidPayload(format!(
            "URL Git refusée : '{trimmed}'"
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("ext::") || lower.contains("::ext:") {
        return Err(ForgeError::InvalidPayload(
            "transport Git 'ext::' interdit (D010)".to_string(),
        ));
    }
    if !lower.starts_with("file://") {
        validate_git_clone_url(trimmed).map_err(ForgeError::InvalidPayload)?;
    }
    Ok(trimmed.to_string())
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
    text = redact_url_userinfo_in_text(&text);
    redact_auth_headers_in_text(&text)
}

fn redact_url_userinfo_in_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find("://") {
        let prefix = rest.get(..pos + 3).unwrap_or("");
        out.push_str(prefix);
        let after = rest.get(pos + 3..).unwrap_or("");
        let auth_end = after
            .find(['/', ' ', '\t', '\r', '\n', '"', '\'', '?', '#'])
            .unwrap_or(after.len());
        let authority = after.get(..auth_end).unwrap_or("");
        if let Some((_, host)) = authority.split_once('@') {
            out.push_str("***@");
            out.push_str(host);
        } else {
            out.push_str(authority);
        }
        rest = after.get(auth_end..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

fn redact_auth_headers_in_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.to_ascii_lowercase().find("authorization:") {
        out.push_str(rest.get(..pos).unwrap_or(""));
        let tail = rest.get(pos..).unwrap_or("");
        let line_end = tail.find(['\n', '\r', '|']).unwrap_or(tail.len());
        out.push_str("Authorization: ***");
        rest = tail.get(line_end..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

/// Indique si les URLs `file://` sont explicitement autorisées pour les vaults Git (tests / dev hors ligne).
pub fn allow_file_git_urls() -> bool {
    std::env::var("TRIMTAB_ALLOW_FILE_GIT_URL")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn is_valid_git_host(host: &str) -> bool {
    let h = host.trim();
    if h.is_empty() || h.starts_with('-') || h.len() > 255 {
        return false;
    }
    h.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
}

/// Valide une URL de clonage Git (D010 : interdit l'injection d'options `-`, le transport `ext::`,
/// les espaces/caractères de contrôle, `file://` par défaut et tout identifiant en clair dans l'URL).
pub fn validate_git_clone_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL Git vide".to_string());
    }
    if trimmed.contains('\0') || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("URL Git invalide : caractère de contrôle ou espace interdit".to_string());
    }
    if trimmed.starts_with('-') {
        return Err("URL Git invalide : ne doit pas commencer par '-'".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("ext::") || lower.contains("::ext:") {
        return Err("URL Git invalide : transport 'ext::' interdit (D010)".to_string());
    }
    if let Some((scheme_raw, authority_part)) = trimmed.split_once("://") {
        let scheme = scheme_raw.to_ascii_lowercase();
        match scheme.as_str() {
            "https" | "http" => {
                let authority = authority_part.split(['/', '?', '#']).next().unwrap_or("");
                if authority.contains('@') {
                    return Err(
                        "URL Git refusée (D010) : aucun identifiant ni jeton en clair dans l'URL HTTP(S) — utilisez token_env"
                            .to_string(),
                    );
                }
                if !is_valid_git_host(authority) {
                    return Err(format!("hôte d'URL Git invalide : '{authority}'"));
                }
            }
            "ssh" => {
                let authority = authority_part.split(['/', '?', '#']).next().unwrap_or("");
                let host = match authority.split_once('@') {
                    Some((userinfo, host)) => {
                        if userinfo.contains(':') {
                            return Err(
                                "URL SSH refusée (D010) : aucun mot de passe en clair dans l'URL"
                                    .to_string(),
                            );
                        }
                        if userinfo.is_empty() || userinfo.starts_with('-') {
                            return Err("utilisateur SSH invalide dans l'URL Git".to_string());
                        }
                        host
                    }
                    None => authority,
                };
                if !is_valid_git_host(host) {
                    return Err(format!("hôte SSH invalide dans l'URL Git : '{host}'"));
                }
            }
            "file" => {
                if !allow_file_git_urls() {
                    return Err(
                        "schéma 'file://' interdit par défaut pour les dépôts Git (D010) — utilisez https://, ssh:// ou git@..."
                            .to_string(),
                    );
                }
            }
            _ => {
                return Err(format!(
                    "schéma d'URL Git non autorisé '{scheme}' (attendu : https, http, ssh ou git@...)"
                ));
            }
        }
    } else if let Some(rest) = trimmed.strip_prefix("git@") {
        let Some((host, path)) = rest.split_once(':') else {
            return Err("URL SSH SCP invalide : format attendu git@hote:org/depot.git".to_string());
        };
        if !is_valid_git_host(host) || path.is_empty() || path.starts_with('-') {
            return Err("URL SSH SCP invalide : hôte ou chemin refusé".to_string());
        }
    } else {
        return Err(
            "URL Git invalide : utilisez https://, http://, ssh:// ou git@hote:org/depot.git"
                .to_string(),
        );
    }
    Ok(trimmed.to_string())
}

fn apply_git_hardening_tokio(
    cmd: &mut tokio::process::Command,
    clone_url: &str,
    provider: Option<GitProviderKind>,
    token: Option<&str>,
) {
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("GCM_INTERACTIVE", "never");
    cmd.env(
        "GIT_SSH_COMMAND",
        "ssh -o BatchMode=yes -o ConnectTimeout=15",
    );
    cmd.arg("-c").arg("credential.helper=");
    cmd.arg("-c").arg("protocol.ext.allow=never");
    cmd.arg("-c").arg("core.symlinks=false");
    cmd.arg("-c").arg("core.fsmonitor=false");
    if !allow_file_git_urls() {
        cmd.arg("-c").arg("protocol.file.allow=never");
    }
    if let Some(tok) = token {
        if let Some(header_cfg) = git_http_basic_auth_header(clone_url, provider, tok) {
            cmd.arg("-c").arg(header_cfg);
        }
    }
}

/// Interroge le `HEAD` distant via `git ls-remote` avec durcissement D010 et timeout borné.
pub async fn git_ls_remote_head_async(
    clone_url: &str,
    provider: Option<GitProviderKind>,
    branch: Option<&str>,
    token: Option<&str>,
    timeout_secs: u64,
) -> Result<Option<String>, String> {
    let clean_url = validate_git_clone_url(clone_url)?;
    let mut cmd = tokio::process::Command::new("git");
    cmd.kill_on_drop(true);
    apply_git_hardening_tokio(&mut cmd, &clean_url, provider, token);
    cmd.arg("ls-remote");
    let clean_branch = branch.map(str::trim).filter(|b| !b.is_empty());
    if let Some(br) = clean_branch {
        if br.starts_with('-') || br.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(format!("nom de branche Git invalide : '{br}'"));
        }
        cmd.arg("--heads")
            .arg("--")
            .arg(&clean_url)
            .arg(format!("refs/heads/{br}"));
    } else {
        cmd.arg("--").arg(&clean_url).arg("HEAD");
    }
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(timeout_secs.clamp(5, 300)),
        cmd.output(),
    )
    .await
    .map_err(|_| format!("timeout git ls-remote après {timeout_secs}s"))?
    .map_err(|e| format!("impossible de lancer git ls-remote : {e}"))?;
    if !output.status.success() {
        let stderr = sanitize_git_stderr(&output.stderr, &[token], 4);
        return Err(format!("git ls-remote en échec : {stderr}"));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let sha = stdout
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok(sha)
}

/// Clone superficiellement (`--depth 1 --no-tags`) un dépôt Git dans `dest` avec durcissement D010 et timeout borné.
pub async fn git_shallow_clone_into_async(
    clone_url: &str,
    provider: Option<GitProviderKind>,
    branch: Option<&str>,
    token: Option<&str>,
    dest: &Path,
    timeout_secs: u64,
) -> Result<(), String> {
    let clean_url = validate_git_clone_url(clone_url)?;
    let mut cmd = tokio::process::Command::new("git");
    cmd.kill_on_drop(true);
    apply_git_hardening_tokio(&mut cmd, &clean_url, provider, token);
    cmd.arg("clone").arg("--depth").arg("1").arg("--no-tags");
    if let Some(br) = branch.map(str::trim).filter(|b| !b.is_empty()) {
        if br.starts_with('-') || br.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(format!("nom de branche Git invalide : '{br}'"));
        }
        cmd.arg("--branch").arg(br);
    }
    cmd.arg("--").arg(&clean_url).arg(dest);
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(timeout_secs.clamp(10, 600)),
        cmd.output(),
    )
    .await
    .map_err(|_| format!("timeout git clone après {timeout_secs}s"))?
    .map_err(|e| format!("impossible de lancer git clone : {e}"))?;
    if !output.status.success() {
        let stderr = sanitize_git_stderr(&output.stderr, &[token], 4);
        return Err(format!("git clone en échec : {stderr}"));
    }
    Ok(())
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
        .arg("--verify")
        .arg("--end-of-options")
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
