use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::config::{SyncMode, SyncTarget, TargetKind};

const GIT_CMD_TIMEOUT_SECS: u64 = 90;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncHealth {
    Idle,
    Syncing,
    Synced,
    Dirty,
    Diverged,
    Paused,
    Error,
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSnapshot {
    pub work_tree_exists: bool,
    pub git_initialized: bool,
    pub branch: String,
    pub detached_head: bool,
    pub head_sha: Option<String>,
    pub remote_url: Option<String>,
    pub dirty_count: usize,
    pub ahead: usize,
    pub behind: usize,
    pub diverged: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncOutcome {
    pub health: SyncHealth,
    pub snapshot: GitSnapshot,
    pub committed: bool,
    pub pushed: bool,
    pub pulled: bool,
    pub message: String,
    pub stderr_tail: Option<String>,
}

fn build_git_command(target: &SyncTarget) -> Command {
    let mut cmd = Command::new("git");
    crate::windows::apply_no_window(&mut cmd);
    cmd.kill_on_drop(true);
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("GCM_INTERACTIVE", "never");
    cmd.env(
        "GIT_SSH_COMMAND",
        "ssh -o BatchMode=yes -o ConnectTimeout=15",
    );
    // Garde-fous sécurité Git : pas de fsmonitor arbitraire ni transport ext::
    cmd.arg("-c").arg("protocol.ext.allow=never");
    cmd.arg("-c").arg("core.fsmonitor=false");

    if let Some(ref gd) = target.git_dir {
        cmd.arg(format!("--git-dir={}", gd.trim()));
        cmd.arg(format!("--work-tree={}", target.work_tree.trim()));
    } else {
        cmd.arg("-C").arg(target.work_tree.trim());
    }
    cmd
}

async fn run_git_checked(
    target: &SyncTarget,
    args: &[&str],
) -> Result<(bool, String, String), String> {
    let mut cmd = build_git_command(target);
    cmd.args(args);
    let output = tokio::time::timeout(Duration::from_secs(GIT_CMD_TIMEOUT_SECS), cmd.output())
        .await
        .map_err(|_| format!("timeout git {:?} après {GIT_CMD_TIMEOUT_SECS}s", args))?
        .map_err(|e| format!("impossible de lancer git : {e}"))?;
    let stdout = crate::windows::decode_windows_output(&output.stdout)
        .trim()
        .to_string();
    let stderr = sanitize_git_text(&crate::windows::decode_windows_output(&output.stderr));
    Ok((output.status.success(), stdout, stderr))
}

/// Masque toute crédentielle éventuelle dans les sorties stderr Git (D010) et conserve les 12 dernières lignes.
pub fn sanitize_git_text(raw: &str) -> String {
    let all_lines: Vec<&str> = raw.lines().collect();
    let start = all_lines.len().saturating_sub(12);
    let mut lines = Vec::new();
    for line in all_lines.get(start..).unwrap_or(&[]) {
        let mut cleaned = redact_url_userinfo(line);
        cleaned = redact_query_secrets(&cleaned);
        cleaned = redact_token_prefixes(&cleaned);
        let lower = cleaned.to_ascii_lowercase();
        if let Some(pos) = lower.find("authorization:") {
            let prefix = cleaned.get(..pos).unwrap_or("");
            cleaned = format!("{prefix}Authorization: ***");
        }
        lines.push(cleaned);
    }
    lines.join("\n").trim().to_string()
}

fn redact_query_secrets(input: &str) -> String {
    let mut out = input.to_string();
    for key in ["token=", "access_token=", "private_token=", "apikey="] {
        loop {
            let lower = out.to_ascii_lowercase();
            let Some(pos) = lower.find(key) else {
                break;
            };
            let val_start = pos + key.len();
            let tail = out.get(val_start..).unwrap_or("");
            if tail.starts_with("***") {
                break;
            }
            let end_rel = tail
                .find(['&', ' ', '\t', '\'', '"', ')'])
                .unwrap_or(tail.len());
            let mut rebuilt = String::with_capacity(out.len());
            rebuilt.push_str(out.get(..val_start).unwrap_or(""));
            rebuilt.push_str("***");
            rebuilt.push_str(tail.get(end_rel..).unwrap_or(""));
            out = rebuilt;
        }
    }
    out
}

fn redact_token_prefixes(input: &str) -> String {
    let mut out = input.to_string();
    for pfx in ["Bearer ", "bearer ", "ghp_", "github_pat_", "glpat-"] {
        let mut search_from = 0usize;
        while let Some(rel) = out.get(search_from..).and_then(|s| s.find(pfx)) {
            let start = search_from + rel;
            let after_pfx = start + pfx.len();
            let tail = out.get(after_pfx..).unwrap_or("");
            if tail.starts_with("***") {
                search_from = after_pfx + 3;
                continue;
            }
            let tok_len = tail
                .find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ',' | ';'))
                .unwrap_or(tail.len());
            let mut rebuilt = String::with_capacity(out.len());
            if pfx.eq_ignore_ascii_case("bearer ") {
                rebuilt.push_str(out.get(..after_pfx).unwrap_or(""));
                rebuilt.push_str("***");
            } else {
                rebuilt.push_str(out.get(..start).unwrap_or(""));
                rebuilt.push_str("***");
            }
            rebuilt.push_str(tail.get(tok_len..).unwrap_or(""));
            out = rebuilt;
            search_from = start + 3;
        }
    }
    out
}

fn redact_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme_idx = scheme_pos + 3;
        out.push_str(rest.get(..after_scheme_idx).unwrap_or(""));
        let tail = rest.get(after_scheme_idx..).unwrap_or("");
        let end_auth = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '\'' | '"'))
            .unwrap_or(tail.len());
        let auth = tail.get(..end_auth).unwrap_or("");
        if let Some(at_pos) = auth.rfind('@') {
            out.push_str("***@");
            out.push_str(auth.get(at_pos + 1..).unwrap_or(""));
        } else {
            out.push_str(auth);
        }
        rest = tail.get(end_auth..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

pub fn is_git_present(target: &SyncTarget) -> (bool, bool) {
    let wt = Path::new(target.work_tree.trim());
    let work_tree_exists = wt.is_dir();
    let git_initialized = if let Some(ref gd) = target.git_dir {
        Path::new(gd.trim()).join("HEAD").is_file()
    } else {
        wt.join(".git").exists()
    };
    (work_tree_exists, git_initialized)
}

pub async fn inspect_git_status(target: &SyncTarget) -> Result<GitSnapshot, String> {
    let (work_tree_exists, git_initialized) = is_git_present(target);
    if !work_tree_exists || !git_initialized {
        return Ok(GitSnapshot {
            work_tree_exists,
            git_initialized,
            branch: target.branch.clone(),
            detached_head: false,
            head_sha: None,
            remote_url: None,
            dirty_count: 0,
            ahead: 0,
            behind: 0,
            diverged: false,
        });
    }

    let (ok_branch, branch_out, _) =
        run_git_checked(target, &["symbolic-ref", "--short", "HEAD"]).await?;
    let detached_head = !ok_branch || branch_out.is_empty();
    let branch = if detached_head {
        target.branch.clone()
    } else {
        branch_out
    };

    let (ok_sha, sha_out, _) =
        run_git_checked(target, &["rev-parse", "--short=10", "HEAD"]).await?;
    let head_sha = if ok_sha && !sha_out.is_empty() {
        Some(sha_out)
    } else {
        None
    };

    let (ok_remote, remote_out, _) =
        run_git_checked(target, &["remote", "get-url", "--", target.remote.trim()]).await?;
    let remote_url = if ok_remote && !remote_out.is_empty() {
        Some(redact_url_userinfo(&remote_out))
    } else {
        None
    };

    let (ok_status, status_out, status_err) =
        run_git_checked(target, &["status", "--porcelain"]).await?;
    if !ok_status {
        return Err(format!("git status en échec : {status_err}"));
    }
    let dirty_count = status_out
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count();

    let mut ahead = 0usize;
    let mut behind = 0usize;
    if head_sha.is_some() && remote_url.is_some() {
        let upstream_ref = format!("refs/remotes/{}/{}", target.remote.trim(), branch);
        let range = format!("{upstream_ref}...HEAD");
        let (ok_rev, rev_out, _) =
            run_git_checked(target, &["rev-list", "--left-right", "--count", &range]).await?;
        if ok_rev {
            let mut parts = rev_out.split_whitespace();
            if let (Some(b), Some(a)) = (parts.next(), parts.next()) {
                behind = b.parse().unwrap_or(0);
                ahead = a.parse().unwrap_or(0);
            }
        }
    }

    Ok(GitSnapshot {
        work_tree_exists,
        git_initialized,
        branch,
        detached_head,
        head_sha,
        remote_url,
        dirty_count,
        ahead,
        behind,
        diverged: ahead > 0 && behind > 0,
    })
}

/// Exécute une passe complète de synchronisation sur une cible (Vault ou Dépôt code).
/// Garde-fou D013 : **jamais de force-push, jamais de `reset --hard`, jamais de rebase destructif**.
pub async fn run_sync_cycle(target: &SyncTarget) -> SyncOutcome {
    let initial = match inspect_git_status(target).await {
        Ok(snap) => snap,
        Err(err) => {
            return SyncOutcome {
                health: SyncHealth::Error,
                snapshot: GitSnapshot {
                    work_tree_exists: Path::new(target.work_tree.trim()).is_dir(),
                    git_initialized: false,
                    branch: target.branch.clone(),
                    detached_head: false,
                    head_sha: None,
                    remote_url: None,
                    dirty_count: 0,
                    ahead: 0,
                    behind: 0,
                    diverged: false,
                },
                committed: false,
                pushed: false,
                pulled: false,
                message: err.clone(),
                stderr_tail: Some(err),
            };
        }
    };

    if !initial.work_tree_exists || !initial.git_initialized {
        let msg = if !initial.work_tree_exists {
            format!("dossier local introuvable : {}", target.work_tree)
        } else {
            format!(
                "dépôt Git non initialisé ({})",
                target.git_dir.as_deref().unwrap_or(&target.work_tree)
            )
        };
        return SyncOutcome {
            health: SyncHealth::Missing,
            snapshot: initial,
            committed: false,
            pushed: false,
            pulled: false,
            message: msg,
            stderr_tail: None,
        };
    }

    // 1. Fetch distant si un remote est configuré (lecture seule, sans toucher au working tree)
    if initial.remote_url.is_some() && !initial.detached_head {
        let branch_ref = initial.branch.clone();
        if crate::config::validate_git_branch_name(&branch_ref).is_err() {
            return SyncOutcome {
                health: SyncHealth::Error,
                snapshot: initial,
                committed: false,
                pushed: false,
                pulled: false,
                message: format!("nom de branche Git invalide : '{branch_ref}'"),
                stderr_tail: None,
            };
        }
        let fetch_refspec = format!(
            "refs/heads/{branch_ref}:refs/remotes/{}/{branch_ref}",
            target.remote.trim()
        );
        match run_git_checked(
            target,
            &[
                "fetch",
                "--prune",
                "--",
                target.remote.trim(),
                &fetch_refspec,
            ],
        )
        .await
        {
            Ok((true, _, _)) => {}
            Ok((false, _, stderr)) => {
                // Branche distante pas encore créée (premier push d'un nouveau vault) : toléré en AutoCommitPush
                let remote_branch_missing = stderr.contains("couldn't find remote ref")
                    || stderr.contains("fatal: couldn't find remote ref");
                if !(remote_branch_missing && target.mode == SyncMode::AutoCommitPush) {
                    return SyncOutcome {
                        health: SyncHealth::Error,
                        snapshot: initial,
                        committed: false,
                        pushed: false,
                        pulled: false,
                        message: format!("échec git fetch : {}", first_line(&stderr)),
                        stderr_tail: Some(stderr),
                    };
                }
            }
            Err(err) => {
                return SyncOutcome {
                    health: SyncHealth::Error,
                    snapshot: initial,
                    committed: false,
                    pushed: false,
                    pulled: false,
                    message: err.clone(),
                    stderr_tail: Some(err),
                };
            }
        }
    }

    match target.mode {
        SyncMode::MonitorOnly | SyncMode::FetchOnly => finish_inspect_only(target).await,
        SyncMode::PullFfOnly => finish_pull_ff_only(target).await,
        SyncMode::AutoCommitPush => finish_auto_commit_push(target).await,
    }
}

async fn finish_inspect_only(target: &SyncTarget) -> SyncOutcome {
    match inspect_git_status(target).await {
        Ok(snap) => {
            let (health, msg) = classify_snapshot(&snap, target.kind);
            SyncOutcome {
                health,
                snapshot: snap,
                committed: false,
                pushed: false,
                pulled: false,
                message: msg,
                stderr_tail: None,
            }
        }
        Err(err) => SyncOutcome {
            health: SyncHealth::Error,
            snapshot: empty_snapshot(target),
            committed: false,
            pushed: false,
            pulled: false,
            message: err.clone(),
            stderr_tail: Some(err),
        },
    }
}

async fn finish_pull_ff_only(target: &SyncTarget) -> SyncOutcome {
    let snap = match inspect_git_status(target).await {
        Ok(s) => s,
        Err(err) => {
            return SyncOutcome {
                health: SyncHealth::Error,
                snapshot: empty_snapshot(target),
                committed: false,
                pushed: false,
                pulled: false,
                message: err.clone(),
                stderr_tail: Some(err),
            };
        }
    };
    if snap.detached_head {
        return SyncOutcome {
            health: SyncHealth::Error,
            snapshot: snap,
            committed: false,
            pushed: false,
            pulled: false,
            message: "HEAD détachée : basculez sur une branche avant d'autoriser pull_ff_only"
                .to_string(),
            stderr_tail: None,
        };
    }
    if snap.diverged {
        return SyncOutcome {
            health: SyncHealth::Diverged,
            snapshot: snap,
            committed: false,
            pushed: false,
            pulled: false,
            message: "branche divergée : résolution manuelle requise (aucun force-push / rebase auto, D013)"
                .to_string(),
            stderr_tail: None,
        };
    }
    if snap.dirty_count > 0 {
        return SyncOutcome {
            health: SyncHealth::Dirty,
            snapshot: snap,
            committed: false,
            pushed: false,
            pulled: false,
            message: "modifications locales présentes : pull différé pour préserver le travail"
                .to_string(),
            stderr_tail: None,
        };
    }
    let mut pulled = false;
    if snap.behind > 0 && snap.remote_url.is_some() {
        let upstream = format!("refs/remotes/{}/{}", target.remote.trim(), snap.branch);
        match run_git_checked(target, &["merge", "--ff-only", &upstream]).await {
            Ok((true, _, _)) => pulled = true,
            Ok((false, _, stderr)) => {
                return SyncOutcome {
                    health: SyncHealth::Diverged,
                    snapshot: snap,
                    committed: false,
                    pushed: false,
                    pulled: false,
                    message: format!("avance rapide impossible : {}", first_line(&stderr)),
                    stderr_tail: Some(stderr),
                };
            }
            Err(err) => {
                return SyncOutcome {
                    health: SyncHealth::Error,
                    snapshot: snap,
                    committed: false,
                    pushed: false,
                    pulled: false,
                    message: err.clone(),
                    stderr_tail: Some(err),
                };
            }
        }
    }
    let final_snap = inspect_git_status(target).await.unwrap_or(snap);
    let (health, base_msg) = classify_snapshot(&final_snap, target.kind);
    let message = if pulled {
        format!("mis à jour en fast-forward ({base_msg})")
    } else {
        base_msg
    };
    SyncOutcome {
        health,
        snapshot: final_snap,
        committed: false,
        pushed: false,
        pulled,
        message,
        stderr_tail: None,
    }
}

async fn finish_auto_commit_push(target: &SyncTarget) -> SyncOutcome {
    let pre = match inspect_git_status(target).await {
        Ok(s) => s,
        Err(err) => {
            return SyncOutcome {
                health: SyncHealth::Error,
                snapshot: empty_snapshot(target),
                committed: false,
                pushed: false,
                pulled: false,
                message: err.clone(),
                stderr_tail: Some(err),
            };
        }
    };
    if pre.detached_head {
        return SyncOutcome {
            health: SyncHealth::Error,
            snapshot: pre,
            committed: false,
            pushed: false,
            pulled: false,
            message:
                "HEAD détachée : auto_commit_push refusé tant qu'aucune branche n'est active (D013)"
                    .to_string(),
            stderr_tail: None,
        };
    }
    let mut committed = false;
    let mut pulled = false;
    let mut pushed = false;

    // 1. Stage + commit horodaté uniquement s'il y a des changements réels
    match run_git_checked(target, &["add", "-A"]).await {
        Ok((true, _, _)) => {}
        Ok((false, _, stderr)) => {
            return SyncOutcome {
                health: SyncHealth::Error,
                snapshot: inspect_git_status(target)
                    .await
                    .unwrap_or_else(|_| empty_snapshot(target)),
                committed: false,
                pushed: false,
                pulled: false,
                message: format!("échec git add : {}", first_line(&stderr)),
                stderr_tail: Some(stderr),
            };
        }
        Err(err) => {
            return SyncOutcome {
                health: SyncHealth::Error,
                snapshot: empty_snapshot(target),
                committed: false,
                pushed: false,
                pulled: false,
                message: err.clone(),
                stderr_tail: Some(err),
            };
        }
    }

    let (clean_index, _, _) = match run_git_checked(target, &["diff", "--cached", "--quiet"]).await
    {
        Ok(res) => res,
        Err(err) => {
            return SyncOutcome {
                health: SyncHealth::Error,
                snapshot: empty_snapshot(target),
                committed: false,
                pushed: false,
                pulled: false,
                message: err.clone(),
                stderr_tail: Some(err),
            };
        }
    };

    if !clean_index {
        let now = jiff::Timestamp::now().to_string();
        let prefix = match target.kind {
            TargetKind::Vault => "sync(vault)",
            TargetKind::Repo => "sync(repo)",
        };
        let commit_msg = format!("{prefix}: mise à jour automatique {now}");
        match run_git_checked(target, &["commit", "-m", &commit_msg]).await {
            Ok((true, _, _)) => committed = true,
            Ok((false, _, stderr)) => {
                return SyncOutcome {
                    health: SyncHealth::Error,
                    snapshot: inspect_git_status(target)
                        .await
                        .unwrap_or_else(|_| empty_snapshot(target)),
                    committed: false,
                    pushed: false,
                    pulled: false,
                    message: format!("échec git commit : {}", first_line(&stderr)),
                    stderr_tail: Some(stderr),
                };
            }
            Err(err) => {
                return SyncOutcome {
                    health: SyncHealth::Error,
                    snapshot: empty_snapshot(target),
                    committed: false,
                    pushed: false,
                    pulled: false,
                    message: err.clone(),
                    stderr_tail: Some(err),
                };
            }
        }
    }

    // 2. Contrôle divergence avant tout push (D013 : zéro force-push)
    let snap = match inspect_git_status(target).await {
        Ok(s) => s,
        Err(err) => {
            return SyncOutcome {
                health: SyncHealth::Error,
                snapshot: empty_snapshot(target),
                committed,
                pushed: false,
                pulled: false,
                message: err.clone(),
                stderr_tail: Some(err),
            };
        }
    };

    if snap.detached_head {
        return SyncOutcome {
            health: SyncHealth::Error,
            snapshot: snap,
            committed: false,
            pushed: false,
            pulled: false,
            message: "HEAD détachée : basculez sur une branche avant d'autoriser pull_ff_only"
                .to_string(),
            stderr_tail: None,
        };
    }
    if snap.diverged {
        return SyncOutcome {
            health: SyncHealth::Diverged,
            snapshot: snap,
            committed,
            pushed: false,
            pulled: false,
            message:
                "divergence détectée avec le dépôt distant — push bloqué (zéro force-push, D013)"
                    .to_string(),
            stderr_tail: None,
        };
    }

    if snap.behind > 0 && snap.ahead == 0 && snap.remote_url.is_some() {
        let upstream = format!("refs/remotes/{}/{}", target.remote.trim(), snap.branch);
        match run_git_checked(target, &["merge", "--ff-only", &upstream]).await {
            Ok((true, _, _)) => pulled = true,
            Ok((false, _, stderr)) => {
                return SyncOutcome {
                    health: SyncHealth::Diverged,
                    snapshot: snap,
                    committed,
                    pushed: false,
                    pulled: false,
                    message: format!("merge fast-forward impossible : {}", first_line(&stderr)),
                    stderr_tail: Some(stderr),
                };
            }
            Err(err) => {
                return SyncOutcome {
                    health: SyncHealth::Error,
                    snapshot: snap,
                    committed,
                    pushed: false,
                    pulled: false,
                    message: err.clone(),
                    stderr_tail: Some(err),
                };
            }
        }
    }

    // 3. Push uniquement si un remote existe et que l'on a un commit à pousser (ou premier push)
    let needs_push = snap.remote_url.is_some()
        && snap.head_sha.is_some()
        && (snap.ahead > 0 || committed || {
            let upstream_ref = format!("refs/remotes/{}/{}", target.remote.trim(), snap.branch);
            let exists = run_git_checked(target, &["rev-parse", "--verify", &upstream_ref])
                .await
                .map(|(ok, _, _)| ok)
                .unwrap_or(false);
            !exists
        });

    if needs_push {
        let branch_ref = snap.branch.clone();
        if crate::config::validate_git_branch_name(&branch_ref).is_err() {
            return SyncOutcome {
                health: SyncHealth::Error,
                snapshot: snap,
                committed,
                pushed: false,
                pulled,
                message: format!("nom de branche Git invalide pour push : '{branch_ref}'"),
                stderr_tail: None,
            };
        }
        // C1 / D013 : refspec complet sans préfixe '+' -> force-push et suppression impossibles
        let push_refspec = format!("refs/heads/{branch_ref}:refs/heads/{branch_ref}");
        match run_git_checked(
            target,
            &["push", "-u", "--", target.remote.trim(), &push_refspec],
        )
        .await
        {
            Ok((true, _, _)) => pushed = true,
            Ok((false, _, stderr)) => {
                let is_non_ff = stderr.contains("non-fast-forward")
                    || stderr.contains("[rejected]")
                    || stderr.contains("fetch first");
                return SyncOutcome {
                    health: if is_non_ff {
                        SyncHealth::Diverged
                    } else {
                        SyncHealth::Error
                    },
                    snapshot: inspect_git_status(target).await.unwrap_or(snap),
                    committed,
                    pushed: false,
                    pulled,
                    message: if is_non_ff {
                        "push refusé : la branche distante a divergé (aucun force-push, D013)"
                            .to_string()
                    } else {
                        format!("échec git push : {}", first_line(&stderr))
                    },
                    stderr_tail: Some(stderr),
                };
            }
            Err(err) => {
                return SyncOutcome {
                    health: SyncHealth::Error,
                    snapshot: snap,
                    committed,
                    pushed: false,
                    pulled,
                    message: err.clone(),
                    stderr_tail: Some(err),
                };
            }
        }
    }

    let final_snap = inspect_git_status(target).await.unwrap_or(snap);
    let msg = if committed && pushed {
        "modifications commitées et poussées".to_string()
    } else if pushed {
        "commits locaux poussés vers le distant".to_string()
    } else if pulled {
        "mis à jour depuis le distant (fast-forward)".to_string()
    } else if committed {
        "modifications commitées en local (aucun remote configuré)".to_string()
    } else {
        "à jour — aucune modification".to_string()
    };

    SyncOutcome {
        health: if final_snap.diverged {
            SyncHealth::Diverged
        } else {
            SyncHealth::Synced
        },
        snapshot: final_snap,
        committed,
        pushed,
        pulled,
        message: msg,
        stderr_tail: None,
    }
}

fn classify_snapshot(snap: &GitSnapshot, kind: TargetKind) -> (SyncHealth, String) {
    if snap.detached_head {
        return (
            SyncHealth::Dirty,
            "HEAD détachée — basculez sur une branche suivie".to_string(),
        );
    }
    if snap.diverged {
        return (
            SyncHealth::Diverged,
            format!(
                "divergé (+{} / -{}) — résolution manuelle requise",
                snap.ahead, snap.behind
            ),
        );
    }
    if snap.dirty_count > 0 {
        return (
            SyncHealth::Dirty,
            format!(
                "{} fichier(s) modifié(s){}",
                snap.dirty_count,
                if snap.ahead > 0 || snap.behind > 0 {
                    format!(" (+{} / -{})", snap.ahead, snap.behind)
                } else {
                    String::new()
                }
            ),
        );
    }
    if snap.ahead > 0 || snap.behind > 0 {
        let label = match kind {
            TargetKind::Vault => "vault",
            TargetKind::Repo => "dépôt",
        };
        return (
            SyncHealth::Dirty,
            format!(
                "{label} propre localement, décalage distant (+{} / -{})",
                snap.ahead, snap.behind
            ),
        );
    }
    (SyncHealth::Synced, "propre et synchronisé".to_string())
}

fn empty_snapshot(target: &SyncTarget) -> GitSnapshot {
    GitSnapshot {
        work_tree_exists: Path::new(target.work_tree.trim()).is_dir(),
        git_initialized: false,
        branch: target.branch.clone(),
        detached_head: false,
        head_sha: None,
        remote_url: None,
        dirty_count: 0,
        ahead: 0,
        behind: 0,
        diverged: false,
    }
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or(text).trim()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_url_credentials_and_auth_headers() {
        let raw = "fatal: unable to access 'https://user:supersecret@git.example.com/org/repo.git/': 401\nAuthorization: Basic dXNlcjpwYXNz";
        let clean = sanitize_git_text(raw);
        assert!(!clean.contains("supersecret"));
        assert!(!clean.contains("dXNlcjpwYXNz"));
        assert!(clean.contains("https://***@git.example.com/org/repo.git/"));
        assert!(clean.contains("Authorization: ***"));
    }
}
