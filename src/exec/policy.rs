//! Moteur de politique Zero Trust pour l'évaluation des commandes distantes.
//!
//! Trois classes strictement séparées :
//! - `read_only` : correspond à `allowed_readonly_patterns[]`, sans `become`, sans métacaractères
//!   shell non déclarés ni tentative d'élévation, et hors `denied_patterns[]` → `AutoAllowReadOnly`.
//! - `write` : `become: false` hors `read_only` → `RequireHumanApproval`.
//! - `privileged` : `become: true` (ou invocation explicite `sudo`/`su`/`doas`/`pkexec`) →
//!   refusée si `allow_become == false`, sinon `RequireHumanApproval` obligatoire.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::pack::ExecTargetDef;

/// Classe de sécurité déterministe d'une commande distante.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecClassification {
    ReadOnly,
    Write,
    Privileged,
}

impl ExecClassification {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Write => "write",
            Self::Privileged => "privileged",
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value {
            "read_only" => Some(Self::ReadOnly),
            "write" => Some(Self::Write),
            "privileged" => Some(Self::Privileged),
            _ => None,
        }
    }
}

/// Décision du moteur de politique avant toute exécution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandDecision {
    AutoAllowReadOnly,
    RequireHumanApproval {
        classification: ExecClassification,
        reason: String,
    },
    Deny {
        reason: String,
    },
}

/// Empreinte cryptographique canonique liant l'approbation humaine à la cible, au répertoire,
/// au drapeau `become` et à la commande exacte (anti-tampering).
pub fn compute_command_sha256(
    target_id: &str,
    cwd: Option<&str>,
    become_root: bool,
    command: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"trimtab-exec-v1\0");
    hasher.update(target_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(cwd.unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(if become_root { b"1" } else { b"0" });
    hasher.update(b"\0");
    hasher.update(command.as_bytes());
    hex::encode(hasher.finalize())
}

/// Évalue la commande selon la politique déclarative de la cible (fail-closed).
pub fn classify_command(
    target: &ExecTargetDef,
    command: &str,
    become_root: bool,
) -> CommandDecision {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return CommandDecision::Deny {
            reason: "la commande ne peut pas être vide".to_string(),
        };
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return CommandDecision::Deny {
            reason:
                "les caractères de contrôle ou retours à la ligne sont interdits dans une commande"
                    .to_string(),
        };
    }

    // 1. Liste d'interdictions absolues déclarée sur la cible (`denied_patterns[]`).
    for pattern in &target.denied_patterns {
        if matches_denied_pattern(pattern, trimmed) {
            return CommandDecision::Deny {
                reason: format!("commande bloquée par denied_patterns ('{pattern}')"),
            };
        }
    }

    // 2. Détection d'élévation de privilèges (flag `become: true` ou préfixe sudo/su/doas/pkexec).
    let inline_escalation = contains_inline_privilege_escalation(trimmed);
    if become_root || inline_escalation {
        if !target.allow_become {
            return CommandDecision::Deny {
                reason: format!(
                    "élévation de privilèges (become/sudo) interdite sur la cible '{}' (allow_become: false)",
                    target.id
                ),
            };
        }
        return CommandDecision::RequireHumanApproval {
            classification: ExecClassification::Privileged,
            reason:
                "élévation de privilèges (become/sudo) : approbation humaine explicite obligatoire"
                    .to_string(),
        };
    }

    // 3. Les métacaractères / chaînages / redirections shell interdisent systématiquement le mode `read_only`.
    if contains_shell_metacharacters(trimmed) {
        return CommandDecision::RequireHumanApproval {
            classification: ExecClassification::Write,
            reason:
                "chaînage, redirection ou substitution shell détecté : approbation humaine requise"
                    .to_string(),
        };
    }

    // 4. Allowlist stricte `read_only`.
    if target
        .allowed_readonly_patterns
        .iter()
        .any(|pat| matches_readonly_pattern(pat, trimmed))
    {
        return CommandDecision::AutoAllowReadOnly;
    }

    // 5. Par défaut fail-closed : toute autre commande est classée `write` et exige approbation humaine.
    CommandDecision::RequireHumanApproval {
        classification: ExecClassification::Write,
        reason: "commande hors allowlist read_only : approbation humaine explicite requise"
            .to_string(),
    }
}

/// Détecte les métacaractères shell dangereux / chaînages / substitutions / redirections.
pub fn contains_shell_metacharacters(cmd: &str) -> bool {
    cmd.contains("&&")
        || cmd.contains("||")
        || cmd.contains("$(")
        || cmd.contains("${")
        || cmd.contains(">>")
        || cmd.chars().any(|c| {
            matches!(
                c,
                ';' | '|' | '&' | '`' | '>' | '<' | '\n' | '\r' | '\0' | '\\'
            )
        })
}

fn contains_inline_privilege_escalation(cmd: &str) -> bool {
    const ESCALATORS: &[&str] = &["sudo", "su", "doas", "pkexec"];
    const WRAPPERS: &[&str] = &["env", "command", "exec", "nohup", "time", "nice", "setsid"];
    // Découpe sur séparateurs shell, parenthèses et backticks pour inspecter chaque sous-commande.
    for segment in cmd.split([';', '|', '&', '\n', '(', ')', '`']) {
        let mut iter = segment.split_whitespace().peekable();
        while let Some(raw_tok) = iter.next() {
            let unquoted: String = raw_tok
                .chars()
                .filter(|c| !matches!(c, '\'' | '"' | '\\'))
                .collect();
            let tok = unquoted.trim();
            if tok.is_empty() || tok.contains('=') {
                continue;
            }
            let base = tok.rsplit('/').next().unwrap_or(tok).to_ascii_lowercase();
            if WRAPPERS.contains(&base.as_str()) {
                // Ignore les éventuelles options/arguments immédiats de `env` / `nice` / etc.
                while iter.peek().is_some_and(|next| {
                    let n = next.trim_matches(['\'', '"']);
                    n.starts_with('-') || n.contains('=')
                }) {
                    let _ = iter.next();
                }
                continue;
            }
            if ESCALATORS.contains(&base.as_str()) {
                return true;
            }
            break;
        }
    }
    false
}

/// Correspondance stricte pour `allowed_readonly_patterns` :
/// - Si le pattern contient `*`, effectue un glob simple (`*` = 0..N caractères non-contrôle).
/// - Sinon, accepte une correspondance exacte ou un préfixe suivi d'un espace (frontière de mot).
pub fn matches_readonly_pattern(pattern: &str, command: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }
    if pat.contains('*') {
        glob_match(pat, command)
    } else if command == pat {
        true
    } else {
        command
            .strip_prefix(pat)
            .is_some_and(|rest| rest.starts_with(' '))
    }
}

/// Normalise une chaîne de commande en minuscules avec espaces condensés (pour `denied_patterns`).
fn normalize_for_denylist(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

/// Correspondance pour `denied_patterns` : insensible à la casse et aux espaces multiples,
/// supporte les globs `*` ou la recherche de sous-chaîne.
pub fn matches_denied_pattern(pattern: &str, command: &str) -> bool {
    let pat = normalize_for_denylist(pattern);
    if pat.is_empty() {
        return false;
    }
    let cmd = normalize_for_denylist(command);
    if pat.contains('*') {
        glob_match(&pat, &cmd)
    } else {
        cmd.contains(&pat)
    }
}

/// Glob déterministe O(N*M) sans récursion ni allocation (supporte `*`).
fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        let pb = p.get(pi).copied();
        let tb = t.get(ti).copied();
        if pb == Some(b'*') {
            star_idx = Some(pi);
            pi = pi.saturating_add(1);
            match_idx = ti;
        } else if pb.is_some() && pb == tb {
            pi = pi.saturating_add(1);
            ti = ti.saturating_add(1);
        } else if let Some(star) = star_idx {
            pi = star.saturating_add(1);
            match_idx = match_idx.saturating_add(1);
            ti = match_idx;
        } else {
            return false;
        }
    }

    while p.get(pi) == Some(&b'*') {
        pi = pi.saturating_add(1);
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use crate::pack::{ExecTargetDef, ExecTransportKind};

    use super::{classify_command, compute_command_sha256, CommandDecision, ExecClassification};

    fn test_target(allow_become: bool) -> ExecTargetDef {
        ExecTargetDef {
            id: "node-1".to_string(),
            transport: ExecTransportKind::Ssh,
            host: "192.0.2.10".to_string(),
            port: 22,
            user: "ops".to_string(),
            known_host_fingerprint: "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
                .to_string(),
            private_key_env: "TRIMTAB_EXEC_KEY".to_string(),
            allow_become,
            sudo_command: "sudo -n".to_string(),
            default_cwd: None,
            max_timeout_secs: 120,
            allowed_readonly_patterns: vec![
                "uptime".to_string(),
                "df -h".to_string(),
                "systemctl status *".to_string(),
            ],
            denied_patterns: vec!["rm -rf /".to_string(), "mkfs*".to_string()],
        }
    }

    #[test]
    fn allows_strict_readonly_and_blocks_metacharacters() {
        let target = test_target(true);
        assert_eq!(
            classify_command(&target, "uptime", false),
            CommandDecision::AutoAllowReadOnly
        );
        assert_eq!(
            classify_command(&target, "df -h /var", false),
            CommandDecision::AutoAllowReadOnly
        );
        assert_eq!(
            classify_command(&target, "systemctl status nginx", false),
            CommandDecision::AutoAllowReadOnly
        );

        // Chaînage shell interdit en read_only -> exige approbation humaine
        assert!(matches!(
            classify_command(&target, "uptime && whoami", false),
            CommandDecision::RequireHumanApproval {
                classification: ExecClassification::Write,
                ..
            }
        ));
        assert!(matches!(
            classify_command(&target, "systemctl status nginx; rm -f /tmp/x", false),
            CommandDecision::RequireHumanApproval {
                classification: ExecClassification::Write,
                ..
            }
        ));
        assert!(matches!(
            classify_command(&target, "systemctl status $(id)", false),
            CommandDecision::RequireHumanApproval {
                classification: ExecClassification::Write,
                ..
            }
        ));
    }

    #[test]
    fn enforces_become_and_denied_patterns() {
        let no_become = test_target(false);
        assert!(matches!(
            classify_command(&no_become, "systemctl restart nginx", true),
            CommandDecision::Deny { .. }
        ));
        assert!(matches!(
            classify_command(&no_become, "sudo systemctl status nginx", false),
            CommandDecision::Deny { .. }
        ));

        let with_become = test_target(true);
        assert!(matches!(
            classify_command(&with_become, "uptime", true),
            CommandDecision::RequireHumanApproval {
                classification: ExecClassification::Privileged,
                ..
            }
        ));
        assert!(matches!(
            classify_command(&with_become, "rm -rf /", true),
            CommandDecision::Deny { .. }
        ));
        assert!(matches!(
            classify_command(&with_become, "mkfs.ext4 /dev/sda1", false),
            CommandDecision::Deny { .. }
        ));
    }

    #[test]
    fn command_sha256_binds_target_cwd_become_and_command() {
        let a = compute_command_sha256("node-1", None, false, "uptime");
        let b = compute_command_sha256("node-1", None, true, "uptime");
        let c = compute_command_sha256("node-2", None, false, "uptime");
        let d = compute_command_sha256("node-1", Some("/srv"), false, "uptime");
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
        assert_eq!(a.len(), 64);
    }
}
