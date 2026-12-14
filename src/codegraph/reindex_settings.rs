//! Réglages de réindexation par projet (V1.9.0) : planification, revectorisation au changement de
//! modèle, plafonds, dépôts inclus ou exclus, branches et motifs de fichiers ignorés.
//!
//! Les réglages vivent en base (`reindex_settings`) et non dans le pack : un pack monté en
//! lecture seule reste réglable depuis l'interface, et chaque changement est audité.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::codegraph::store::{MAX_BATCH_FILES, MAX_INDEX_THREADS};
use crate::codegraph::CodeGraphError;

/// Politique de revectorisation quand le modèle d'embeddings du projet change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ReembedPolicy {
    /// Un job démarre dès que le changement est constaté.
    Immediate,
    /// Le job démarre au prochain créneau de la planification.
    #[default]
    NextWindow,
    /// Aucun job automatique : la revectorisation se fait à la prochaine réindexation lancée.
    Never,
}

impl ReembedPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Immediate => "immediate",
            Self::NextWindow => "next_window",
            Self::Never => "never",
        }
    }
}

/// Créneau quotidien de réindexation automatique (ex. 01:00-06:00, fuseau IANA).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReindexSchedule {
    pub enabled: bool,
    pub window_start: String,
    pub window_end: String,
    pub timezone: String,
}

impl Default for ReindexSchedule {
    fn default() -> Self {
        Self {
            enabled: false,
            window_start: "01:00".to_string(),
            window_end: "06:00".to_string(),
            timezone: "UTC".to_string(),
        }
    }
}

/// Plafonds de ressources d'un job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReindexLimits {
    /// Fils d'analyse AST par dépôt (0 = automatique : la moitié des cœurs, au plus 4).
    pub cpu_cores: u32,
    /// Dépôts traités en même temps dans un job.
    pub parallel_repos: u32,
    /// Fichiers écrits par transaction SQLite.
    pub batch_files: u32,
    /// Symboles par appel au moteur d'embeddings.
    pub embed_batch_size: u32,
    /// Appels par minute au moteur d'embeddings (0 = sans limite).
    pub embed_rate_per_minute: u32,
    /// Délai maximal par dépôt, pauses exclues (0 = sans délai).
    pub repo_timeout_secs: u64,
}

impl Default for ReindexLimits {
    fn default() -> Self {
        Self {
            cpu_cores: 0,
            parallel_repos: 1,
            batch_files: 64,
            embed_batch_size: 16,
            embed_rate_per_minute: 0,
            repo_timeout_secs: 3_600,
        }
    }
}

/// Réglages complets d'un projet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ReindexSettings {
    pub schedule: ReindexSchedule,
    /// Déclenche une passe incrémentale (par HEAD) au démarrage du serveur (faux par défaut, D021).
    pub reindex_on_boot: bool,
    pub reembed_on_model_change: ReembedPolicy,
    pub limits: ReindexLimits,
    /// Dépôts à indexer (vide = tous ceux qui ont `codegraph.enabled: true`).
    pub include_repos: Vec<String>,
    /// Dépôts exclus, même s'ils sont actifs dans `repos.yaml`.
    pub exclude_repos: Vec<String>,
    /// Branche par dépôt, prioritaire sur `codegraph.branch` de `repos.yaml`.
    pub branch_overrides: BTreeMap<String, String>,
    /// Motifs de fichiers ignorés (`*`, `**`, `?`), relatifs à la racine du dépôt.
    pub ignore_patterns: Vec<String>,
}

const MAX_LIST_ITEMS: usize = 200;
const MAX_ITEM_CHARS: usize = 200;

impl ReindexSettings {
    /// Vérifie les bornes et formats ; renvoie un message lisible au premier écart.
    pub fn validate(&self) -> Result<(), CodeGraphError> {
        let bad = |msg: String| Err(CodeGraphError::InvalidInput(msg));
        parse_hhmm(&self.schedule.window_start)?;
        parse_hhmm(&self.schedule.window_end)?;
        if self.schedule.window_start == self.schedule.window_end {
            return bad("le créneau doit avoir une durée non nulle".to_string());
        }
        resolve_timezone(&self.schedule.timezone)?;
        let l = &self.limits;
        let max_threads = u32::try_from(MAX_INDEX_THREADS).unwrap_or(64);
        if l.cpu_cores > max_threads {
            return bad(format!("cpu_cores doit être entre 0 et {max_threads}"));
        }
        if !(1..=16).contains(&l.parallel_repos) {
            return bad("parallel_repos doit être entre 1 et 16".to_string());
        }
        let max_batch = u32::try_from(MAX_BATCH_FILES).unwrap_or(1_000);
        if !(1..=max_batch).contains(&l.batch_files) {
            return bad(format!("batch_files doit être entre 1 et {max_batch}"));
        }
        if !(1..=256).contains(&l.embed_batch_size) {
            return bad("embed_batch_size doit être entre 1 et 256".to_string());
        }
        if l.embed_rate_per_minute > 60_000 {
            return bad("embed_rate_per_minute doit être entre 0 et 60000".to_string());
        }
        if l.repo_timeout_secs > 86_400 {
            return bad("repo_timeout_secs doit être entre 0 et 86400".to_string());
        }
        let lists: [(&str, &Vec<String>); 3] = [
            ("include_repos", &self.include_repos),
            ("exclude_repos", &self.exclude_repos),
            ("ignore_patterns", &self.ignore_patterns),
        ];
        for (name, list) in lists {
            if list.len() > MAX_LIST_ITEMS {
                return bad(format!("{name} : {MAX_LIST_ITEMS} éléments au plus"));
            }
            if list
                .iter()
                .any(|v| v.trim().is_empty() || v.chars().count() > MAX_ITEM_CHARS)
            {
                return bad(format!(
                    "{name} : chaque élément doit être non vide et faire au plus {MAX_ITEM_CHARS} caractères"
                ));
            }
        }
        if self.branch_overrides.len() > MAX_LIST_ITEMS
            || self.branch_overrides.iter().any(|(k, v)| {
                k.trim().is_empty()
                    || v.trim().is_empty()
                    || v.chars().count() > MAX_ITEM_CHARS
                    || v.starts_with('-')
                    || v.chars().any(char::is_whitespace)
            })
        {
            return bad(
                "branch_overrides : dépôt et branche non vides, sans espace ni tiret initial"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Dépôt retenu par les listes d'inclusion et d'exclusion.
    pub fn repo_selected(&self, repo_id: &str) -> bool {
        let included =
            self.include_repos.is_empty() || self.include_repos.iter().any(|r| r == repo_id);
        included && !self.exclude_repos.iter().any(|r| r == repo_id)
    }

    /// Fils d'analyse effectifs.
    pub fn effective_threads(&self) -> usize {
        if self.limits.cpu_cores == 0 {
            crate::codegraph::store::default_index_threads()
        } else {
            usize::try_from(self.limits.cpu_cores).unwrap_or(1)
        }
    }
}

/// Lit `HH:MM` en minutes depuis minuit.
pub fn parse_hhmm(raw: &str) -> Result<u32, CodeGraphError> {
    let invalid =
        || CodeGraphError::InvalidInput(format!("heure invalide '{raw}' (attendu HH:MM)"));
    let (h, m) = raw.trim().split_once(':').ok_or_else(invalid)?;
    let h: u32 = h.parse().map_err(|_| invalid())?;
    let m: u32 = m.parse().map_err(|_| invalid())?;
    if h > 23 || m > 59 {
        return Err(invalid());
    }
    Ok(h * 60 + m)
}

/// Résout un fuseau IANA (`Europe/Paris`, `UTC`) à partir de la base embarquée.
pub fn resolve_timezone(name: &str) -> Result<jiff::tz::TimeZone, CodeGraphError> {
    jiff::tz::TimeZone::get(name.trim())
        .map_err(|_| CodeGraphError::InvalidInput(format!("fuseau horaire inconnu '{name}'")))
}

/// Position d'un instant par rapport au créneau : `Some(clé du jour)` si l'instant est dans le
/// créneau. La clé est la date locale du début du créneau (un créneau 22:00-02:00 commencé la
/// veille garde la date de la veille), ce qui garantit un seul lancement par créneau.
pub fn window_key_at(
    schedule: &ReindexSchedule,
    now: jiff::Timestamp,
) -> Result<Option<String>, CodeGraphError> {
    let tz = resolve_timezone(&schedule.timezone)?;
    let start = parse_hhmm(&schedule.window_start)?;
    let end = parse_hhmm(&schedule.window_end)?;
    let zoned = now.to_zoned(tz);
    let minute =
        u32::try_from(i32::from(zoned.hour()) * 60 + i32::from(zoned.minute())).unwrap_or(0);
    let date = zoned.date();
    let key = if start < end {
        (minute >= start && minute < end).then(|| date.to_string())
    } else if minute >= start {
        Some(date.to_string())
    } else if minute < end {
        date.yesterday().ok().map(|d| d.to_string())
    } else {
        None
    };
    Ok(key)
}

/// Vrai si `rel_path` correspond à l'un des motifs. Un motif sans `/` s'applique au nom de
/// fichier et à chaque dossier du chemin (`vendor` ignore tout `vendor/`), un motif avec `/` au
/// chemin complet.
pub fn path_is_ignored(rel_path: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|raw| {
        let pat = raw.trim().trim_start_matches("./").trim_start_matches('/');
        if pat.is_empty() {
            return false;
        }
        let pat = pat.trim_end_matches('/');
        if pat.contains('/') {
            glob_match(pat, rel_path) || glob_match(&format!("{pat}/**"), rel_path)
        } else {
            rel_path.split('/').any(|seg| glob_match(pat, seg))
        }
    })
}

/// Correspondance glob (`*` hors `/`, `**` tout, `**/` zéro dossier ou plus, `?` un caractère
/// hors `/`), mémoïsée : coût borné par la taille du motif fois celle du chemin.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let tokens = tokenize_glob(pattern);
    let chars: Vec<char> = text.chars().collect();
    let mut memo = vec![None; (tokens.len() + 1) * (chars.len() + 1)];
    glob_rec(&tokens, &chars, 0, 0, &mut memo)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GlobToken {
    Lit(char),
    Any,
    Star,
    DoubleStar,
    DoubleStarSlash,
}

fn tokenize_glob(pattern: &str) -> Vec<GlobToken> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = Vec::with_capacity(chars.len());
    let mut i = 0;
    while let Some(&c) = chars.get(i) {
        match c {
            '*' if chars.get(i + 1) == Some(&'*') => {
                if chars.get(i + 2) == Some(&'/') {
                    out.push(GlobToken::DoubleStarSlash);
                    i += 3;
                } else {
                    out.push(GlobToken::DoubleStar);
                    i += 2;
                }
            }
            '*' => {
                out.push(GlobToken::Star);
                i += 1;
            }
            '?' => {
                out.push(GlobToken::Any);
                i += 1;
            }
            other => {
                out.push(GlobToken::Lit(other));
                i += 1;
            }
        }
    }
    out
}

fn glob_rec(
    tokens: &[GlobToken],
    text: &[char],
    pi: usize,
    ti: usize,
    memo: &mut Vec<Option<bool>>,
) -> bool {
    let slot = pi * (text.len() + 1) + ti;
    if let Some(Some(known)) = memo.get(slot) {
        return *known;
    }
    let current = text.get(ti).copied();
    let result = match tokens.get(pi) {
        None => ti == text.len(),
        Some(GlobToken::Lit(c)) => {
            current == Some(*c) && glob_rec(tokens, text, pi + 1, ti + 1, memo)
        }
        Some(GlobToken::Any) => {
            current.is_some_and(|c| c != '/') && glob_rec(tokens, text, pi + 1, ti + 1, memo)
        }
        Some(GlobToken::Star) => {
            glob_rec(tokens, text, pi + 1, ti, memo)
                || (current.is_some_and(|c| c != '/') && glob_rec(tokens, text, pi, ti + 1, memo))
        }
        Some(GlobToken::DoubleStar) => {
            glob_rec(tokens, text, pi + 1, ti, memo)
                || (current.is_some() && glob_rec(tokens, text, pi, ti + 1, memo))
        }
        Some(GlobToken::DoubleStarSlash) => {
            glob_rec(tokens, text, pi + 1, ti, memo)
                || (ti..text.len()).any(|k| {
                    text.get(k) == Some(&'/') && glob_rec(tokens, text, pi + 1, k + 1, memo)
                })
        }
    };
    if let Some(entry) = memo.get_mut(slot) {
        *entry = Some(result);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_rules() {
        assert!(glob_match("*.min.js", "app.min.js"));
        assert!(!glob_match("*.js", "src/app.js"));
        assert!(glob_match("src/*.js", "src/app.js"));
        assert!(!glob_match("src/*.js", "src/ui/app.js"));
        assert!(glob_match("src/**", "src/ui/app.js"));
        assert!(glob_match("**/*.rs", "a/b/c.rs"));
        assert!(glob_match("**/*.rs", "c.rs"));
        assert!(glob_match("src/**/gen.rs", "src/gen.rs"));
        assert!(glob_match("src/**/gen.rs", "src/a/b/gen.rs"));
        assert!(glob_match("fil?.py", "file.py"));
        assert!(!glob_match("fil?.py", "fil/.py"));
    }

    #[test]
    fn ignore_patterns_apply_to_segments_and_paths() {
        let pats = vec![
            "vendor".to_string(),
            "docs/generated/".to_string(),
            "*.pb.go".to_string(),
        ];
        assert!(path_is_ignored("third/vendor/lib.rs", &pats));
        assert!(path_is_ignored("docs/generated/api.ts", &pats));
        assert!(path_is_ignored("api/v1/user.pb.go", &pats));
        assert!(!path_is_ignored("src/main.rs", &pats));
    }

    #[test]
    fn settings_validation_and_selection() {
        let mut s = ReindexSettings::default();
        assert!(s.validate().is_ok());
        s.schedule.timezone = "Europe/Paris".to_string();
        assert!(s.validate().is_ok());
        s.schedule.timezone = "Mars/Olympus".to_string();
        assert!(s.validate().is_err());
        s.schedule.timezone = "UTC".to_string();
        s.limits.batch_files = 0;
        assert!(s.validate().is_err());
        s.limits.batch_files = 10;
        s.branch_overrides
            .insert("a".into(), "--upload-pack=x".into());
        assert!(s.validate().is_err());
        s.branch_overrides.clear();
        s.include_repos = vec!["a".into(), "b".into()];
        s.exclude_repos = vec!["b".into()];
        assert!(s.repo_selected("a"));
        assert!(!s.repo_selected("b"));
        assert!(!s.repo_selected("c"));
    }

    #[test]
    fn window_keys_handle_midnight_wrap() {
        let mut sch = ReindexSchedule {
            enabled: true,
            window_start: "01:00".into(),
            window_end: "06:00".into(),
            timezone: "UTC".into(),
        };
        let at = |s: &str| s.parse::<jiff::Timestamp>().expect("ts");
        assert_eq!(
            window_key_at(&sch, at("2026-12-13T02:00:00Z")).expect("k"),
            Some("2026-12-13".to_string())
        );
        assert_eq!(
            window_key_at(&sch, at("2026-12-13T07:00:00Z")).expect("k"),
            None
        );
        sch.window_start = "22:00".into();
        sch.window_end = "02:00".into();
        assert_eq!(
            window_key_at(&sch, at("2026-12-13T01:00:00Z")).expect("k"),
            Some("2026-12-12".to_string())
        );
        assert_eq!(
            window_key_at(&sch, at("2026-12-12T23:00:00Z")).expect("k"),
            Some("2026-12-12".to_string())
        );
        sch.timezone = "Europe/Paris".into();
        sch.window_start = "01:00".into();
        sch.window_end = "06:00".into();
        // 00:30 UTC = 01:30 à Paris en hiver.
        assert_eq!(
            window_key_at(&sch, at("2026-12-13T00:30:00Z")).expect("k"),
            Some("2026-12-13".to_string())
        );
    }
}
