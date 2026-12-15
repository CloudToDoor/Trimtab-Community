use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::forge::{CanonicalForgeEventKind, DivergencePolicy, GitProviderKind};
use crate::pack::PackError;

/// Déclencheurs événementiels configurables sur un miroir dans `repos.yaml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicationTrigger {
    Push,
    CiGreen,
    TagCreated,
    ReleasePublished,
    PrMerged,
}

impl ReplicationTrigger {
    pub fn matches_event(self, kind: CanonicalForgeEventKind, ci_passed: Option<bool>) -> bool {
        match (self, kind) {
            (Self::Push, CanonicalForgeEventKind::Push) => true,
            (Self::CiGreen, CanonicalForgeEventKind::PipelineFinished) => ci_passed == Some(true),
            (Self::TagCreated, CanonicalForgeEventKind::TagCreated) => true,
            (Self::ReleasePublished, CanonicalForgeEventKind::ReleasePublished) => true,
            (Self::PrMerged, CanonicalForgeEventKind::PullRequestMerged) => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForgeEndpointDef {
    pub provider: GitProviderKind,
    #[serde(default)]
    pub base_url: Option<String>,
    pub clone_url: String,
    pub repo: String,
    #[serde(default)]
    pub webhook_secret_env: Option<String>,
    #[serde(default)]
    pub token_env: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MirrorDef {
    pub id: String,
    pub provider: GitProviderKind,
    #[serde(default)]
    pub base_url: Option<String>,
    pub clone_url: String,
    pub repo: String,
    #[serde(default)]
    pub token_env: Option<String>,
    #[serde(default)]
    pub triggers: Vec<ReplicationTrigger>,
    #[serde(default)]
    pub branches: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub sync_releases: bool,
    #[serde(default = "default_divergence_policy")]
    pub on_diverged: DivergencePolicy,
    #[serde(default = "default_retry_max")]
    pub retry_max_attempts: u32,
}

const fn default_divergence_policy() -> DivergencePolicy {
    DivergencePolicy::BlockWithUserWait
}

const fn default_retry_max() -> u32 {
    5
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepoCodegraphDef {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub branch: Option<String>,
    /// Dépôt optionnel (D021, A7=b) : une indisponibilité distante génère un avertissement
    /// sans bloquer `last_success` ni incrémenter les erreurs fatales du job.
    #[serde(default)]
    pub optional: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepoDef {
    pub id: String,
    pub source: ForgeEndpointDef,
    #[serde(default)]
    pub mirrors: Vec<MirrorDef>,
    #[serde(default)]
    pub codegraph: RepoCodegraphDef,
}

#[derive(Debug, Clone, Deserialize)]
struct RawReposFile {
    version: u32,
    #[serde(default)]
    repositories: Vec<RepoDef>,
}

/// Catalogue validé des dépôts d'un projet (D005, D008, D011).
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct ReposSpec {
    pub repositories: Vec<RepoDef>,
}

impl ReposSpec {
    pub fn load_from_file(path: &Path) -> Result<Self, PackError> {
        let bytes = std::fs::read(path)?;
        let raw: RawReposFile =
            serde_saphyr::from_slice(&bytes).map_err(|source| PackError::Yaml {
                path: path.to_path_buf(),
                message: source.to_string(),
            })?;
        Self::from_raw(raw)
    }

    pub fn parse_str(content: &str, source_path: &Path) -> Result<Self, PackError> {
        let raw: RawReposFile =
            serde_saphyr::from_str(content).map_err(|source| PackError::Yaml {
                path: source_path.to_path_buf(),
                message: source.to_string(),
            })?;
        Self::from_raw(raw)
    }

    fn from_raw(raw: RawReposFile) -> Result<Self, PackError> {
        if raw.version != 1 {
            return Err(PackError::InvalidRepos(format!(
                "version de repos.yaml non supportée : {} (attendu : 1)",
                raw.version
            )));
        }
        let mut seen_repos = BTreeSet::new();
        for repo in &raw.repositories {
            if repo.id.trim().is_empty() {
                return Err(PackError::InvalidRepos(
                    "un dépôt possède un 'id' vide".to_string(),
                ));
            }
            if !seen_repos.insert(repo.id.as_str()) {
                return Err(PackError::InvalidRepos(format!(
                    "identifiant de dépôt dupliqué : '{}'",
                    repo.id
                )));
            }
            if repo.source.clone_url.trim().is_empty() || repo.source.repo.trim().is_empty() {
                return Err(PackError::InvalidRepos(format!(
                    "le dépôt '{}' doit définir source.clone_url et source.repo",
                    repo.id
                )));
            }
            let mut seen_mirrors = BTreeSet::new();
            for mirror in &repo.mirrors {
                if mirror.id.trim().is_empty() || !seen_mirrors.insert(mirror.id.as_str()) {
                    return Err(PackError::InvalidRepos(format!(
                        "miroir vide ou dupliqué '{}' sur le dépôt '{}'",
                        mirror.id, repo.id
                    )));
                }
                if mirror.clone_url.trim().is_empty() {
                    return Err(PackError::InvalidRepos(format!(
                        "le miroir '{}' du dépôt '{}' doit définir clone_url",
                        mirror.id, repo.id
                    )));
                }
            }
        }
        Ok(Self {
            repositories: raw.repositories,
        })
    }

    pub fn find_by_id(&self, repo_id: &str) -> Option<&RepoDef> {
        self.repositories.iter().find(|r| r.id == repo_id)
    }

    pub fn find_by_source_repo(
        &self,
        provider: GitProviderKind,
        full_name: &str,
    ) -> Option<&RepoDef> {
        self.repositories.iter().find(|r| {
            r.source.provider == provider
                && (r.source.repo.eq_ignore_ascii_case(full_name)
                    || r.id.eq_ignore_ascii_case(full_name))
        })
    }
}

/// Correspondance glob linéaire O(N*M) sans récursion ni backtracking exponentiel (D015).
/// Supporte un nombre arbitraire de jokers `*` (ex. `release/*/v*`, `**/target/**`).
pub fn matches_glob_pattern(pattern: &str, value: &str) -> bool {
    let p = pattern.as_bytes();
    let s = value.as_bytes();
    let (mut pi, mut si) = (0_usize, 0_usize);
    let mut star_pi: Option<usize> = None;
    let mut match_si: usize = 0;

    while si < s.len() {
        match p.get(pi).copied() {
            Some(b'*') => {
                star_pi = Some(pi);
                match_si = si;
                pi += 1;
            }
            Some(pc) if Some(pc) == s.get(si).copied() => {
                pi += 1;
                si += 1;
            }
            _ => {
                if let Some(sp) = star_pi {
                    pi = sp + 1;
                    match_si += 1;
                    si = match_si;
                } else {
                    return false;
                }
            }
        }
    }

    while p.get(pi).copied() == Some(b'*') {
        pi += 1;
    }
    pi == p.len()
}

impl MirrorDef {
    /// Vérifie si une référence Git (`refs/heads/main`, `refs/tags/v1.0.0`, etc.) est suivie.
    pub fn matches_ref(&self, ref_name: &str) -> bool {
        if let Some(branch) = ref_name.strip_prefix("refs/heads/") {
            return self.branches.is_empty()
                || self
                    .branches
                    .iter()
                    .any(|p| matches_glob_pattern(p, branch));
        }
        if let Some(tag) = ref_name.strip_prefix("refs/tags/") {
            return !self.tags.is_empty() && self.tags.iter().any(|p| matches_glob_pattern(p, tag));
        }
        self.branches
            .iter()
            .any(|p| matches_glob_pattern(p, ref_name))
            || self.tags.iter().any(|p| matches_glob_pattern(p, ref_name))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::forge::GitProviderKind;

    use super::{matches_glob_pattern, ReposSpec};

    #[test]
    fn parses_repos_yaml_and_matches_globs() {
        let yaml = r#"
version: 1
repositories:
  - id: core-api
    source:
      provider: forgejo
      base_url: "https://git.local"
      clone_url: "https://git.local/org/core-api.git"
      repo: "org/core-api"
      webhook_secret_env: "HOOK_SECRET"
    mirrors:
      - id: gh-backup
        provider: github
        clone_url: "https://github.com/org/core-api.git"
        repo: "org/core-api"
        triggers: [ci_green, release_published]
        branches: ["main", "release/*"]
        tags: ["v*"]
        sync_releases: true
"#;
        let spec = ReposSpec::parse_str(yaml, Path::new("repos.yaml")).expect("parse");
        let repo = spec
            .find_by_source_repo(GitProviderKind::Forgejo, "org/core-api")
            .expect("find");
        let mirror = repo.mirrors.first().expect("mirror");
        assert!(mirror.matches_ref("refs/heads/main"));
        assert!(mirror.matches_ref("refs/heads/release/1.2"));
        assert!(!mirror.matches_ref("refs/heads/feat/wip"));
        assert!(mirror.matches_ref("refs/tags/v0.1.0"));
        assert!(matches_glob_pattern("v*", "v1.0.0"));
    }
}
