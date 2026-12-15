pub mod adapters;
pub mod adapters_ext;
pub mod replicator;
pub mod transport;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use adapters::{adapter_for, compute_hmac_sha256_hex, ForgeAdapter, NormalizedForgeEvent};
pub use replicator::{
    spawn_replication_worker, ForgeEngine, JobProcessReport, WebhookIngestReport,
};
pub use transport::{
    allow_file_git_urls, apply_git_http_auth, git_http_basic_auth_header, git_ls_remote_head_async,
    git_shallow_clone_into_async, sanitize_git_stderr, validate_git_clone_url,
    validate_git_ref_name,
};

static EPHEMERAL_SEQ: AtomicU64 = AtomicU64::new(1);

/// Providers Git supportés par la couche `ForgeAdapter` et le transport universel (D008).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitProviderKind {
    Forgejo,
    Gitea,
    Codeberg,
    Gitlab,
    Github,
    Bitbucket,
    AzureDevops,
    Gogs,
    GenericGit,
}

impl GitProviderKind {
    /// Providers livrés en priorité au Lot 4a avant extension (D014).
    pub const fn is_priority_v1(self) -> bool {
        matches!(self, Self::Forgejo | Self::Github | Self::GenericGit)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Forgejo => "forgejo",
            Self::Gitea => "gitea",
            Self::Codeberg => "codeberg",
            Self::Gitlab => "gitlab",
            Self::Github => "github",
            Self::Bitbucket => "bitbucket",
            Self::AzureDevops => "azure_devops",
            Self::Gogs => "gogs",
            Self::GenericGit => "generic_git",
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "forgejo" => Some(Self::Forgejo),
            "gitea" => Some(Self::Gitea),
            "codeberg" => Some(Self::Codeberg),
            "gitlab" => Some(Self::Gitlab),
            "github" => Some(Self::Github),
            "bitbucket" => Some(Self::Bitbucket),
            "azure_devops" => Some(Self::AzureDevops),
            "gogs" => Some(Self::Gogs),
            "generic_git" | "generic" => Some(Self::GenericGit),
            _ => None,
        }
    }
}

/// Événements Git normalisés (indépendants de la forge source, D005 & D008).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalForgeEventKind {
    Push,
    PipelineFinished,
    TagCreated,
    ReleasePublished,
    PullRequestMerged,
}

impl CanonicalForgeEventKind {
    pub const fn job_trigger_str(self) -> &'static str {
        match self {
            Self::Push => "push",
            Self::PipelineFinished => "ci_success",
            Self::TagCreated => "tag",
            Self::ReleasePublished => "release",
            Self::PullRequestMerged => "pr_merged",
        }
    }
}

/// Comportement imposé en cas de divergence détectée sur un miroir distant (D013).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DivergencePolicy {
    /// Aucun force-push automatique : blocage de la synchro et ouverture d'une `user_wait` bloquante.
    BlockWithUserWait,
}

#[derive(Debug, Error)]
pub enum EphemeralWorkspaceError {
    #[error("impossible de créer l'espace temporaire Git dans {path} : {source}")]
    CreateDir {
        path: PathBuf,
        source: std::io::Error,
    },
}

#[derive(Debug, Error)]
pub enum ForgeError {
    #[error("projet introuvable : '{0}'")]
    ProjectNotFound(String),
    #[error("dépôt '{repo}' non déclaré dans le projet '{project_id}'")]
    RepoNotFound { project_id: String, repo: String },
    #[error("provider Git '{0:?}' non encore activé dans cette vague (priorité V1 : Forgejo, GitHub, Generic Git — D014)")]
    UnsupportedProvider(GitProviderKind),
    #[error("signature ou secret webhook invalide")]
    InvalidWebhookSignature,
    #[error("payload webhook invalide : {0}")]
    InvalidPayload(String),
    #[error("événement webhook ignoré : {0}")]
    IgnoredEvent(String),
    #[error("erreur de secret : {0}")]
    Secret(#[from] crate::security::SecretError),
    #[error("erreur d'espace temporaire : {0}")]
    Workspace(#[from] EphemeralWorkspaceError),
    #[error("erreur SQLite : {0}")]
    Storage(#[from] crate::storage::StorageError),
    #[error("erreur domaine protocole : {0}")]
    Domain(#[from] crate::domain::DomainError),
    #[error("erreur d'entrée/sortie : {0}")]
    Io(#[from] std::io::Error),
    #[error("erreur HTTP forge : {0}")]
    Http(#[from] reqwest::Error),
}

/// État courant de synchronisation d'un dépôt (table `repo_sync_state`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoSyncState {
    pub project_id: String,
    pub repo_id: String,
    pub local_provider: String,
    pub mirror_target: String,
    pub last_local_ref: Option<String>,
    pub last_local_sha: Option<String>,
    pub last_local_release: Option<String>,
    pub last_ci_status: Option<String>,
    pub last_synced_sha: Option<String>,
    pub last_synced_release: Option<String>,
    pub sync_status: String,
    pub blocking_wait_id: Option<String>,
    pub retry_count: i64,
    pub last_error: Option<String>,
    pub updated_at: String,
}

/// Job de réplication événementielle en file SQLite (`replication_jobs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicationJob {
    pub id: i64,
    pub project_id: String,
    pub repo_id: String,
    pub mirror_id: String,
    pub trigger_event: String,
    pub ref_name: String,
    pub commit_sha: String,
    pub dedupe_key: String,
    pub status: String,
    pub attempts: i64,
    pub next_retry_at: Option<String>,
    pub last_error: Option<String>,
    pub created_at: String,
    pub finished_at: Option<String>,
}

/// Espace de travail Git éphémère (`fetch -> travail -> clean`, D012).
/// Le répertoire est garanti supprimé au `Drop`, y compris en cas d'erreur ou de panic.
#[derive(Debug)]
pub struct EphemeralWorkspace {
    path: PathBuf,
}

impl EphemeralWorkspace {
    pub fn create(
        base_dir: &Path,
        project_id: &str,
        repo_id: &str,
    ) -> Result<Self, EphemeralWorkspaceError> {
        std::fs::create_dir_all(base_dir).map_err(|source| EphemeralWorkspaceError::CreateDir {
            path: base_dir.to_path_buf(),
            source,
        })?;

        let seq = EPHEMERAL_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let safe_project = sanitize_segment(project_id);
        let safe_repo = sanitize_segment(repo_id);
        let path = base_dir.join(format!("{safe_project}_{safe_repo}_{pid}_{seq}"));

        std::fs::create_dir_all(&path).map_err(|source| EphemeralWorkspaceError::CreateDir {
            path: path.clone(),
            source,
        })?;

        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralWorkspace {
    fn drop(&mut self) {
        if std::fs::remove_dir_all(&self.path).is_err() {
            // Sous Windows, `git clone` pose parfois l'attribut lecture seule sur `.git/objects/pack/*`.
            clear_readonly_recursive(&self.path);
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

fn clear_readonly_recursive(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&p) {
            if meta.is_symlink() {
                continue;
            }
            if meta.is_dir() {
                clear_readonly_recursive(&p);
            }
            let perms = meta.permissions();
            if perms.readonly() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mut updated = perms;
                    updated.set_mode(updated.mode() | 0o200);
                    let _ = std::fs::set_permissions(&p, updated);
                }
                #[cfg(not(unix))]
                {
                    let mut updated = perms;
                    #[allow(clippy::permissions_set_readonly_false)]
                    updated.set_readonly(false);
                    let _ = std::fs::set_permissions(&p, updated);
                }
            }
        }
    }
}

fn sanitize_segment(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::{CanonicalForgeEventKind, EphemeralWorkspace, GitProviderKind};

    #[test]
    fn forge_enums_roundtrip_and_priority() {
        let p: GitProviderKind = serde_json::from_str("\"azure_devops\"").expect("de");
        assert_eq!(p, GitProviderKind::AzureDevops);
        assert!(!p.is_priority_v1());
        assert!(GitProviderKind::Forgejo.is_priority_v1());
        assert!(GitProviderKind::Github.is_priority_v1());
        assert!(GitProviderKind::GenericGit.is_priority_v1());

        let e: CanonicalForgeEventKind = serde_json::from_str("\"release_published\"").expect("de");
        assert_eq!(e, CanonicalForgeEventKind::ReleasePublished);
    }

    #[test]
    fn ephemeral_workspace_cleans_up_on_drop() {
        let base = tempdir().expect("tempdir");
        let created_path;
        {
            let ws = EphemeralWorkspace::create(base.path(), "proj-a", "repo/1").expect("create");
            created_path = ws.path().to_path_buf();
            std::fs::write(created_path.join("marker.txt"), "ok").expect("write");
            assert!(created_path.exists());
        }
        assert!(
            !created_path.exists(),
            "l'espace éphémère doit être nettoyé au Drop (D012)"
        );
    }
}
