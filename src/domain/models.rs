use serde::{Deserialize, Serialize};

use crate::domain::{
    CloseReason, EvidenceKind, EvidenceSource, EvidenceStatus, InboxStatus, RigourProfile,
    TaskState, WaitKind, WaitStatus,
};
use crate::pack::RuleLevel;
use crate::security::ActorRole;

/// Contexte d'acteur portant l'identité et le rôle (`human` vs `agent`, D010/D013).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActorContext {
    pub actor: String,
    pub role: ActorRole,
    pub session_id: Option<String>,
    /// Identifiant immuable OIDC (`sub`) lorsque la requête provient d'un JWT vérifié.
    pub subject: Option<String>,
    /// Vrai si `session_id` provient d'un claim JWT vérifié (`sid`) et ne peut pas être surchargé.
    pub session_locked: bool,
    /// Groupes vérifiés (OIDC uniquement ; vide en mode local, V1.8.1).
    pub groups: Vec<String>,
}

impl ActorContext {
    pub fn human(actor: impl Into<String>) -> Self {
        Self {
            actor: actor.into(),
            role: ActorRole::Human,
            session_id: None,
            subject: None,
            session_locked: false,
            groups: Vec::new(),
        }
    }

    pub fn agent(actor: impl Into<String>, session_id: impl Into<String>) -> Self {
        Self {
            actor: actor.into(),
            role: ActorRole::Agent,
            session_id: Some(session_id.into()),
            subject: None,
            session_locked: false,
            groups: Vec::new(),
        }
    }

    pub fn viewer(actor: impl Into<String>) -> Self {
        Self {
            actor: actor.into(),
            role: ActorRole::Viewer,
            session_id: None,
            subject: None,
            session_locked: false,
            groups: Vec::new(),
        }
    }

    pub fn system(actor: impl Into<String>) -> Self {
        Self {
            actor: actor.into(),
            role: ActorRole::System,
            session_id: None,
            subject: None,
            session_locked: false,
            groups: Vec::new(),
        }
    }

    /// Identifiant stable pour les contrôles d'autorisation (`sub` OIDC immuable si présent,
    /// sinon `actor`).
    pub fn principal_id(&self) -> &str {
        self.subject.as_deref().unwrap_or(&self.actor)
    }

    /// Applique un `session_id` fourni par l'appelant uniquement si la session n'est pas
    /// verrouillée par un claim JWT `sid` vérifié (anti-usurpation de session, D010).
    #[must_use]
    pub fn with_caller_session(mut self, candidate: Option<&str>) -> Self {
        if self.session_locked {
            return self;
        }
        if let Some(sid) = candidate.map(str::trim).filter(|s| !s.is_empty()) {
            self.session_id = Some(match self.subject.as_deref() {
                Some(sub) => {
                    let prefix = format!("{sub}:");
                    if sid.starts_with(&prefix) {
                        sid.to_string()
                    } else {
                        format!("{prefix}{sid}")
                    }
                }
                None => sid.to_string(),
            });
        }
        self
    }
}

/// Représentation persistée d'une tâche scopée par `project_id` (D011, D013).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Task {
    pub id: String,
    pub project_id: String,
    pub title: String,
    pub description: String,
    pub profile: RigourProfile,
    pub state: TaskState,
    pub previous_state: Option<TaskState>,
    pub parent_task_id: Option<String>,
    pub owner_session: Option<String>,
    pub version: i64,
    pub domains: Vec<String>,
    pub git_branch: Option<String>,
    pub base_commit: Option<String>,
    pub next_action: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub closed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<CloseReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_of: Option<String>,
}

/// Vue compacte d'une tâche pour `list_tasks` par défaut (sobriété tokens MCP/HTTP, D021).
/// Omet `description` (potentiellement volumineuse) et joint le nombre d'attentes ouvertes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskSummary {
    pub id: String,
    pub project_id: String,
    pub title: String,
    pub profile: RigourProfile,
    pub state: TaskState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_state: Option<TaskState>,
    pub owner_session: Option<String>,
    pub version: i64,
    pub domains: Vec<String>,
    pub next_action: Option<String>,
    pub updated_at: String,
    pub open_waits_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<CloseReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_of: Option<String>,
}

/// Niveau de détail demandé sur `list_tasks` (`summary` par défaut, `full` à la demande).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TaskDetailLevel {
    #[default]
    Summary,
    Full,
}

impl TaskDetailLevel {
    pub fn from_options(detail: Option<&str>, include_description: bool) -> Self {
        if include_description {
            return Self::Full;
        }
        match detail.map(str::trim) {
            Some(v) if v.eq_ignore_ascii_case("full") => Self::Full,
            _ => Self::Summary,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Summary => "summary",
            Self::Full => "full",
        }
    }
}

/// Preuve enregistrée pour une porte de protocole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskEvidence {
    pub id: i64,
    pub project_id: String,
    pub task_id: String,
    pub gate_id: String,
    pub kind: EvidenceKind,
    pub status: EvidenceStatus,
    pub summary: String,
    pub payload_json: String,
    pub source: EvidenceSource,
    pub verified_at: String,
}

/// Objet typé de la Boîte d'attentes utilisateur.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserWait {
    pub id: String,
    pub project_id: String,
    pub task_id: Option<String>,
    pub kind: WaitKind,
    pub blocking: bool,
    pub prompt: String,
    pub options_json: Option<String>,
    pub status: WaitStatus,
    pub resolved_by_actor: Option<String>,
    pub resolved_by_role: Option<ActorRole>,
    pub resolution_note: Option<String>,
    pub created_at: String,
    pub resolved_at: Option<String>,
}

/// Événement immuable du journal d'audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: i64,
    pub project_id: String,
    pub entity_type: String,
    pub entity_id: String,
    pub action: String,
    pub actor: String,
    pub actor_role: String,
    pub pack_sha256: Option<String>,
    pub details_json: String,
    pub created_at: String,
}

/// État d'évaluation d'une porte pour une transition donnée.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateCheck {
    pub gate_id: String,
    pub status: EvidenceStatus,
    pub required: bool,
}

/// Résultat d'évaluation des portes avant transition vers `target_state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitionReadiness {
    pub target_state: TaskState,
    pub ready: bool,
    pub blocking_wait_ids: Vec<String>,
    pub gates: Vec<GateCheck>,
}

// ---------------------------------------------------------------------------
// Commandes métier (structs compactes respectant clippy::too_many_arguments)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct CreateTaskCmd {
    pub project_id: String,
    pub title: String,
    pub description: String,
    pub profile: RigourProfile,
    pub domains: Vec<String>,
    pub parent_task_id: Option<String>,
    pub git_branch: Option<String>,
    pub base_commit: Option<String>,
    pub next_action: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ClaimTaskCmd {
    pub project_id: String,
    pub task_id: String,
    pub expected_version: i64,
    pub session_id: String,
    /// Reprise explicite d'une tâche détenue par une autre session morte (D021, A3=a).
    pub takeover: bool,
    pub takeover_reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ReleaseTaskCmd {
    pub project_id: String,
    pub task_id: String,
    pub expected_version: i64,
}

#[derive(Debug, Clone)]
pub struct CancelTaskCmd {
    pub project_id: String,
    pub task_id: String,
    pub expected_version: i64,
    pub close_reason: CloseReason,
    pub reason: String,
    pub duplicate_of: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RecordEvidenceCmd {
    pub project_id: String,
    pub task_id: String,
    pub gate_id: String,
    pub kind: EvidenceKind,
    pub status: EvidenceStatus,
    pub summary: String,
    pub payload_json: String,
    pub source: EvidenceSource,
}

#[derive(Debug, Clone)]
pub struct OpenWaitCmd {
    pub project_id: String,
    pub task_id: Option<String>,
    pub kind: WaitKind,
    pub blocking: bool,
    pub prompt: String,
    pub options_json: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ResolveWaitCmd {
    pub project_id: String,
    pub wait_id: String,
    pub resolution_note: String,
    pub satisfies_gate_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RejectWaitCmd {
    pub project_id: String,
    pub wait_id: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct TransitionTaskCmd {
    pub project_id: String,
    pub task_id: String,
    pub expected_version: i64,
    pub target_state: TaskState,
    pub next_action: Option<String>,
}

/// Élément capturé dans l'Inbox d'un projet (D011).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxItem {
    pub id: String,
    pub project_id: String,
    pub title: String,
    pub body: String,
    pub source: String,
    pub status: InboxStatus,
    pub promoted_task_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct AmendTaskCmd {
    pub project_id: String,
    pub task_id: String,
    pub expected_version: i64,
    pub title: Option<String>,
    pub description_append: Option<String>,
    pub domains: Option<Vec<String>>,
    pub git_branch: Option<String>,
    pub base_commit: Option<String>,
    pub next_action: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PushUrgentCmd {
    pub project_id: String,
    pub parent_task_id: String,
    pub parent_expected_version: i64,
    pub parent_git_branch: Option<String>,
    pub parent_base_commit: Option<String>,
    pub parent_next_action: Option<String>,
    pub urgent_title: String,
    pub urgent_description: String,
    pub urgent_profile: RigourProfile,
    pub urgent_domains: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CaptureInboxCmd {
    pub project_id: String,
    pub title: String,
    pub body: String,
    pub source: String,
}

#[derive(Debug, Clone)]
pub struct PromoteInboxCmd {
    pub project_id: String,
    pub item_id: String,
    pub profile: RigourProfile,
    pub domains: Vec<String>,
}

/// Résumé compact de la tâche inclus dans le paquet JSON *Just-In-Time*.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JitTaskSummary {
    pub id: String,
    pub title: String,
    pub profile: RigourProfile,
    pub state: TaskState,
    pub previous_state: Option<TaskState>,
    pub version: i64,
    pub owner_session: Option<String>,
    pub domains: Vec<String>,
    pub git_branch: Option<String>,
    pub base_commit: Option<String>,
    pub next_action: Option<String>,
    pub parent_task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<CloseReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_of: Option<String>,
}

/// Règle atomique compacte servie *Just-In-Time* (dense en tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JitRule {
    pub id: String,
    pub level: RuleLevel,
    pub instruction: String,
}

/// Paquet JSON *Just-In-Time* renvoyé à un agent (API / CLI / MCP).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskContextPacket {
    pub schema_version: u32,
    pub project_id: String,
    pub task: JitTaskSummary,
    pub blocking_waits: Vec<UserWait>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_wait_outcomes: Vec<UserWait>,
    pub gates_next: Option<TransitionReadiness>,
    pub rules: Vec<JitRule>,
    pub context_bundle: Option<serde_json::Value>,
    pub advisor: Option<serde_json::Value>,
}
