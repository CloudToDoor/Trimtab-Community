pub mod engine;
pub mod errors;
pub mod interruptions;
pub mod models;
pub mod state_machine;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub use engine::ProtocolEngine;
pub use errors::DomainError;
pub use models::{
    ActorContext, AmendTaskCmd, AuditEvent, CancelTaskCmd, CaptureInboxCmd, ClaimTaskCmd,
    CreateTaskCmd, GateCheck, InboxItem, JitRule, JitTaskSummary, OpenWaitCmd, PromoteInboxCmd,
    PushUrgentCmd, RecordEvidenceCmd, RejectWaitCmd, ReleaseTaskCmd, ResolveWaitCmd, Task,
    TaskContextPacket, TaskDetailLevel, TaskEvidence, TaskSummary, TransitionReadiness,
    TransitionTaskCmd, UserWait,
};

/// États du cycle de vie déterministe (Pilier 1, étendu D021 avec `annulee`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Triage,
    Plan,
    Execution,
    Verification,
    Clos,
    Annulee,
    Suspendue,
    EnAttenteUtilisateur,
}

impl TaskState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Triage => "triage",
            Self::Plan => "plan",
            Self::Execution => "execution",
            Self::Verification => "verification",
            Self::Clos => "clos",
            Self::Annulee => "annulee",
            Self::Suspendue => "suspendue",
            Self::EnAttenteUtilisateur => "en_attente_utilisateur",
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value.trim() {
            "triage" => Some(Self::Triage),
            "plan" => Some(Self::Plan),
            "execution" => Some(Self::Execution),
            "verification" => Some(Self::Verification),
            "clos" => Some(Self::Clos),
            "annulee" => Some(Self::Annulee),
            "suspendue" => Some(Self::Suspendue),
            "en_attente_utilisateur" => Some(Self::EnAttenteUtilisateur),
            _ => None,
        }
    }

    pub const fn is_active(self) -> bool {
        matches!(
            self,
            Self::Triage | Self::Plan | Self::Execution | Self::Verification
        )
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Clos | Self::Annulee)
    }
}

/// Motif normalisé de clôture ou d'annulation d'une tâche (D021, A5=a).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseReason {
    Completed,
    Cancelled,
    Duplicate,
    Obsolete,
}

impl CloseReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::Duplicate => "duplicate",
            Self::Obsolete => "obsolete",
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "completed" => Some(Self::Completed),
            "cancelled" | "annulee" => Some(Self::Cancelled),
            "duplicate" | "doublon" => Some(Self::Duplicate),
            "obsolete" => Some(Self::Obsolete),
            _ => None,
        }
    }
}

/// Profils de rigueur du protocole (Pilier 1, extensibles via `protocols.yaml`, D021 A6=a).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RigourProfile {
    Leger,
    Standard,
    Critique,
    Doc,
    Pilotage,
    Custom(String),
}

impl RigourProfile {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Leger => "leger",
            Self::Standard => "standard",
            Self::Critique => "critique",
            Self::Doc => "doc",
            Self::Pilotage => "pilotage",
            Self::Custom(slug) => slug.as_str(),
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return None;
        }
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "leger" => Some(Self::Leger),
            "standard" => Some(Self::Standard),
            "critique" => Some(Self::Critique),
            "doc" => Some(Self::Doc),
            "pilotage" => Some(Self::Pilotage),
            _ => Some(Self::Custom(lower)),
        }
    }

    /// Vrai pour les profils intégrés de Trimtab (acceptés même sur un ancien `protocols.yaml`).
    pub fn is_builtin(&self) -> bool {
        !matches!(self, Self::Custom(_))
    }
}

impl Serialize for RigourProfile {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for RigourProfile {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_str_slug(&raw).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "profil de rigueur invalide : '{raw}' (utilisez [a-z0-9_-])"
            ))
        })
    }
}

/// Types d'attente utilisateur bloquante ou informative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitKind {
    Validation,
    Secret,
    RevueVisuelle,
    Choix,
}

impl WaitKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Validation => "validation",
            Self::Secret => "secret",
            Self::RevueVisuelle => "revue_visuelle",
            Self::Choix => "choix",
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value {
            "validation" => Some(Self::Validation),
            "secret" => Some(Self::Secret),
            "revue_visuelle" => Some(Self::RevueVisuelle),
            "choix" => Some(Self::Choix),
            _ => None,
        }
    }
}

/// Statut d'une attente utilisateur (étendu D021 avec `rejected`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitStatus {
    Open,
    Resolved,
    Rejected,
    Cancelled,
}

impl WaitStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Resolved => "resolved",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "open" => Some(Self::Open),
            "resolved" => Some(Self::Resolved),
            "rejected" | "refused" => Some(Self::Rejected),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// Nature d'une preuve de porte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    Test,
    Ci,
    Diff,
    Probe,
    Manual,
}

impl EvidenceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Test => "test",
            Self::Ci => "ci",
            Self::Diff => "diff",
            Self::Probe => "probe",
            Self::Manual => "manual",
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value {
            "test" => Some(Self::Test),
            "ci" => Some(Self::Ci),
            "diff" => Some(Self::Diff),
            "probe" => Some(Self::Probe),
            "manual" => Some(Self::Manual),
            _ => None,
        }
    }
}

/// Statut d'une preuve enregistrée.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStatus {
    Passed,
    Failed,
    Pending,
}

impl EvidenceStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Pending => "pending",
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value {
            "passed" => Some(Self::Passed),
            "failed" => Some(Self::Failed),
            "pending" => Some(Self::Pending),
            _ => None,
        }
    }
}

/// Origine technique d'une preuve enregistrée.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSource {
    Cli,
    Webhook,
    Probe,
    #[serde(alias = "ui")]
    Api,
    Mcp,
}

impl EvidenceSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Webhook => "webhook",
            Self::Probe => "probe",
            Self::Api => "api",
            Self::Mcp => "mcp",
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value {
            "cli" => Some(Self::Cli),
            "webhook" => Some(Self::Webhook),
            "probe" => Some(Self::Probe),
            "api" => Some(Self::Api),
            "mcp" => Some(Self::Mcp),
            _ => None,
        }
    }
}

/// Statut d'un élément de l'Inbox (capture rapide sans dérive).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxStatus {
    New,
    Triaged,
    Promoted,
    Dismissed,
}

impl InboxStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Triaged => "triaged",
            Self::Promoted => "promoted",
            Self::Dismissed => "dismissed",
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value {
            "new" => Some(Self::New),
            "triaged" => Some(Self::Triaged),
            "promoted" => Some(Self::Promoted),
            "dismissed" => Some(Self::Dismissed),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{RigourProfile, TaskState, WaitKind};

    #[test]
    fn serializes_canonical_snake_case() {
        assert_eq!(
            serde_json::to_string(&TaskState::EnAttenteUtilisateur).expect("ser"),
            "\"en_attente_utilisateur\""
        );
        assert_eq!(
            serde_json::to_string(&RigourProfile::Critique).expect("ser"),
            "\"critique\""
        );
        assert_eq!(
            serde_json::to_string(&WaitKind::RevueVisuelle).expect("ser"),
            "\"revue_visuelle\""
        );
    }
}
