use thiserror::Error;

use crate::domain::{TaskState, WaitStatus};
use crate::security::ActorRole;
use crate::storage::StorageError;

/// Erreurs métier explicites du noyau protocole (Pilier 1).
#[derive(Debug, Error)]
pub enum DomainError {
    #[error("projet introuvable : '{0}'")]
    ProjectNotFound(String),

    #[error("aucun protocole déclaratif configuré pour le projet '{0}'")]
    ProtocolNotConfigured(String),

    #[error("tâche '{task_id}' introuvable dans le projet '{project_id}'")]
    TaskNotFound { project_id: String, task_id: String },

    #[error("attente utilisateur '{wait_id}' introuvable dans le projet '{project_id}'")]
    WaitNotFound { project_id: String, wait_id: String },

    #[error("élément Inbox '{item_id}' introuvable dans le projet '{project_id}'")]
    InboxItemNotFound { project_id: String, item_id: String },

    #[error("élément Inbox '{item_id}' déjà traité (statut : {status})")]
    InboxItemAlreadyHandled { item_id: String, status: String },

    #[error("transition interdite : {from:?} -> {to:?}")]
    InvalidTransition { from: TaskState, to: TaskState },

    #[error("portes obligatoires non validées pour passer à {to:?} : {missing:?}")]
    MissingGates { to: TaskState, missing: Vec<String> },

    #[error(
        "clôture ou reprise refusée pour '{task_id}' : attentes bloquantes ouvertes {wait_ids:?}"
    )]
    BlockingWaitsOpen {
        task_id: String,
        wait_ids: Vec<String>,
    },

    #[error("conflit de verrou optimiste sur '{task_id}' (attendu v{expected_version}, actuel v{actual_version})")]
    OptimisticLockConflict {
        task_id: String,
        expected_version: i64,
        actual_version: i64,
    },

    #[error(
        "tâche '{task_id}' détenue par une autre session ('{current_owner}', reçu : {})",
        caller_session.as_deref().unwrap_or("<aucune>")
    )]
    TaskOwnedByAnotherSession {
        task_id: String,
        current_owner: String,
        caller_session: Option<String>,
    },

    #[error("action '{action}' interdite pour le rôle {role:?} (D010)")]
    ForbiddenRole {
        action: &'static str,
        role: ActorRole,
    },

    #[error("attente '{wait_id}' déjà fermée (statut : {status:?})")]
    WaitAlreadyClosed { wait_id: String, status: WaitStatus },

    #[error(
        "porte inconnue dans le protocole du projet : '{gate_id}' (portes valides : {valid_gates})"
    )]
    GateNotDefined {
        gate_id: String,
        valid_gates: String,
    },

    #[error("donnée d'entrée invalide : {0}")]
    InvalidInput(String),

    #[error("erreur de persistance : {0}")]
    Storage(#[from] StorageError),
}
