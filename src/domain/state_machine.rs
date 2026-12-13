use crate::domain::TaskState;

/// Valide purement les transitions autorisées par la machine à états du Pilier 1.
/// Retourne le nouvel état `previous_state` à enregistrer si la transition est valide.
pub fn validate_transition(
    from: TaskState,
    previous_state: Option<TaskState>,
    to: TaskState,
) -> Option<Option<TaskState>> {
    if from == to {
        return None;
    }

    match (from, to) {
        // Cycle nominal et retours arrière contrôlés
        (TaskState::Triage, TaskState::Plan)
        | (TaskState::Plan, TaskState::Execution | TaskState::Triage)
        | (TaskState::Execution, TaskState::Verification | TaskState::Plan)
        | (TaskState::Verification, TaskState::Clos | TaskState::Execution) => Some(None),

        // Suspension ou mise en attente utilisateur depuis tout état actif
        (
            TaskState::Triage | TaskState::Plan | TaskState::Execution | TaskState::Verification,
            TaskState::Suspendue | TaskState::EnAttenteUtilisateur,
        ) => Some(Some(from)),

        // Reprise propre depuis Suspendue ou EnAttenteUtilisateur vers l'état mémorisé
        (TaskState::Suspendue | TaskState::EnAttenteUtilisateur, target)
            if target != TaskState::Annulee =>
        {
            if previous_state == Some(target) {
                Some(None)
            } else {
                None
            }
        }

        // Annulation / doublon autorisée depuis tout état non terminal (D021, A5=a)
        (
            TaskState::Triage
            | TaskState::Plan
            | TaskState::Execution
            | TaskState::Verification
            | TaskState::Suspendue
            | TaskState::EnAttenteUtilisateur,
            TaskState::Annulee,
        ) => Some(None),

        // Clos et Annulee sont terminaux ; tout autre saut direct est refusé
        _ => None,
    }
}

/// Indique si une transition doit évaluer les portes déclarées dans `protocols.yaml`.
pub fn requires_gate_check(from: TaskState, to: TaskState) -> bool {
    matches!(
        (from, to),
        (TaskState::Triage, TaskState::Plan)
            | (TaskState::Plan, TaskState::Execution)
            | (TaskState::Execution, TaskState::Verification)
            | (TaskState::Verification, TaskState::Clos)
    )
}

#[cfg(test)]
mod tests {
    use crate::domain::TaskState;

    use super::{requires_gate_check, validate_transition};

    #[test]
    fn validates_nominal_and_suspend_resume_paths() {
        assert_eq!(
            validate_transition(TaskState::Triage, None, TaskState::Plan),
            Some(None)
        );
        assert_eq!(
            validate_transition(TaskState::Plan, None, TaskState::Execution),
            Some(None)
        );
        assert_eq!(
            validate_transition(TaskState::Execution, None, TaskState::Verification),
            Some(None)
        );
        assert_eq!(
            validate_transition(TaskState::Verification, None, TaskState::Clos),
            Some(None)
        );
        // Saut direct interdit
        assert_eq!(
            validate_transition(TaskState::Triage, None, TaskState::Clos),
            None
        );
        // État terminal Clos
        assert_eq!(
            validate_transition(TaskState::Clos, None, TaskState::Execution),
            None
        );
        // Suspension + reprise exacte
        assert_eq!(
            validate_transition(TaskState::Execution, None, TaskState::Suspendue),
            Some(Some(TaskState::Execution))
        );
        assert_eq!(
            validate_transition(
                TaskState::Suspendue,
                Some(TaskState::Execution),
                TaskState::Execution
            ),
            Some(None)
        );
        assert_eq!(
            validate_transition(
                TaskState::Suspendue,
                Some(TaskState::Execution),
                TaskState::Clos
            ),
            None
        );

        assert!(requires_gate_check(
            TaskState::Verification,
            TaskState::Clos
        ));
        assert!(!requires_gate_check(
            TaskState::Verification,
            TaskState::Execution
        ));
    }
}
