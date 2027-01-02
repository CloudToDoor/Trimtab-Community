---
type: gouvernance
status: active
updated: "2027-01-02"
projet: "{{PROJECT_NAME}}"
project_id: "{{PROJECT_ID}}"
---
# Gouvernance, Protocole & Sécurité — {{PROJECT_NAME}}

## Step 0.1 — Protocole à portes (`pack/protocols.yaml`)

Trimtab fait avancer chaque tâche dans un cycle déterministe :
`triage → plan → execution → verification → clos` (avec états d'interruption `suspendue`, `en_attente_utilisateur` et état terminal `annulee`).

Cinq profils de rigueur sont proposés par défaut (extensibles en YAML) :
- **`doc`** : documentation seule (aucune porte de tests de code requise).
- **`pilotage`** : coordination et arbitrages sans livrable de code.
- **`leger`** : petite retouche ou correctif ciblé (tests unitaires avant clôture).
- **`standard`** : évolution courante (plan validé, tests + lint zéro warning, CI verte).
- **`critique`** : changement sensible ou sécurité (validation humaine bloquante obligatoire sur le plan et avant clôture).

## Step 0.2 — Règles de sécurité & qualité (`pack/rules.yaml`)

Les règles actives sont injectées *Just-In-Time* aux agents selon l'étape et le domaine :
- **`R-SEC-01`** : aucun secret, jeton ou mot de passe dans Git ou dans ce vault (référencer uniquement des variables d'environnement avec priorité `<VAR>_FILE` et principe de moindre privilège `viewer`).
- **`R-DESTR-01`** : ouvrir une `user_wait` bloquante (`kind: validation`) avant toute suppression, migration destructrice ou publication de release.
- **`R-QUAL-01`** : preuves de tests réussis et de build/linter sans avertissement avant toute demande de vérification.
- **`R-CONTEXT-01`** : consulter les outils de contexte structuré (`memory_search` filtré, `graph_blast_radius`, `graph_semantic_drift`, `knowledge_timeline`) avant une modification transversale et maintenir le frontmatter YAML (`status`, `updated`, `superseded_by`) sur les décisions.
- **`R-GIT-01`** : commits atomiques vérifiés sur branche dédiée, zéro force-push destructif sans validation humaine.

> [!tip] Édition guidée
> Vous pouvez modifier ces portes et règles graphiquement dans l'UI Web Trimtab (onglet **Projets & Setup**).
