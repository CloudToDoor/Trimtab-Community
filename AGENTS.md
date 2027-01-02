# Protocole d'exécution — Projet `trimtab` (gouverné par Trimtab)

Ce projet est gouverné par le moteur déterministe **Trimtab**. Ne duplique pas les règles métier ici : elles sont servies *Just-In-Time* par Trimtab.

## Canal d'accès (par ordre de priorité)

1. **Outils MCP du serveur `trimtab`** déjà connectés à ta session (canal prioritaire : `list_tasks`, `list_inbox`, `list_open_waits`, `create_task`, `claim_task`, `get_task_context`, `record_evidence`, `transition_task`, `open_wait`, `cancel_task`, `capture_inbox`, `vault_list`, `vault_read`, `memory_search` avec filtres Niveau 6, `graph_search`, `graph_semantic_search`, `graph_impact`, `graph_blast_radius`, `graph_semantic_drift`, `graph_bridges`, `knowledge_timeline`).
2. Repli API HTTP : `http://127.0.0.1:7420/v1/projects/trimtab/...` (ou l'instance distante configurée ; contrat : `/openapi.json`).
3. Repli CLI Windows (Docker) : `.\trimtab.cmd task context --project trimtab <TASK_ID> --json`.

## Rituel obligatoire — Tour 0 (AVANT toute lecture de code ou proposition)

1. Appelle en lecture seule : `list_tasks(project_id="trimtab")`, `list_inbox(project_id="trimtab")` et `list_open_waits(project_id="trimtab")`.
2. Vérifie l'état Git réel (`git status`, `git fetch origin`, branches/tags/PRs/releases) afin de ne jamais travailler sur une branche déjà fusionnée ni réutiliser un numéro de version déjà publié.
3. Récupère ou crée la tâche (`create_task`), puis revendique-la (`claim_task` avec un `session_id` stable pour toute la session, ou `takeover: true` + `takeover_reason` pour reprendre une session morte).
4. Charge `get_task_context(project_id="trimtab", task_id=...)` et respecte strictement `rules` et `gates_next`.

## Boucle de travail obligatoire

- Recharge `get_task_context` à **chaque changement d'étape** (`triage → plan → execution → verification → clos`).
- Enregistre des preuves **factuelles et vérifiées** (`record_evidence`) avant chaque `transition_task`.
- En cas de blocage nécessitant une décision, un secret ou une validation humaine, ouvre une attente bloquante (`open_wait`) — seul un humain peut la résoudre ou la refuser.
- Capture toute demande annexe dans l'Inbox (`capture_inbox`), utilise `push_urgent_task` en cas d'urgence réelle, et `cancel_task` pour clore proprement un doublon ou une carte obsolète sans preuve fictive.

## Spécificité dogfooding (`trimtab` développé sous `trimtab`)

- **Ne confonds jamais** le code source local que tu modifies (`v`) avec l'instance Trimtab qui te gouverne en MCP (potentiellement en `v-1`).
- L'instance MCP connectée fait foi pour les tâches, preuves, attentes et inbox, selon les outils exposés par sa version en ligne.
- Une modification de `packs/trimtab/` dans Git ne s'applique pas à l'instance tant qu'elle n'est pas rechargée ou redéployée ; relis les fichiers locaux pour le code en cours d'édition.
- **Contrôle obligatoire avant tout commit de livraison ou release (`docs_repo_synchronises` + `tests/docs_consistency.rs`)** : aligner `Cargo.toml`, `Cargo.lock`, `crates/trimtab-sync/Cargo.toml`, `README.md` (badges version + nombre d'outils MCP + capacités + recettes), `CHANGELOG.md`, `SECURITY.md`, `src/ui/index.html` (`?v=`), `src/api/openapi.rs`, `deploy/**` et le vault Obsidian (avec frontmatter YAML `status`/`updated`/`superseded_by`).
- **Étanchéité CloudToDoor & zéro duplication (`D026`/`D028`/`D029`)** : aucun code propriétaire `Trimtab-Enterprise`/`Trimtab-Bridge` dans ce dépôt public ; toute logique générique partagée vit dans `CloudToDoor/Trimtab-Library` (`Apache-2.0 OR MIT`).
- **Qualité retrieval (`D029`)** : préserver les seuils du banc `tests/retrieval_eval_bench.rs` (`Recall@5 >= 0.90`, `MRR >= 0.85`, `forbidden_hit_rate == 0.0`).
