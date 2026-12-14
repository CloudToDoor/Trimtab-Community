-- Migration 0007 : cycle de vie étendu v1.10.0 (D021 — A4=a, A5=a, A6=a).
-- 1. `tasks` :
--    - `profile` extensible déclaratif (validé contre `protocols.yaml` du pack, plus de liste figée en SQLite) ;
--    - nouvel état terminal `annulee` ;
--    - colonnes `close_reason` (`completed | cancelled | duplicate | obsolete`) et `duplicate_of`.
-- 2. `user_waits` :
--    - nouveau statut `rejected` ;
--    - contrainte D010 étendue : ni `resolved` ni `rejected` sur une attente bloquante sans rôle `human`.
-- Exécutée par `run_migrations` avec `PRAGMA foreign_keys = OFF` autour de la transaction, puis
-- vérifiée par `PRAGMA foreign_key_check`.

CREATE TABLE tasks_new (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    profile TEXT NOT NULL CHECK (length(trim(profile)) > 0),
    state TEXT NOT NULL CHECK (
        state IN (
            'triage',
            'plan',
            'execution',
            'verification',
            'clos',
            'annulee',
            'suspendue',
            'en_attente_utilisateur'
        )
    ),
    previous_state TEXT CHECK (
        previous_state IS NULL OR previous_state IN (
            'triage',
            'plan',
            'execution',
            'verification',
            'suspendue',
            'en_attente_utilisateur'
        )
    ),
    parent_task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    owner_session TEXT,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    domains_json TEXT NOT NULL DEFAULT '[]',
    git_branch TEXT,
    base_commit TEXT,
    next_action TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    closed_at TEXT,
    close_reason TEXT CHECK (
        close_reason IS NULL OR close_reason IN ('completed', 'cancelled', 'duplicate', 'obsolete')
    ),
    duplicate_of TEXT REFERENCES tasks(id) ON DELETE SET NULL
);

INSERT INTO tasks_new (
    id, project_id, title, description, profile, state, previous_state,
    parent_task_id, owner_session, version, domains_json, git_branch,
    base_commit, next_action, created_at, updated_at, closed_at,
    close_reason, duplicate_of
)
SELECT
    id, project_id, title, description, profile, state, previous_state,
    parent_task_id, owner_session, version, domains_json, git_branch,
    base_commit, next_action, created_at, updated_at, closed_at,
    CASE WHEN state = 'clos' THEN 'completed' ELSE NULL END,
    NULL
FROM tasks;

DROP TABLE tasks;
ALTER TABLE tasks_new RENAME TO tasks;

CREATE INDEX IF NOT EXISTS idx_tasks_project_state ON tasks(project_id, state);
CREATE INDEX IF NOT EXISTS idx_tasks_project_owner ON tasks(project_id, owner_session);
CREATE INDEX IF NOT EXISTS idx_tasks_parent ON tasks(parent_task_id);
CREATE INDEX IF NOT EXISTS idx_tasks_duplicate_of ON tasks(duplicate_of);

CREATE TABLE user_waits_new (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    task_id TEXT REFERENCES tasks(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('validation', 'secret', 'revue_visuelle', 'choix')),
    blocking INTEGER NOT NULL DEFAULT 1 CHECK (blocking IN (0, 1)),
    prompt TEXT NOT NULL,
    options_json TEXT,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved', 'rejected', 'cancelled')),
    resolved_by_actor TEXT,
    resolved_by_role TEXT CHECK (
        resolved_by_role IS NULL OR resolved_by_role IN ('human', 'agent', 'system')
    ),
    resolution_note TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    resolved_at TEXT,
    CHECK (status NOT IN ('resolved', 'rejected') OR blocking = 0 OR resolved_by_role = 'human')
);

INSERT INTO user_waits_new (
    id, project_id, task_id, kind, blocking, prompt, options_json,
    status, resolved_by_actor, resolved_by_role, resolution_note,
    created_at, resolved_at
)
SELECT
    id, project_id, task_id, kind, blocking, prompt, options_json,
    status, resolved_by_actor, resolved_by_role, resolution_note,
    created_at, resolved_at
FROM user_waits;

DROP TABLE user_waits;
ALTER TABLE user_waits_new RENAME TO user_waits;

CREATE INDEX IF NOT EXISTS idx_user_waits_project_task_status
    ON user_waits(project_id, task_id, status, blocking);
