-- V1.9.0 : suivi et administration de la réindexation du graphe de code.
-- Historique borné des jobs (début, fin, résultat, déclencheur) et réglages par projet.

CREATE TABLE IF NOT EXISTS reindex_jobs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    scope TEXT NOT NULL CHECK (scope IN ('all', 'repo')),
    repo_ids_json TEXT NOT NULL DEFAULT '[]',
    trigger TEXT NOT NULL CHECK (trigger IN ('human', 'agent', 'schedule', 'model_change')),
    actor TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'paused', 'succeeded', 'partial', 'failed', 'cancelled', 'interrupted')),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    started_at TEXT,
    finished_at TEXT,
    duration_ms INTEGER,
    files_done INTEGER NOT NULL DEFAULT 0,
    files_total INTEGER NOT NULL DEFAULT 0,
    errors_count INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_reindex_jobs_project_created
    ON reindex_jobs(project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_reindex_jobs_status
    ON reindex_jobs(status);

CREATE TABLE IF NOT EXISTS reindex_settings (
    project_id TEXT PRIMARY KEY,
    settings_json TEXT NOT NULL,
    state_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_by TEXT
);
