-- Migration 0008 : cache dérivé SQLite WAL pour les vaults Obsidian Git natifs (V1.12.0, D012/D015)
-- Permet à Trimtab de tirer un vault Git dans un EphemeralWorkspace (détruit immédiatement au Drop)
-- tout en servant vault_list / vault_read en < 1 ms sans sidecar git-sync ni bind-mount.

CREATE TABLE IF NOT EXISTS vault_sync_state (
    project_id TEXT NOT NULL,
    vault_id TEXT NOT NULL,
    git_url TEXT NOT NULL,
    branch TEXT NOT NULL DEFAULT '',
    commit_sha TEXT NOT NULL DEFAULT '',
    notes_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    synced_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (project_id, vault_id),
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS vault_notes_cache (
    project_id TEXT NOT NULL,
    vault_id TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    content_sha256 TEXT NOT NULL DEFAULT '',
    commit_sha TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (project_id, vault_id, rel_path),
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_vault_notes_cache_lookup
    ON vault_notes_cache(project_id, vault_id, rel_path);
