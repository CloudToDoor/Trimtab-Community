-- Migration 0010 : Précision du graphe AST, ponts cross-repo persistés et liaison Tâches <-> Symboles (V1.20.0, D029 Lot 3)

-- 1. Niveau de confiance de résolution d'arête (`exact`, `same_file`, `imported`, `unique_name`, `ambiguous`, `unresolved`)
ALTER TABLE code_edges ADD COLUMN confidence TEXT NOT NULL DEFAULT 'unresolved';

CREATE INDEX IF NOT EXISTS idx_code_edges_confidence
    ON code_edges(project_id, repo_id, confidence);

-- 2. Ponts inter-dépôts persistés (traversés par graph_impact, graph_blast_radius et graph_bridges)
CREATE TABLE IF NOT EXISTS code_cross_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    src_symbol_id INTEGER NOT NULL REFERENCES code_symbols(id) ON DELETE CASCADE,
    dst_symbol_id INTEGER NOT NULL REFERENCES code_symbols(id) ON DELETE CASCADE,
    src_repo TEXT NOT NULL,
    dst_repo TEXT NOT NULL,
    kind TEXT NOT NULL,
    target_name TEXT NOT NULL,
    confidence TEXT NOT NULL DEFAULT 'cross_repo',
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (project_id, src_symbol_id, dst_symbol_id, kind)
);

CREATE INDEX IF NOT EXISTS idx_code_cross_edges_src
    ON code_cross_edges(project_id, src_symbol_id);
CREATE INDEX IF NOT EXISTS idx_code_cross_edges_dst
    ON code_cross_edges(project_id, dst_symbol_id);

-- 3. Liaison explicite Tâche / Preuve <-> Commit / Symbole (chaîne de preuves Niveau 7)
CREATE TABLE IF NOT EXISTS task_symbol_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    symbol_id INTEGER REFERENCES code_symbols(id) ON DELETE SET NULL,
    repo_id TEXT NOT NULL DEFAULT '',
    symbol_qname TEXT NOT NULL,
    commit_sha TEXT NOT NULL DEFAULT '',
    link_kind TEXT NOT NULL DEFAULT 'touched' CHECK (
        link_kind IN ('mentioned', 'touched', 'evidence', 'decision')
    ),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (project_id, task_id, symbol_qname, link_kind)
);

CREATE INDEX IF NOT EXISTS idx_task_symbol_links_project_task
    ON task_symbol_links(project_id, task_id);
CREATE INDEX IF NOT EXISTS idx_task_symbol_links_symbol
    ON task_symbol_links(project_id, symbol_id);
