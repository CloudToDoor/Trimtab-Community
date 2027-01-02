-- Migration 0009 : Recherche hybride FTS5/BM25 + RRF & chunks Vault sans perte (V1.19.0, D029)
-- Tables structurées + index FTS5 (unicode61 + tokenchars '-_' pour préserver P-017, D027, snake_case).

-- ---------------------------------------------------------------------------
-- 1. Chunks Markdown des vaults Obsidian (locaux et Git) avec citations & autorité
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS vault_chunks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    vault_id TEXT NOT NULL,
    vault_role TEXT NOT NULL DEFAULT 'docs',
    rel_path TEXT NOT NULL,
    heading TEXT NOT NULL DEFAULT '',
    section_path TEXT NOT NULL DEFAULT '',
    chunk_idx INTEGER NOT NULL DEFAULT 0,
    start_line INTEGER NOT NULL DEFAULT 1,
    end_line INTEGER NOT NULL DEFAULT 1,
    commit_sha TEXT NOT NULL DEFAULT '',
    doc_type TEXT NOT NULL DEFAULT '',
    doc_status TEXT NOT NULL DEFAULT 'active',
    updated_at TEXT NOT NULL DEFAULT '',
    superseded_by TEXT,
    authority_weight REAL NOT NULL DEFAULT 1.0,
    body TEXT NOT NULL,
    tokens TEXT NOT NULL DEFAULT '',
    UNIQUE (project_id, vault_id, rel_path, chunk_idx)
);

CREATE INDEX IF NOT EXISTS idx_vault_chunks_project_vault_path
    ON vault_chunks(project_id, vault_id, rel_path);
CREATE INDEX IF NOT EXISTS idx_vault_chunks_project_status_type
    ON vault_chunks(project_id, doc_status, doc_type);

CREATE VIRTUAL TABLE IF NOT EXISTS vault_chunks_fts USING fts5(
    rel_path,
    heading,
    section_path,
    body,
    tokens,
    content='vault_chunks',
    content_rowid='id',
    tokenize='unicode61 remove_diacritics 2 tokenchars ''-_'''
);

CREATE TRIGGER IF NOT EXISTS trg_vault_chunks_ai AFTER INSERT ON vault_chunks BEGIN
    INSERT INTO vault_chunks_fts(rowid, rel_path, heading, section_path, body, tokens)
    VALUES (new.id, new.rel_path, new.heading, new.section_path, new.body, new.tokens);
END;

CREATE TRIGGER IF NOT EXISTS trg_vault_chunks_ad AFTER DELETE ON vault_chunks BEGIN
    INSERT INTO vault_chunks_fts(vault_chunks_fts, rowid, rel_path, heading, section_path, body, tokens)
    VALUES ('delete', old.id, old.rel_path, old.heading, old.section_path, old.body, old.tokens);
END;

CREATE TRIGGER IF NOT EXISTS trg_vault_chunks_au AFTER UPDATE ON vault_chunks BEGIN
    INSERT INTO vault_chunks_fts(vault_chunks_fts, rowid, rel_path, heading, section_path, body, tokens)
    VALUES ('delete', old.id, old.rel_path, old.heading, old.section_path, old.body, old.tokens);
    INSERT INTO vault_chunks_fts(rowid, rel_path, heading, section_path, body, tokens)
    VALUES (new.id, new.rel_path, new.heading, new.section_path, new.body, new.tokens);
END;

-- ---------------------------------------------------------------------------
-- 2. Index FTS5/BM25 sur les symboles du graphe AST (`code_symbols` + `code_files.path`)
-- ---------------------------------------------------------------------------

CREATE VIRTUAL TABLE IF NOT EXISTS code_symbols_fts USING fts5(
    name,
    qualified_name,
    signature,
    doc_comment,
    file_path,
    tokens,
    tokenize='unicode61 remove_diacritics 2 tokenchars ''-_'''
);

-- Nettoyage automatique lors d'une suppression de symbole (y compris ON DELETE CASCADE depuis code_files).
CREATE TRIGGER IF NOT EXISTS trg_code_symbols_ad AFTER DELETE ON code_symbols BEGIN
    DELETE FROM code_symbols_fts WHERE rowid = old.id;
END;

-- Backfill idempotent pour les bases existantes contenant déjà des symboles AST.
INSERT INTO code_symbols_fts(rowid, name, qualified_name, signature, doc_comment, file_path, tokens)
SELECT s.id,
       s.name,
       s.qualified_name,
       s.signature,
       COALESCE(s.doc_comment, ''),
       f.path,
       s.name || ' ' || s.qualified_name || ' ' || f.path
FROM code_symbols s
JOIN code_files f ON f.id = s.file_id
WHERE NOT EXISTS (SELECT 1 FROM code_symbols_fts fts WHERE fts.rowid = s.id);
