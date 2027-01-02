-- Migration 0011 : clôture et archivage administrateur des rapports automatiques R-XXXX (V1.20.1)
-- Étend le domaine de `status` avec `resolved` et `archived`, et ajoute la traçabilité
-- `resolved_by`, `resolved_at` et `resolution_note` sans perte des rapports existants.

CREATE TABLE trimtab_reports_new (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('bug', 'security')),
    status TEXT NOT NULL CHECK (status IN ('verified', 'rejected', 'duplicate', 'published', 'resolved', 'archived')),
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    component TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    trimtab_version TEXT NOT NULL,
    edition TEXT NOT NULL,
    body_markdown TEXT NOT NULL,
    redactions INTEGER NOT NULL DEFAULT 0,
    audit_json TEXT NOT NULL DEFAULT '{}',
    project_id TEXT,
    task_id TEXT,
    duplicate_of TEXT,
    created_by TEXT NOT NULL,
    created_by_role TEXT NOT NULL,
    published_url TEXT,
    published_by TEXT,
    published_at TEXT,
    resolved_by TEXT,
    resolved_at TEXT,
    resolution_note TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

INSERT INTO trimtab_reports_new (
    id, kind, status, fingerprint, title, component, severity, trimtab_version,
    edition, body_markdown, redactions, audit_json, project_id, task_id,
    duplicate_of, created_by, created_by_role, published_url, published_by,
    published_at, resolved_by, resolved_at, resolution_note, created_at
)
SELECT
    id, kind, status, fingerprint, title, component, severity, trimtab_version,
    edition, body_markdown, redactions, audit_json, project_id, task_id,
    duplicate_of, created_by, created_by_role, published_url, published_by,
    published_at, NULL, NULL, NULL, created_at
FROM trimtab_reports;

DROP TABLE trimtab_reports;
ALTER TABLE trimtab_reports_new RENAME TO trimtab_reports;

CREATE INDEX IF NOT EXISTS idx_trimtab_reports_fingerprint ON trimtab_reports(fingerprint);
CREATE INDEX IF NOT EXISTS idx_trimtab_reports_status ON trimtab_reports(status, created_at DESC);
