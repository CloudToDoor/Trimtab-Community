-- Migration 0009 : Trimtab Bridge (RFC-0002, Lot M1) — enrôlement et Policy Bundle signé Ed25519.

CREATE TABLE IF NOT EXISTS fleet_enrollment (
    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    instance_id TEXT NOT NULL,
    fleet_id TEXT NOT NULL,
    bridge_url TEXT NOT NULL,
    bridge_keys_json TEXT NOT NULL,
    poll_interval_secs INTEGER NOT NULL DEFAULT 300,
    status TEXT NOT NULL DEFAULT 'active',
    enrolled_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    last_sync_at TEXT,
    last_error TEXT
);

CREATE TABLE IF NOT EXISTS fleet_policy_state (
    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    source TEXT NOT NULL,
    fleet_id TEXT NOT NULL,
    policy_revision INTEGER NOT NULL,
    policy_sha256 TEXT NOT NULL,
    key_id TEXT NOT NULL,
    envelope_json TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
