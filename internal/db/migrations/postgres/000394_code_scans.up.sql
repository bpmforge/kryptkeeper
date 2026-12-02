-- W42-11 (D-346) (PostgreSQL): one row per code-scan upload. Metadata only: repository, commit, ref,
-- versions, counts, outcome and the key id that sent it; never source text. Times are fixed-width
-- UTC text.
-- Depends on: 000393
-- Rollback pair: 000394_code_scans.down.sql

BEGIN;

CREATE TABLE IF NOT EXISTS code_scans (
    id               TEXT PRIMARY KEY,
    tenant           TEXT NOT NULL DEFAULT '',
    source_id        TEXT NOT NULL,
    repository       TEXT NOT NULL,
    commit_sha       TEXT NOT NULL,
    ref              TEXT NOT NULL,
    default_branch   BOOLEAN NOT NULL,
    scanner_version  TEXT NOT NULL,
    ruleset_version  TEXT NOT NULL,
    profile          TEXT NOT NULL,
    partial          BOOLEAN NOT NULL,
    findings_total   INTEGER NOT NULL,
    findings_new     INTEGER NOT NULL,
    counts           TEXT NOT NULL DEFAULT '{}',
    new_fingerprints TEXT NOT NULL DEFAULT '[]',
    outcome          TEXT NOT NULL CHECK (outcome IN ('applied', 'recorded', 'partial')),
    api_key_id       TEXT NOT NULL DEFAULT '',
    created_at       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_code_scans_source ON code_scans (tenant, source_id, created_at);

COMMIT;
