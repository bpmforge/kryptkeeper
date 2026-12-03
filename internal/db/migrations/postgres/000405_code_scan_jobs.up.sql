-- W45-02 (D-373) (PostgreSQL): one row per scheduled repository scan. Metadata only: commit, status, error
-- class, counts and versions; no column can hold source text, a snippet or a token. Jobs older than
-- 90 days are pruned by the store. Times are fixed-width UTC text.
-- Depends on: 000404
-- Rollback pair: 000405_code_scan_jobs.down.sql

BEGIN;

CREATE TABLE IF NOT EXISTS code_scan_jobs (
    id              TEXT PRIMARY KEY,
    tenant          TEXT NOT NULL DEFAULT '',
    connection_id   TEXT NOT NULL,
    repo_full_name  TEXT NOT NULL,
    source_id       TEXT,
    commit_sha      TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'ok', 'partial', 'unchanged', 'failed')),
    error_class     TEXT NOT NULL DEFAULT '',
    files           BIGINT NOT NULL DEFAULT 0,
    bytes           BIGINT NOT NULL DEFAULT 0,
    skipped_links   INTEGER NOT NULL DEFAULT 0,
    skipped_special INTEGER NOT NULL DEFAULT 0,
    skipped_large   INTEGER NOT NULL DEFAULT 0,
    submodules      INTEGER NOT NULL DEFAULT 0,
    lfs_pointers    INTEGER NOT NULL DEFAULT 0,
    findings        INTEGER NOT NULL DEFAULT 0,
    scanner_version TEXT NOT NULL DEFAULT '',
    ruleset_version TEXT NOT NULL DEFAULT '',
    queued_at       TEXT NOT NULL,
    started_at      TEXT,
    finished_at     TEXT
);

CREATE INDEX IF NOT EXISTS idx_code_scan_jobs_queue ON code_scan_jobs (status, queued_at);
CREATE INDEX IF NOT EXISTS idx_code_scan_jobs_conn ON code_scan_jobs (tenant, connection_id, queued_at);
CREATE INDEX IF NOT EXISTS idx_code_scan_jobs_queued_at ON code_scan_jobs (queued_at);

COMMIT;
