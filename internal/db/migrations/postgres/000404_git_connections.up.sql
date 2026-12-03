-- W45-02 (D-373) (PostgreSQL): Git connections for hub-scheduled repository scans. credential_ref points into
-- the outbound credential store or a D-324 credential source; no token is ever a column. owners,
-- include and exclude are JSON text lists. git_connection_repos is the per-repository link (listing
-- misses, last scheduled commit and versions); the repository's crypto_sources row stays the identity.
-- Times are fixed-width UTC text.
-- Depends on: 000403
-- Rollback pair: 000404_git_connections.down.sql

BEGIN;

CREATE TABLE IF NOT EXISTS git_connections (
    id                       TEXT PRIMARY KEY,
    tenant                   TEXT NOT NULL DEFAULT '',
    name                     TEXT NOT NULL,
    provider                 TEXT NOT NULL CHECK (provider IN ('github', 'gitlab', 'gitea')),
    base_url                 TEXT NOT NULL DEFAULT '',
    credential_ref           TEXT NOT NULL DEFAULT '',
    owners                   TEXT NOT NULL DEFAULT '[]',
    include_patterns         TEXT NOT NULL DEFAULT '[]',
    exclude_patterns         TEXT NOT NULL DEFAULT '[]',
    include_archived         BOOLEAN NOT NULL DEFAULT FALSE,
    include_forks            BOOLEAN NOT NULL DEFAULT FALSE,
    max_repos                INTEGER NOT NULL DEFAULT 500 CHECK (max_repos > 0),
    schedule                 TEXT NOT NULL DEFAULT 'daily' CHECK (schedule IN ('off', 'daily', 'weekly')),
    schedule_hour            INTEGER NOT NULL DEFAULT 2 CHECK (schedule_hour BETWEEN 0 AND 23),
    max_archive_mb           INTEGER NOT NULL DEFAULT 500 CHECK (max_archive_mb > 0),
    enabled                  BOOLEAN NOT NULL DEFAULT TRUE,
    last_listing_status      TEXT NOT NULL DEFAULT '',
    last_listing_at          TEXT,
    last_listing_error_class TEXT NOT NULL DEFAULT '',
    created_at               TEXT NOT NULL,
    updated_at               TEXT NOT NULL,
    UNIQUE (tenant, name)
);

CREATE TABLE IF NOT EXISTS git_connection_repos (
    tenant                TEXT NOT NULL DEFAULT '',
    connection_id         TEXT NOT NULL,
    repo_full_name        TEXT NOT NULL,
    source_id             TEXT,
    default_branch        TEXT NOT NULL DEFAULT '',
    consecutive_misses    INTEGER NOT NULL DEFAULT 0,
    not_visible           BOOLEAN NOT NULL DEFAULT FALSE,
    last_scheduled_commit TEXT NOT NULL DEFAULT '',
    last_scanner_version  TEXT NOT NULL DEFAULT '',
    last_ruleset_version  TEXT NOT NULL DEFAULT '',
    last_scheduled_at     TEXT,
    PRIMARY KEY (tenant, connection_id, repo_full_name)
);

CREATE INDEX IF NOT EXISTS idx_git_connection_repos_source ON git_connection_repos (tenant, source_id);

COMMIT;
