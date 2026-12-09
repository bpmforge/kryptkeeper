-- W47-02 (D-341, D-385) (postgres): versioned outbound credentials and rotation policy. One row per version of a
-- credential Kryptkeeper stores for its own automation: at most one current, one previous (kept until verify
-- and the grace period pass) and one pending (a rotation that has not switched yet). The envelope column holds
-- the same sealed envelope outbound_credentials.envelope holds (Argon2id + AES-256-GCM, the existing store
-- encryption); the application refuses a value that is not one. No column holds a plaintext secret. The
-- partial unique indexes make "no free previous slot" a database fact, not only an application check.
-- stepdown_verifications (W47-07) records the step-down runs whose narrow account a real renewal or deployment
-- has proven; only that path writes it, and retiring the privileged copy depends on it.
-- Depends on: 000408
-- Rollback pair: 000409_credential_versions.down.sql

BEGIN;

CREATE TABLE IF NOT EXISTS credential_versions (
    tenant           TEXT NOT NULL,
    ref              TEXT NOT NULL,
    version          INTEGER NOT NULL CHECK (version >= 1),
    status           TEXT NOT NULL CHECK (status IN ('pending', 'current', 'previous')),
    envelope         TEXT NOT NULL CHECK (envelope <> ''),
    created_at       TEXT NOT NULL,
    verified_at      TEXT NOT NULL DEFAULT '',
    grace_expires_at TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (tenant, ref, version),
    CHECK (status = 'previous' OR grace_expires_at = '')
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_credential_versions_one_current ON credential_versions (tenant, ref) WHERE status = 'current';
CREATE UNIQUE INDEX IF NOT EXISTS idx_credential_versions_one_previous ON credential_versions (tenant, ref) WHERE status = 'previous';
CREATE UNIQUE INDEX IF NOT EXISTS idx_credential_versions_one_pending ON credential_versions (tenant, ref) WHERE status = 'pending';

CREATE TABLE IF NOT EXISTS rotation_policies (
    tenant         TEXT NOT NULL,
    ref            TEXT NOT NULL,
    max_age_days   INTEGER NOT NULL DEFAULT 90 CHECK (max_age_days BETWEEN 1 AND 3650),
    owner          TEXT NOT NULL DEFAULT '',
    last_result    TEXT NOT NULL DEFAULT '' CHECK (last_result IN ('', 'succeeded', 'failed', 'rolled_back', 'verify_failed')),
    last_result_at TEXT NOT NULL DEFAULT '',
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (tenant, ref)
);

CREATE TABLE IF NOT EXISTS stepdown_verifications (
    tenant      TEXT NOT NULL,
    run_id      TEXT NOT NULL CHECK (run_id <> ''),
    target_id   TEXT NOT NULL,
    narrow_ref  TEXT NOT NULL,
    verified_at TEXT NOT NULL CHECK (verified_at <> ''),
    PRIMARY KEY (tenant, run_id)
);

COMMIT;
