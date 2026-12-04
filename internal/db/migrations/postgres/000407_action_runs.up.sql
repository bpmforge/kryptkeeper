-- W46-02 (D-381, D-383) (postgres): one row per action run. The frozen plan and its SHA-256 are written once
-- and never updated; the run cannot exist without an approval id. Steps, verify result and undo record
-- are typed bookkeeping (step numbers, states, error classes, field names): no column can hold key
-- material or a secret. At most one active run per resource.
-- Depends on: 000406
-- Rollback pair: 000407_action_runs.down.sql

BEGIN;

CREATE TABLE IF NOT EXISTS action_runs (
    id              TEXT PRIMARY KEY,
    tenant          TEXT NOT NULL DEFAULT '',
    source_id       TEXT NOT NULL,
    resource_kind   TEXT NOT NULL,
    resource_id     TEXT NOT NULL,
    action_type     TEXT NOT NULL,
    class           TEXT NOT NULL CHECK (class IN ('A', 'B')),
    plan            TEXT NOT NULL,
    plan_hash       TEXT NOT NULL CHECK (length(plan_hash) = 64),
    approval_id     TEXT NOT NULL CHECK (approval_id <> ''),
    state           TEXT NOT NULL CHECK (state IN ('approved', 'running', 'verifying', 'done', 'rolling_back', 'rolled_back', 'needs_attention', 'precondition_failed', 'cancelled')),
    steps           TEXT NOT NULL DEFAULT '[]',
    verify_result   TEXT NOT NULL DEFAULT '',
    undo_record     TEXT NOT NULL DEFAULT '',
    error_class     TEXT NOT NULL DEFAULT '',
    plan_created_at TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    started_at      TEXT,
    finished_at     TEXT
);

CREATE INDEX IF NOT EXISTS idx_action_runs_source ON action_runs (tenant, source_id, created_at);
CREATE INDEX IF NOT EXISTS idx_action_runs_approval ON action_runs (approval_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_action_runs_one_active ON action_runs (tenant, source_id, resource_kind, resource_id)
    WHERE state IN ('approved', 'running', 'verifying', 'rolling_back');

COMMIT;
