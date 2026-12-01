-- W41-07 (D-338) (SQLite): findings on keys, secrets and protected resources.
-- Accepted-risk exceptions can be filed against one crypto asset, so
-- finding_exceptions.target_type admits 'crypto_asset' (target_id is crypto_assets.id), and a tenant
-- keeps its crypto policy (profile and thresholds) in one row. SQLite cannot alter a CHECK, so the
-- exception table is rebuilt with its 000022 columns and indexes; finding_exception_tenants and
-- finding_exception_events key on the exception id and are untouched.
-- Depends on: 000347, 000389
-- Rollback pair: 000392_crypto_findings.down.sql

PRAGMA foreign_keys=OFF;

BEGIN;

CREATE TABLE finding_exceptions_new (
    id                  TEXT PRIMARY KEY,
    target_type         TEXT NOT NULL
                          CHECK (target_type IN ('certificate', 'ca', 'target_file', 'crypto_asset')),
    target_id           TEXT NOT NULL,
    finding_code        TEXT NOT NULL,
    justification_code  TEXT NOT NULL
                          CHECK (justification_code IN (
                              'risk_accepted', 'compensating_control',
                              'false_positive', 'planned_remediation', 'not_applicable'
                          )),
    justification_note  TEXT,
    created_by          TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    expires_at          TEXT NOT NULL
);

INSERT INTO finding_exceptions_new
    (id, target_type, target_id, finding_code, justification_code, justification_note, created_by, created_at, expires_at)
SELECT
     id, target_type, target_id, finding_code, justification_code, justification_note, created_by, created_at, expires_at
FROM finding_exceptions;

DROP TABLE finding_exceptions;

ALTER TABLE finding_exceptions_new RENAME TO finding_exceptions;

CREATE INDEX IF NOT EXISTS idx_finding_exceptions_target ON finding_exceptions(target_type, target_id);
CREATE INDEX IF NOT EXISTS idx_finding_exceptions_expires ON finding_exceptions(expires_at);

CREATE TABLE IF NOT EXISTS crypto_policies (
    tenant                       TEXT PRIMARY KEY,
    profile                      TEXT NOT NULL DEFAULT 'nist-2030' CHECK (profile IN ('nist-2030', 'cnsa-2.0')),
    require_customer_managed_keys BOOLEAN NOT NULL DEFAULT FALSE,
    max_rotation_days            INTEGER NOT NULL DEFAULT 365,
    secret_max_age_days          INTEGER NOT NULL DEFAULT 365,
    import_expiry_window_days    INTEGER NOT NULL DEFAULT 30,
    updated_by                   TEXT NOT NULL DEFAULT '',
    updated_at                   TEXT NOT NULL
);

COMMIT;

PRAGMA foreign_keys=ON;
