-- W41-07 (D-338) (PostgreSQL): findings on keys, secrets and protected resources.
-- Accepted-risk exceptions can be filed against one crypto asset, so
-- finding_exceptions.target_type admits 'crypto_asset' (target_id is crypto_assets.id), and a tenant
-- keeps its crypto policy (profile and thresholds) in one row.
-- Depends on: 000347, 000389
-- Rollback pair: 000392_crypto_findings.down.sql

BEGIN;

ALTER TABLE finding_exceptions DROP CONSTRAINT IF EXISTS finding_exceptions_target_type_check;
ALTER TABLE finding_exceptions ADD CONSTRAINT finding_exceptions_target_type_check
    CHECK (target_type IN ('certificate', 'ca', 'target_file', 'crypto_asset'));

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
