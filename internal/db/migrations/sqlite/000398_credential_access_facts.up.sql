-- Purpose: W43-08 (D-357, D-358) (SQLite). See the PostgreSQL file for the
-- meaning of each column. Also carries the 000397 Bluetooth policy columns.
-- Depends on: 000343, 000345, 000386, 000395
-- Rollback pair: 000398_credential_access_facts.down.sql

ALTER TABLE outbound_credentials ADD COLUMN secret_changed_at TEXT;
ALTER TABLE outbound_credentials ADD COLUMN secret_changed_approx INTEGER NOT NULL DEFAULT 0;
ALTER TABLE outbound_credentials ADD COLUMN last_used_at TEXT;
ALTER TABLE outbound_credentials ADD COLUMN bootstrap INTEGER NOT NULL DEFAULT 0;
ALTER TABLE outbound_credentials ADD COLUMN bootstrap_marked_at TEXT;
ALTER TABLE outbound_credentials ADD COLUMN bootstrap_expires_at TEXT;
ALTER TABLE outbound_credentials ADD COLUMN bootstrap_state TEXT NOT NULL DEFAULT '';
ALTER TABLE outbound_credentials ADD COLUMN source_disabled_confirmed_at TEXT;
ALTER TABLE outbound_credentials ADD COLUMN source_disabled_confirmed_by TEXT;

ALTER TABLE managed_targets ADD COLUMN last_privilege_class TEXT;
ALTER TABLE managed_targets ADD COLUMN last_privilege_checked_at TEXT;

ALTER TABLE crypto_policies ADD COLUMN account_secret_max_age_days INTEGER NOT NULL DEFAULT 365;
ALTER TABLE crypto_policies ADD COLUMN account_unused_days INTEGER NOT NULL DEFAULT 90;

-- Bluetooth policy minimums of W43-04 (see 000397).
ALTER TABLE crypto_policies ADD COLUMN bt_min_le_key_bytes INTEGER NOT NULL DEFAULT 16;
ALTER TABLE crypto_policies ADD COLUMN bt_require_sc_only INTEGER NOT NULL DEFAULT 0;
ALTER TABLE crypto_policies ADD COLUMN bt_stale_bond_days INTEGER NOT NULL DEFAULT 365;
