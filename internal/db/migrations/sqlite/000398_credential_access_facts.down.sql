-- Rollback pair of 000398 (SQLite).

ALTER TABLE crypto_policies DROP COLUMN bt_stale_bond_days;
ALTER TABLE crypto_policies DROP COLUMN bt_require_sc_only;
ALTER TABLE crypto_policies DROP COLUMN bt_min_le_key_bytes;

ALTER TABLE crypto_policies DROP COLUMN account_unused_days;
ALTER TABLE crypto_policies DROP COLUMN account_secret_max_age_days;

ALTER TABLE managed_targets DROP COLUMN last_privilege_checked_at;
ALTER TABLE managed_targets DROP COLUMN last_privilege_class;

ALTER TABLE outbound_credentials DROP COLUMN source_disabled_confirmed_by;
ALTER TABLE outbound_credentials DROP COLUMN source_disabled_confirmed_at;
ALTER TABLE outbound_credentials DROP COLUMN bootstrap_state;
ALTER TABLE outbound_credentials DROP COLUMN bootstrap_expires_at;
ALTER TABLE outbound_credentials DROP COLUMN bootstrap_marked_at;
ALTER TABLE outbound_credentials DROP COLUMN bootstrap;
ALTER TABLE outbound_credentials DROP COLUMN last_used_at;
ALTER TABLE outbound_credentials DROP COLUMN secret_changed_approx;
ALTER TABLE outbound_credentials DROP COLUMN secret_changed_at;
