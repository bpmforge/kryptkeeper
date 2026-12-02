-- Rollback pair of 000398 (PostgreSQL).

BEGIN;

ALTER TABLE crypto_policies DROP COLUMN IF EXISTS account_unused_days;
ALTER TABLE crypto_policies DROP COLUMN IF EXISTS account_secret_max_age_days;

ALTER TABLE managed_targets DROP COLUMN IF EXISTS last_privilege_checked_at;
ALTER TABLE managed_targets DROP COLUMN IF EXISTS last_privilege_class;

ALTER TABLE outbound_credentials DROP COLUMN IF EXISTS source_disabled_confirmed_by;
ALTER TABLE outbound_credentials DROP COLUMN IF EXISTS source_disabled_confirmed_at;
ALTER TABLE outbound_credentials DROP COLUMN IF EXISTS bootstrap_state;
ALTER TABLE outbound_credentials DROP COLUMN IF EXISTS bootstrap_expires_at;
ALTER TABLE outbound_credentials DROP COLUMN IF EXISTS bootstrap_marked_at;
ALTER TABLE outbound_credentials DROP COLUMN IF EXISTS bootstrap;
ALTER TABLE outbound_credentials DROP COLUMN IF EXISTS last_used_at;
ALTER TABLE outbound_credentials DROP COLUMN IF EXISTS secret_changed_approx;
ALTER TABLE outbound_credentials DROP COLUMN IF EXISTS secret_changed_at;

COMMIT;
