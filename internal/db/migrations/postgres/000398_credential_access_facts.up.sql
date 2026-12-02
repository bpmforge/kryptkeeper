-- Purpose: W43-08 (D-357, D-358). The facts the automation account access
-- report needs: how old an account's secret is, when Kryptkeeper last used it,
-- whether it is a time-boxed bootstrap credential, and what privilege class
-- each scan observed on a target. The policy gains the two account ages.
--   secret_changed_at        set on create and on every envelope change
--   secret_changed_approx    true while the value is the updated_at backfill
--   last_used_at             set by Resolve on success, at most hourly
--   bootstrap_marked_at      first marking; the 30-day cap counts from here
--   bootstrap_state          '' (not bootstrap) | active | expired | retired
--   source_disabled_*        who confirmed the account is disabled or rotated
--                            at its source after the bootstrap ended
--   last_privilege_class     root | sudo_all | sudo_broad | helper | none |
--                            admin | limited (Windows)
-- ADD COLUMN IF NOT EXISTS: the credential store self-heals the same columns and backfills
-- secret_changed_at from updated_at (approximate); kept out of this file so it stays all-additive.
-- Depends on: 000343, 000345, 000386, 000395
-- Rollback pair: 000398_credential_access_facts.down.sql

BEGIN;

ALTER TABLE outbound_credentials ADD COLUMN IF NOT EXISTS secret_changed_at TEXT;
ALTER TABLE outbound_credentials ADD COLUMN IF NOT EXISTS secret_changed_approx BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE outbound_credentials ADD COLUMN IF NOT EXISTS last_used_at TEXT;
ALTER TABLE outbound_credentials ADD COLUMN IF NOT EXISTS bootstrap BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE outbound_credentials ADD COLUMN IF NOT EXISTS bootstrap_marked_at TEXT;
ALTER TABLE outbound_credentials ADD COLUMN IF NOT EXISTS bootstrap_expires_at TEXT;
ALTER TABLE outbound_credentials ADD COLUMN IF NOT EXISTS bootstrap_state TEXT NOT NULL DEFAULT '';
ALTER TABLE outbound_credentials ADD COLUMN IF NOT EXISTS source_disabled_confirmed_at TEXT;
ALTER TABLE outbound_credentials ADD COLUMN IF NOT EXISTS source_disabled_confirmed_by TEXT;

ALTER TABLE managed_targets ADD COLUMN IF NOT EXISTS last_privilege_class TEXT;
ALTER TABLE managed_targets ADD COLUMN IF NOT EXISTS last_privilege_checked_at TEXT;

ALTER TABLE crypto_policies ADD COLUMN IF NOT EXISTS account_secret_max_age_days INTEGER NOT NULL DEFAULT 365;
ALTER TABLE crypto_policies ADD COLUMN IF NOT EXISTS account_unused_days INTEGER NOT NULL DEFAULT 90;

COMMIT;
