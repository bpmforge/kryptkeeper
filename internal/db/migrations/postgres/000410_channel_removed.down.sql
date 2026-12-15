-- Rollback pair of 000410 (PostgreSQL). Rules keep every other column; only the marker goes.

ALTER TABLE notification_rules DROP COLUMN IF EXISTS channel_removed;
