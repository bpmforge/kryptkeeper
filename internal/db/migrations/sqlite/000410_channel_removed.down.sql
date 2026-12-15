-- Rollback pair of 000410 (SQLite). Rules keep every other column; only the marker goes.

ALTER TABLE notification_rules DROP COLUMN channel_removed;
