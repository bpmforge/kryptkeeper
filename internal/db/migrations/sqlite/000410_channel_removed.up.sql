-- W47-11 (D-329, D-387) (sqlite): the Opsgenie notify plugin is removed in 2.0. Every notification rule that
-- delivers through it is marked channel_removed = 1 and kept as it is (name, target, threshold, enabled): the
-- console and the upgrade readiness report list it, the hub logs one warning at start, and the operator moves it
-- to Jira Service Management, PagerDuty or a webhook. Nothing is dropped. The plugin id is
-- kryptkeeper.opsgenie; a rule names it as target '<plugin id>/<credential id>' on channel 'plugin' (D-321).
-- Rollback pair: 000410_channel_removed.down.sql

BEGIN;

ALTER TABLE notification_rules ADD COLUMN channel_removed INTEGER NOT NULL DEFAULT 0 CHECK (channel_removed IN (0, 1));

UPDATE notification_rules SET channel_removed = 1
WHERE channel = 'plugin' AND (target = 'kryptkeeper.opsgenie' OR target LIKE 'kryptkeeper.opsgenie/%');

COMMIT;
