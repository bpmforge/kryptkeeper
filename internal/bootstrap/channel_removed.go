// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"log/slog"
	"strings"
	"time"
)

// W47-11 (D-329, D-387): a notification rule whose channel a release removed
// (the Opsgenie plugin, 2.0) is marked channel_removed by migration 000410
// and kept. It stays in the rules list, the console and the readiness report;
// it never delivers; and the hub says so once at start.

// removedChannelRule is true for a rule the migration marked, and for one
// that names a removed plugin without the mark (made after the migration).
func removedChannelRule(r NotificationRule) bool {
	if r.ChannelRemoved {
		return true
	}
	return strings.EqualFold(r.Channel, "plugin") && targetNamesRemovedPlugin(r.Target)
}

// warnRemovedChannelRules logs one warning at start naming how many rules
// cannot deliver and what to do. A provider that cannot be read logs nothing
// here: the readiness report names the check as one that could not run.
func warnRemovedChannelRules(ctx context.Context, p NotificationProvider) {
	if p == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	rules, err := p.ListRules(ctx)
	if err != nil {
		return
	}
	var names []string
	for _, r := range rules {
		if removedChannelRule(r) {
			names = append(names, r.Name)
		}
	}
	if len(names) == 0 {
		return
	}
	const maxListed = 10
	listed := names
	if len(listed) > maxListed {
		listed = listed[:maxListed]
	}
	slog.Warn("notification rules use a channel 2.0 removed; they are kept but cannot deliver",
		"rules", len(names), "names", listed, "removed", "kryptkeeper.opsgenie",
		"action", "move each rule to Jira Service Management, PagerDuty or a webhook")
}
