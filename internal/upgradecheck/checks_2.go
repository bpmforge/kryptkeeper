// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package upgradecheck

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// W47-13 (D-375, D-387): the checks 2.0 adds to the readiness list. A source
// that cannot be read is an error, never an empty answer, so the report names
// the check as one that could not run instead of reading as "nothing to do".

// ErrSourceUnavailable is what a 2.0 check returns when the store it reads is
// not configured or not reachable.
var ErrSourceUnavailable = errors.New("source unavailable")

// OpsgeniePluginID is the notify plugin 2.0 removes (D-329).
const OpsgeniePluginID = "kryptkeeper.opsgenie"

// pluginChannel: plugin notification rules store their target as
// "<plugin id>/<credential id>".
const pluginChannel = "plugin"

// RuleRef is a notification rule, reduced to what the check reads.
// ChannelRemoved is the mark migration 000410 sets.
type RuleRef struct {
	Name, Channel, Target, Tenant string
	ChannelRemoved                bool
}

// ChannelRemovedRules (check id opsgenie_channels, unchanged since 1.7) flags notification rules whose channel 2.0 removed: the
// ones migration 000410 marked and any that still name the removed plugin
// (made after the migration, or read from a database it has not reached).
func ChannelRemovedRules(rules func(context.Context) ([]RuleRef, error)) Check {
	return Check{
		ID:     IDChannelRemoved,
		Title:  "Notification rules that deliver through Opsgenie (marked channel_removed in 2.0)",
		Action: "Create a replacement rule on Jira Service Management, PagerDuty or a webhook and delete this one (a rule's channel cannot be edited). The rule is kept, but it cannot deliver until you do.",
		List: func(ctx context.Context, _ Scope) ([]Item, error) {
			if rules == nil {
				return nil, ErrSourceUnavailable
			}
			rs, err := rules(ctx)
			if err != nil {
				return nil, err
			}
			var out []Item
			for _, r := range rs {
				id, _, _ := strings.Cut(r.Target, "/")
				if r.ChannelRemoved || (strings.EqualFold(r.Channel, pluginChannel) && id == OpsgeniePluginID) {
					out = append(out, Item{Name: r.Name, Tenant: r.Tenant})
				}
			}
			return out, nil
		},
	}
}

// ActionTenant is a tenant that has turned acting on, and how many active
// users can approve actions in it.
type ActionTenant struct {
	Tenant    string
	Approvers int
}

// NoSecondApprover flags tenants with acting on and fewer than two users who
// can approve actions: the person who proposes an action cannot approve it, so
// with one approver every proposal that approver makes is stuck.
func NoSecondApprover(tenants func(context.Context) ([]ActionTenant, error)) Check {
	return Check{
		ID:     IDNoSecondAppr,
		Title:  "Tenants with actions enabled and no second approver",
		Action: "Add a second user who can approve actions (pki-admin, pki-operator, or a role with action.approve) in that tenant, or turn actions off for it.",
		List: func(ctx context.Context, _ Scope) ([]Item, error) {
			if tenants == nil {
				return nil, ErrSourceUnavailable
			}
			ts, err := tenants(ctx)
			if err != nil {
				return nil, err
			}
			var out []Item
			for _, t := range ts {
				if t.Approvers < 2 {
					out = append(out, Item{Name: fmt.Sprintf("%s (%d approver%s)", normTenant(t.Tenant), t.Approvers, plural(t.Approvers)), Tenant: t.Tenant})
				}
			}
			return out, nil
		},
	}
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// ActSourceRef is a source with acting switched on, and whether it holds a
// write credential.
type ActSourceRef struct {
	Name, Tenant       string
	HasWriteCredential bool
}

// ActSourcesWithoutWriteCredential flags sources whose act_enabled switch is
// on with no write credential: the hub refuses to act on them, so the switch
// promises something that cannot happen.
func ActSourcesWithoutWriteCredential(sources func(context.Context) ([]ActSourceRef, error)) Check {
	return Check{
		ID:     IDActNoWriteCred,
		Title:  "Sources with acting on and no write credential",
		Action: "Attach a write credential (a different one from the read credential) to the source, or turn acting off for it.",
		List: func(ctx context.Context, _ Scope) ([]Item, error) {
			if sources == nil {
				return nil, ErrSourceUnavailable
			}
			ss, err := sources(ctx)
			if err != nil {
				return nil, err
			}
			var out []Item
			for _, s := range ss {
				if !s.HasWriteCredential {
					out = append(out, Item{Name: s.Name, Tenant: s.Tenant})
				}
			}
			return out, nil
		},
	}
}
