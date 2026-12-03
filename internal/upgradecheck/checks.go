// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package upgradecheck

import (
	"context"
	"strconv"
	"strings"
	"time"
)

// Check ids are stable: the console and scripts key off them.
const (
	IDOpsgenie       = "opsgenie_channels"
	IDKeyInventory   = "key_inventory_callers"
	IDPlainHTTPAgent = "agents_plain_http"
	IDRetiredSigner  = "plugins_retired_signer"
	IDForeignCred    = "connectors_foreign_credentials"
)

// OpsgeniePluginID is the notify plugin 2.0 removes (D-329).
const OpsgeniePluginID = "kryptkeeper.opsgenie"

// KeyInventoryWindow is how far back a call to the old route still counts.
const KeyInventoryWindow = 30 * 24 * time.Hour

// plugin notification rules store their target as "<plugin id>/<credential id>".
const pluginChannel = "plugin"

// RuleRef is a notification rule, reduced to what the check reads.
type RuleRef struct{ Name, Channel, Target, Tenant string }

// Opsgenie flags notification rules that deliver through the Opsgenie plugin.
func Opsgenie(rules func(context.Context) ([]RuleRef, error)) Check {
	return Check{
		ID:     IDOpsgenie,
		Title:  "Notification rules that deliver through Opsgenie",
		Action: "Move each rule to Jira Service Management, PagerDuty or a webhook before upgrading; 2.0 removes the Opsgenie plugin.",
		List: func(ctx context.Context, _ Scope) ([]Item, error) {
			rs, err := rules(ctx)
			if err != nil {
				return nil, err
			}
			var out []Item
			for _, r := range rs {
				id, _, _ := strings.Cut(r.Target, "/")
				if strings.EqualFold(r.Channel, pluginChannel) && id == OpsgeniePluginID {
					out = append(out, Item{Name: r.Name, Tenant: r.Tenant})
				}
			}
			return out, nil
		},
	}
}

// KeyCaller is an API key that called the old key inventory route.
type KeyCaller struct{ KeyID, Tenant string }

// KeyInventoryCallers flags API keys seen on GET /api/v1/inventory/keys in the
// last 30 days. A nil source (no counter store) reports nothing: the check
// cannot tell, and failing the whole report for that would hide the rest.
func KeyInventoryCallers(callers func(ctx context.Context, scope Scope, since time.Time) ([]KeyCaller, error), now func() time.Time) Check {
	return Check{
		ID:     IDKeyInventory,
		Title:  "API keys that called GET /api/v1/inventory/keys in the last 30 days",
		Action: "Switch each integration to GET /api/v1/crypto/assets?kind=key; 2.0 removes the old response shape.",
		List: func(ctx context.Context, scope Scope) ([]Item, error) {
			if callers == nil {
				return nil, nil
			}
			cs, err := callers(ctx, scope, now().Add(-KeyInventoryWindow))
			if err != nil {
				return nil, err
			}
			out := make([]Item, 0, len(cs))
			for _, c := range cs {
				out = append(out, Item{Name: c.KeyID, Tenant: c.Tenant})
			}
			return out, nil
		},
	}
}

// AgentRef is a registered agent and the build it last reported.
type AgentRef struct{ Name, Version string }

// firstHTTPSOnlyAgent is the release whose agent refuses a non-https hub URL
// unless the host is loopback (D-331).
var firstHTTPSOnlyAgent = [3]int{1, 1, 1}

// PlainHTTPAgents flags agents old enough to still run with an http:// hub
// URL. The hub never sees an agent's configured URL, so the build is the only
// evidence: agents from 1.1.1 on refuse to start on one. An agent that never
// reported a build predates the version header and is flagged too.
func PlainHTTPAgents(agents func(context.Context) ([]AgentRef, error)) Check {
	return Check{
		ID:     IDPlainHTTPAgent,
		Title:  "Agents old enough to be on a plain http hub URL",
		Action: "Upgrade the agent and set KRYPTKEEPER_HUB_URL to the hub's https address.",
		Global: true,
		List: func(ctx context.Context, _ Scope) ([]Item, error) {
			as, err := agents(ctx)
			if err != nil {
				return nil, err
			}
			var out []Item
			for _, a := range as {
				if agentMayUseHTTP(a.Version) {
					out = append(out, Item{Name: a.Name})
				}
			}
			return out, nil
		},
	}
}

func agentMayUseHTTP(version string) bool {
	v := strings.TrimSpace(version)
	if v == "" {
		return true
	}
	parts, ok := parseSemver(v)
	if !ok {
		return false // a dev or custom build: no evidence either way
	}
	for i := range parts {
		if parts[i] != firstHTTPSOnlyAgent[i] {
			return parts[i] < firstHTTPSOnlyAgent[i]
		}
	}
	return false
}

func parseSemver(v string) ([3]int, bool) {
	var out [3]int
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	fields := strings.Split(v, ".")
	if len(fields) != 3 {
		return out, false
	}
	for i, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// PluginRef is one installed plugin version and the key that signed it.
type PluginRef struct{ ID, Version, SignerKeyID string }

// RetiredSignerPlugins flags plugin versions signed by a key the hub no longer
// trusts. The hub has no explicit retirement list: a signer is retired when
// its key id is absent from the compiled-in first-party keys and the operator's
// KRYPTKEEPER_PLUGIN_TRUSTED_KEYS file, which is what a rotation does.
func RetiredSignerPlugins(plugins func(context.Context) ([]PluginRef, error), trusted func() map[string]bool) Check {
	return Check{
		ID:     IDRetiredSigner,
		Title:  "Plugin versions signed by a key the hub no longer trusts",
		Action: "Install the publisher's current signed release (or add the signer's key to KRYPTKEEPER_PLUGIN_TRUSTED_KEYS if it was dropped by mistake).",
		Global: true,
		List: func(ctx context.Context, _ Scope) ([]Item, error) {
			ps, err := plugins(ctx)
			if err != nil {
				return nil, err
			}
			keys := trusted()
			var out []Item
			for _, p := range ps {
				if p.SignerKeyID != "" && !keys[p.SignerKeyID] {
					out = append(out, Item{Name: p.ID + "@" + p.Version})
				}
			}
			return out, nil
		},
	}
}

// ConnectorRef is a connector with the facts needed to judge its credential.
// CredentialTenant and CredentialTypeOK are only meaningful when HasCredential
// and CredentialFound are true.
type ConnectorRef struct {
	Name, Tenant     string
	HasCredential    bool
	CredentialFound  bool
	CredentialTenant string
	// CredentialTypeOK is false when the credential's type cannot be used by
	// the connector's kind.
	CredentialTypeOK bool
}

// ForeignCredentialConnectors flags connectors bound to a credential from
// another tenant or of a type the connector cannot use. Releases before 1.1.1
// accepted both; they still exist, and re-creating them is the fix.
func ForeignCredentialConnectors(connectors func(context.Context) ([]ConnectorRef, error)) Check {
	return Check{
		ID:     IDForeignCred,
		Title:  "Connectors bound to another tenant's credential or one of the wrong type",
		Action: "Re-create each connector with a credential from its own tenant of the right type (1.1.1 upgrade notes), then delete the old one.",
		List: func(ctx context.Context, _ Scope) ([]Item, error) {
			cs, err := connectors(ctx)
			if err != nil {
				return nil, err
			}
			var out []Item
			for _, c := range cs {
				if !c.HasCredential || !c.CredentialFound {
					continue
				}
				if normTenant(c.CredentialTenant) != normTenant(c.Tenant) || !c.CredentialTypeOK {
					out = append(out, Item{Name: c.Name, Tenant: c.Tenant})
				}
			}
			return out, nil
		},
	}
}
