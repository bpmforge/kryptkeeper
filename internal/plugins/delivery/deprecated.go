// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package delivery

// Deprecation explains why a plugin is on its way out and when it goes.
type Deprecation struct {
	Reason  string
	Removal string
	// Removed is true once the release named in Removal has shipped: the
	// plugin is no longer built, listed or run, and only its id stays here so
	// an install answers "removed in <release>" and not "unknown".
	Removed bool
}

// deprecated lists plugins the project no longer develops or validates (D-329),
// and, with Removed set, plugins an earlier release shipped and this one does not.
// It is keyed by plugin id rather than carried in the manifest because every
// hub parses manifests strictly: a new manifest field would make a 1.1.0 hub
// refuse the plugin outright instead of warning.
var deprecated = map[string]Deprecation{
	"kryptkeeper.opsgenie": {
		Reason:  "Atlassian stopped selling Opsgenie on 2025-06-04 and ends support on 2027-04-05; move alerts to Jira Service Management, PagerDuty or a webhook",
		Removal: "2.0",
		Removed: true,
	},
}

// Deprecated reports whether the plugin with this id is deprecated.
func Deprecated(id string) (Deprecation, bool) {
	d, ok := deprecated[id]
	return d, ok
}

// RemovedMessage is what a refused install or run says for a removed plugin.
// ok is false for a plugin that is not removed.
func RemovedMessage(id string) (msg string, ok bool) {
	d, found := deprecated[id]
	if !found || !d.Removed {
		return "", false
	}
	return "plugin " + id + " was removed in " + d.Removal + ": " + d.Reason, true
}
