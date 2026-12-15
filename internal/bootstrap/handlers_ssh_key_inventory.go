// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"kryptkeeper/internal/keyinventory"
)

// W47-01 (D-387): the removed 1.2 key inventory route also listed SSH host and
// user keys. 2.0 keeps that data on its own additive route so the console's SSH
// keys panel survives. It reuses the collection the old route used.

// sshKeyInventoryPage is the response data.
type sshKeyInventoryPage struct {
	Keys       []keyinventory.Key `json:"keys"`
	NextCursor string             `json:"next_cursor"`
	Errors     []string           `json:"errors,omitempty"`
}

// collectSSHKeyInventory gathers SSH host keys (from discovery, scoped to the
// caller's tenant through ctx) and, when includeUser is set, the hub's SSH user
// keys, each source bounded by keyInventoryProviderTimeout.
func collectSSHKeyInventory(ctx context.Context, includeUser bool) keyinventory.KeyInventory {
	var sources []keyinventory.KeySource
	if keyInventoryDiscovery != nil {
		sources = append(sources, keyinventory.NewSSHHostKeySource(discoverySSHHostKeyLister{keyInventoryDiscovery}))
	}
	if includeUser {
		sources = append(sources, keyinventory.NewSSHUserKeySource(sshUserKeyInventory, time.Now))
	}
	return keyinventory.CollectWithTimeout(ctx, keyInventoryProviderTimeout, sources...)
}

// registerSSHKeyInventoryHandler mounts GET /api/v1/inventory/ssh-keys.
//
// Same gate as the removed route: key.manage or report.read. Host keys are the
// caller's tenant's discovery endpoints. The SSH user key inventory is one
// in-memory inventory for the whole hub and carries no tenant, so only a caller
// that bypasses tenant filtering (multi-tenancy off, or an unscoped
// super-admin) sees it.
func registerSSHKeyInventoryHandler(mux *http.ServeMux, auth *Authenticator, roles *CustomRoleStore, auditProvider AuditProvider) {
	mux.HandleFunc("/api/v1/inventory/ssh-keys", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeMethodNotAllowed(w, http.MethodGet)
			return
		}
		pd, err := auth.AuthenticatePrincipalDetails(r, time.Now())
		if err != nil {
			emitAuditEvent(r, auditProvider, "", "inventory.ssh_keys", "inventory", "ssh-keys", AuditOutcomeDenied)
			writeUnauthorized(w)
			return
		}
		principal := pd.ID
		if perms, admin := principalPermissions(pd, roles); !admin && !perms["key.manage"] && !perms["report.read"] {
			emitAuditEvent(r, auditProvider, principal, "inventory.ssh_keys", "inventory", "ssh-keys", AuditOutcomeDenied)
			writeForbidden(w, "key.manage or report.read permission required")
			return
		}
		q := r.URL.Query()
		limit := parseLimit(q.Get("limit"), cryptoListDefault, cryptoListMax)
		offset := 0
		if c := strings.TrimSpace(q.Get("cursor")); c != "" {
			n, err := strconv.Atoi(c)
			if err != nil || n < 0 {
				writeBadRequest(w, "cursor is not valid")
				return
			}
			offset = n
		}

		inv := collectSSHKeyInventory(withDiscoveryScope(r.Context(), pd), tenantBypass(pd))
		keys := inv.Keys
		sort.SliceStable(keys, func(i, j int) bool {
			a, b := keys[i], keys[j]
			if a.Provider != b.Provider {
				return a.Provider < b.Provider
			}
			if a.Location != b.Location {
				return a.Location < b.Location
			}
			return a.KeyID < b.KeyID
		})
		page := sshKeyInventoryPage{Keys: []keyinventory.Key{}, Errors: sanitizeInventoryErrors(inv.Errors)}
		if offset < len(keys) {
			end := min(offset+limit, len(keys))
			page.Keys = keys[offset:end]
			if end < len(keys) {
				page.NextCursor = strconv.Itoa(end)
			}
		}
		outcome := "success"
		if len(inv.Errors) > 0 {
			outcome = "partial"
		}
		emitAuditEventDetail(r, auditProvider, principal, "inventory.ssh_keys", "inventory", "ssh-keys", AuditOutcomeSuccess,
			fmt.Sprintf(`{"result":%q,"keys":%d}`, outcome, len(page.Keys)))
		writeJSONData(w, page)
	})
}
