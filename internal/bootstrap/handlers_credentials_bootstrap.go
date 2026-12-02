// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// W43-12, D-357: mark, extend, retire and confirm bootstrap credentials.
// Admin only, like every other credential write; a credential of another
// tenant answers 404. No response, log or audit row carries a secret: the
// only free text is the operator's note, held in the audit record.

const (
	bootstrapDay        = 24 * time.Hour
	bootstrapNoteMaxLen = 500
)

func registerCredentialBootstrapHandlers(mux *http.ServeMux, auth *Authenticator, store OutboundCredentialStore, targets ManagedTargetStore, auditProvider AuditProvider) {
	expiry := &BootstrapExpiry{Creds: store, Targets: targets, Audit: auditProvider}
	// credentialFor authenticates, gates on the admin role and the tenant, and
	// loads the credential; it has already answered when ok is false.
	credentialFor := func(w http.ResponseWriter, r *http.Request, action string) (AuthPrincipal, OutboundCredentialMeta, credentialBootstrapStore, bool) {
		pd, err := auth.AuthenticatePrincipalDetails(r, time.Now())
		if err != nil {
			emitAuditEvent(r, auditProvider, "", action, "credential", "-", AuditOutcomeDenied)
			writeUnauthorized(w)
			return AuthPrincipal{}, OutboundCredentialMeta{}, nil, false
		}
		if !isAdminRole(pd.Role) {
			emitAuditEvent(r, auditProvider, pd.ID, action, "credential", "-", AuditOutcomeDenied)
			writeForbidden(w, "admin role required for outbound credentials")
			return AuthPrincipal{}, OutboundCredentialMeta{}, nil, false
		}
		bs, capable := store.(credentialBootstrapStore)
		if store == nil || !capable {
			writeServiceUnavailable(w, "outbound credential store not configured (set APP_CREDENTIAL_STORE_PASSPHRASE or KRYPTKEEPER_KEYSTORE_PASSPHRASE)")
			return AuthPrincipal{}, OutboundCredentialMeta{}, nil, false
		}
		id := r.PathValue("id")
		meta, err := store.Get(r.Context(), id)
		if err != nil || !stampedTenantVisible(pd, meta.Tenant) {
			outcome := AuditOutcomeFailure
			if err == nil {
				outcome = AuditOutcomeDenied
			}
			emitAuditEvent(r, auditProvider, pd.ID, action, "credential", id, outcome)
			writeNotFound(w, "credential not found")
			return AuthPrincipal{}, OutboundCredentialMeta{}, nil, false
		}
		return pd, meta, bs, true
	}
	respond := func(w http.ResponseWriter, r *http.Request, fallback OutboundCredentialMeta) {
		if updated, err := store.Get(r.Context(), fallback.ID); err == nil {
			fallback = updated
		}
		writeJSONData(w, fallback)
	}
	refuse := func(w http.ResponseWriter, r *http.Request, pd AuthPrincipal, action, id string, status func(http.ResponseWriter, string), msg string) {
		emitAuditEvent(r, auditProvider, pd.ID, action, "credential", id, AuditOutcomeFailure)
		status(w, msg)
	}

	mux.HandleFunc("/api/v1/credentials/{id}/bootstrap", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			putCredentialBootstrap(w, r, credentialFor, respond, refuse, auditProvider)
		case http.MethodDelete:
			const action = "credential.bootstrap_retired"
			pd, meta, _, ok := credentialFor(w, r, action)
			if !ok {
				return
			}
			if !meta.Bootstrap || meta.BootstrapState != BootstrapStateActive {
				refuse(w, r, pd, action, meta.ID, writeConflict, "credential is not an active bootstrap credential")
				return
			}
			n, changed, err := expiry.Retire(r.Context(), meta, BootstrapStateRetired)
			if err != nil && !changed {
				refuse(w, r, pd, action, meta.ID, writeServiceUnavailable, "could not remove Kryptkeeper's copy")
				return
			}
			if !changed {
				refuse(w, r, pd, action, meta.ID, writeConflict, "credential is not an active bootstrap credential")
				return
			}
			// err here is a target-blocking failure after the copy was
			// destroyed: the sweep retries the block, so report success.
			emitAuditEventDetail(r, auditProvider, pd.ID, action, "credential", meta.ID, AuditOutcomeSuccess,
				fmt.Sprintf(`{"targets":%d,"source":%q}`, n, meta.Source))
			respond(w, r, meta)
		default:
			writeMethodNotAllowed(w, http.MethodPut+", "+http.MethodDelete)
		}
	})

	mux.HandleFunc("/api/v1/credentials/{id}/source-disabled", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMethodNotAllowed(w, http.MethodPost)
			return
		}
		const action = "credential.source_disabled_confirmed"
		pd, meta, bs, ok := credentialFor(w, r, action)
		if !ok {
			return
		}
		var req struct {
			Note string `json:"note"`
		}
		err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024)).Decode(&req)
		if rejectOversizeBody(w, err) {
			return
		}
		if err != nil && !errors.Is(err, io.EOF) {
			refuse(w, r, pd, action, meta.ID, writeBadRequest, "note must be a string of at most 500 characters")
			return
		}
		note := strings.TrimSpace(req.Note)
		if len(note) > bootstrapNoteMaxLen {
			refuse(w, r, pd, action, meta.ID, writeBadRequest, "note must be a string of at most 500 characters")
			return
		}
		if meta.BootstrapState != BootstrapStateExpired && meta.BootstrapState != BootstrapStateRetired {
			refuse(w, r, pd, action, meta.ID, writeConflict, "only an expired or retired bootstrap credential can be confirmed")
			return
		}
		if err := bs.ConfirmSourceDisabled(r.Context(), meta.ID, "manual:"+pd.ID, time.Now()); err != nil {
			refuse(w, r, pd, action, meta.ID, writeServiceUnavailable, "could not record the confirmation")
			return
		}
		detail, _ := json.Marshal(map[string]string{"note": note})
		emitAuditEventDetail(r, auditProvider, pd.ID, action, "credential", meta.ID, AuditOutcomeSuccess, string(detail))
		respond(w, r, meta)
	})
}

func putCredentialBootstrap(w http.ResponseWriter, r *http.Request,
	credentialFor func(http.ResponseWriter, *http.Request, string) (AuthPrincipal, OutboundCredentialMeta, credentialBootstrapStore, bool),
	respond func(http.ResponseWriter, *http.Request, OutboundCredentialMeta),
	refuse func(http.ResponseWriter, *http.Request, AuthPrincipal, string, string, func(http.ResponseWriter, string), string),
	auditProvider AuditProvider) {
	const setAction, extendAction = "credential.bootstrap_set", "credential.bootstrap_extended"
	pd, meta, bs, ok := credentialFor(w, r, setAction)
	if !ok {
		return
	}
	var req struct {
		ExpiresInDays *int `json:"expires_in_days"`
	}
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024)).Decode(&req)
	if rejectOversizeBody(w, err) {
		return
	}
	days := bootstrapDefaultDays
	if err != nil && !errors.Is(err, io.EOF) {
		refuse(w, r, pd, setAction, meta.ID, writeBadRequest, "expires_in_days must be a whole number from 1 to 30")
		return
	}
	if req.ExpiresInDays != nil {
		days = *req.ExpiresInDays
	}
	if days < 1 || days > bootstrapMaxDays {
		refuse(w, r, pd, setAction, meta.ID, writeBadRequest, "expires_in_days must be a whole number from 1 to 30")
		return
	}
	now := time.Now().UTC()
	expires := now.Add(time.Duration(days) * bootstrapDay)
	if bootstrapExpired(meta, now) || meta.BootstrapState == BootstrapStateExpired || meta.BootstrapState == BootstrapStateRetired {
		refuse(w, r, pd, setAction, meta.ID, writeConflict, "this bootstrap credential has expired or was retired and cannot be extended")
		return
	}

	action, marked := setAction, now
	oldExpiry := ""
	if meta.Bootstrap && meta.BootstrapState == BootstrapStateActive {
		action, oldExpiry = extendAction, meta.BootstrapExpiresAt
		m, perr := time.Parse(time.RFC3339, meta.BootstrapMarkedAt)
		if perr != nil {
			refuse(w, r, pd, action, meta.ID, writeServiceUnavailable, "the credential's marked time is unreadable")
			return
		}
		marked = m
		if expires.After(marked.Add(bootstrapMaxDays * bootstrapDay)) {
			refuse(w, r, pd, action, meta.ID, writeBadRequest, "a bootstrap credential cannot be extended past 30 days from when it was marked")
			return
		}
	}
	if err := bs.SetBootstrap(r.Context(), meta.ID, marked, expires); err != nil {
		if errors.Is(err, errBootstrapNotActive) {
			refuse(w, r, pd, action, meta.ID, writeConflict, "this bootstrap credential has expired or was retired and cannot be extended")
			return
		}
		refuse(w, r, pd, action, meta.ID, writeServiceUnavailable, "could not update the credential")
		return
	}
	detail, _ := json.Marshal(map[string]string{"old_expires_at": oldExpiry, "new_expires_at": expires.Format(time.RFC3339), "marked_at": marked.Format(time.RFC3339)})
	emitAuditEventDetail(r, auditProvider, pd.ID, action, "credential", meta.ID, AuditOutcomeSuccess, string(detail))
	respond(w, r, meta)
}
