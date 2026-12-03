// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"kryptkeeper/internal/cryptoinventory"
)

// cryptoSourceView is a source as the API shows it. The credential is named by
// id only; its secret never leaves the credential store.
type cryptoSourceView struct {
	cryptoinventory.Source
	ReadOnly    bool   `json:"read_only"`
	Running     bool   `json:"running"`
	NextRunAt   string `json:"next_run_at,omitempty"`
	AssetCount  int    `json:"asset_count"`
	ErrorDetail string `json:"error_detail,omitempty"`
}

var errCryptoSourceReadOnly = errors.New("a source made from the environment is read-only")

func (h *cryptoHandlers) sourceView(ctx context.Context, src cryptoinventory.Source) cryptoSourceView {
	v := cryptoSourceView{Source: src, ReadOnly: src.Scope.FromEnvironment}
	if h.svc.Runner != nil {
		v.Running = h.svc.Runner.Running(src.ID)
	}
	if last, err := time.Parse(time.RFC3339, src.LastRunAt); err == nil && src.Enabled {
		v.NextRunAt = last.Add(time.Duration(src.ScheduleMinutes) * time.Minute).UTC().Format(time.RFC3339)
	}
	if assets, err := h.svc.Store.List(ctx, cryptoinventory.Filter{Scope: cryptoinventory.Scope{Tenant: src.Tenant}, SourceID: src.ID}); err == nil {
		v.AssetCount = len(assets)
	}
	// An error class is a fixed word; nothing else about a failure is shown.
	return v
}

// sourceRequest is the body of create and update.
type sourceRequest struct {
	Provider        string                      `json:"provider"`
	Name            string                      `json:"name"`
	Scope           cryptoinventory.SourceScope `json:"scope"`
	CredentialRef   string                      `json:"credential_ref"`
	CloudIdentity   string                      `json:"cloud_identity"`
	EndpointURL     string                      `json:"endpoint_url"`
	ScheduleMinutes int                         `json:"schedule_minutes"`
	Enabled         *bool                       `json:"enabled"`
}

func (h *cryptoHandlers) registerSources(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/crypto/sources", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			h.listSources(w, r)
		case http.MethodPost:
			h.createSource(w, r)
		default:
			writeMethodNotAllowed(w, http.MethodGet+", "+http.MethodPost)
		}
	})
	mux.HandleFunc("/api/v1/crypto/sources/", func(w http.ResponseWriter, r *http.Request) {
		tail := strings.TrimPrefix(r.URL.Path, "/api/v1/crypto/sources/")
		if id, ok := strings.CutSuffix(tail, "/refresh"); ok && id != "" && !strings.Contains(id, "/") {
			h.refreshSource(w, r, id)
			return
		}
		if tail == "" || strings.Contains(tail, "/") {
			writeNotFound(w, "crypto source not found")
			return
		}
		switch r.Method {
		case http.MethodGet:
			h.getSource(w, r, tail)
		case http.MethodPut:
			h.updateSource(w, r, tail)
		case http.MethodDelete:
			h.deleteSource(w, r, tail)
		default:
			writeMethodNotAllowed(w, http.MethodGet+", "+http.MethodPut+", "+http.MethodDelete)
		}
	})
}

func (h *cryptoHandlers) listSources(w http.ResponseWriter, r *http.Request) {
	pd, ok := h.gate(w, r, "crypto_source.list", "crypto_source", "sources", false)
	if !ok {
		return
	}
	list, err := h.svc.Store.ListSources(r.Context(), cryptoScope(pd))
	if err != nil {
		h.unavailable(w, r, pd, "crypto_source.list", "crypto_source", "sources", err)
		return
	}
	views := make([]cryptoSourceView, 0, len(list))
	for _, src := range list {
		views = append(views, h.sourceView(r.Context(), src))
	}
	emitAuditEvent(r, h.audit, pd.ID, "crypto_source.list", "crypto_source", "sources", AuditOutcomeSuccess)
	writeJSONData(w, views)
}

func (h *cryptoHandlers) getSource(w http.ResponseWriter, r *http.Request, id string) {
	pd, ok := h.gate(w, r, "crypto_source.get", "crypto_source", id, false)
	if !ok {
		return
	}
	src, err := h.svc.Store.GetSource(r.Context(), cryptoScope(pd), id)
	switch {
	case errors.Is(err, cryptoinventory.ErrSourceNotFound):
		emitAuditEvent(r, h.audit, pd.ID, "crypto_source.get", "crypto_source", id, AuditOutcomeFailure)
		writeNotFound(w, "crypto source not found")
	case err != nil:
		h.unavailable(w, r, pd, "crypto_source.get", "crypto_source", id, err)
	default:
		emitAuditEvent(r, h.audit, pd.ID, "crypto_source.get", "crypto_source", id, AuditOutcomeSuccess)
		writeJSONData(w, h.sourceView(r.Context(), src))
	}
}

func (h *cryptoHandlers) decodeSource(w http.ResponseWriter, r *http.Request) (sourceRequest, bool) {
	var req sourceRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, cryptoBodyMax))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		if !rejectOversizeBody(w, err) {
			writeBadRequestJSON(w, "invalid request body")
		}
		return req, false
	}
	// The flag is the hub's own marker for the sources the 1.2 variables make.
	req.Scope.FromEnvironment = false
	return req, true
}

// checkSource validates a source and that its credential belongs to the tenant.
func (h *cryptoHandlers) checkSource(ctx context.Context, src cryptoinventory.Source) error {
	if err := src.Validate(os.Getenv(cryptoinventory.EndpointAllowEnv)); err != nil {
		return err
	}
	if src.CredentialRef != "" {
		return cryptoCredentialUsable(ctx, h.svc.creds, src.Tenant, src.Provider, src.CredentialRef)
	}
	return nil
}

func (h *cryptoHandlers) writeSourceError(w http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, cryptoinventory.ErrInvalidSource), errors.Is(err, errCryptoCredential):
		writeBadRequestJSON(w, err.Error())
	case errors.Is(err, cryptoinventory.ErrSourceExists):
		writeConflict(w, err.Error())
	case errors.Is(err, errCryptoSourceReadOnly):
		writeConflict(w, err.Error())
	case errors.Is(err, cryptoinventory.ErrSourceNotFound):
		writeNotFound(w, "crypto source not found")
	default:
		return false
	}
	return true
}

func (h *cryptoHandlers) createSource(w http.ResponseWriter, r *http.Request) {
	pd, ok := h.gate(w, r, "crypto_source.create", "crypto_source", "sources", true)
	if !ok {
		return
	}
	req, ok := h.decodeSource(w, r)
	if !ok {
		emitAuditEvent(r, h.audit, pd.ID, "crypto_source.create", "crypto_source", "sources", AuditOutcomeFailure)
		return
	}
	src := cryptoinventory.Source{
		Tenant: cryptoTenant(pd.Tenant), Provider: req.Provider, Name: strings.TrimSpace(req.Name), Scope: req.Scope,
		CredentialRef: req.CredentialRef, CloudIdentity: req.CloudIdentity, EndpointURL: req.EndpointURL,
		ScheduleMinutes: req.ScheduleMinutes, Enabled: req.Enabled == nil || *req.Enabled,
	}
	if src.ScheduleMinutes == 0 {
		src.ScheduleMinutes = cryptoinventory.DefaultScheduleMinutes
	}
	err := h.checkSource(r.Context(), src)
	if err == nil {
		src, err = h.svc.Store.CreateSource(r.Context(), src, time.Now())
	}
	if err != nil {
		emitAuditEvent(r, h.audit, pd.ID, "crypto_source.create", "crypto_source", "sources", AuditOutcomeFailure)
		if !h.writeSourceError(w, err) {
			h.unavailable(w, r, pd, "crypto_source.create", "crypto_source", "sources", err)
		}
		return
	}
	emitAuditEventDetail(r, h.audit, pd.ID, "crypto_source.create", "crypto_source", src.ID, AuditOutcomeSuccess, sourceSummary(src))
	writeJSONStatus(w, http.StatusCreated, struct {
		Data cryptoSourceView `json:"data"`
	}{Data: h.sourceView(r.Context(), src)})
}

// sourceSummary is the audit detail: names and settings, never a secret.
func sourceSummary(src cryptoinventory.Source) string {
	b, err := json.Marshal(map[string]any{
		"name": src.Name, "provider": src.Provider, "credential_ref": src.CredentialRef, "cloud_identity": src.CloudIdentity,
		"endpoint_url": src.EndpointURL, "schedule_minutes": src.ScheduleMinutes, "enabled": src.Enabled,
	})
	if err != nil {
		return ""
	}
	return string(b)
}

func (h *cryptoHandlers) updateSource(w http.ResponseWriter, r *http.Request, id string) {
	pd, ok := h.gate(w, r, "crypto_source.update", "crypto_source", id, true)
	if !ok {
		return
	}
	scope := cryptoScope(pd)
	current, err := h.svc.Store.GetSource(r.Context(), scope, id)
	if err != nil {
		emitAuditEvent(r, h.audit, pd.ID, "crypto_source.update", "crypto_source", id, AuditOutcomeFailure)
		if !h.writeSourceError(w, err) {
			h.unavailable(w, r, pd, "crypto_source.update", "crypto_source", id, err)
		}
		return
	}
	req, ok := h.decodeSource(w, r)
	if !ok {
		emitAuditEvent(r, h.audit, pd.ID, "crypto_source.update", "crypto_source", id, AuditOutcomeFailure)
		return
	}
	next := current
	next.Name, next.Scope, next.CredentialRef = strings.TrimSpace(req.Name), req.Scope, req.CredentialRef
	next.CloudIdentity, next.EndpointURL, next.ScheduleMinutes = req.CloudIdentity, req.EndpointURL, req.ScheduleMinutes
	next.Enabled = req.Enabled == nil || *req.Enabled
	switch {
	case current.Scope.FromEnvironment:
		err = errCryptoSourceReadOnly
	case req.Provider != "" && req.Provider != current.Provider:
		err = errors.Join(cryptoinventory.ErrInvalidSource, errors.New("provider cannot change"))
	default:
		if err = h.checkSource(r.Context(), next); err == nil {
			next, err = h.svc.Store.UpdateSource(r.Context(), next, time.Now())
		}
	}
	if err != nil {
		emitAuditEvent(r, h.audit, pd.ID, "crypto_source.update", "crypto_source", id, AuditOutcomeFailure)
		if !h.writeSourceError(w, err) {
			h.unavailable(w, r, pd, "crypto_source.update", "crypto_source", id, err)
		}
		return
	}
	summary, _ := json.Marshal(map[string]string{"from": sourceSummary(current), "to": sourceSummary(next)})
	emitAuditEventDetail(r, h.audit, pd.ID, "crypto_source.update", "crypto_source", id, AuditOutcomeSuccess, string(summary))
	writeJSONData(w, h.sourceView(r.Context(), next))
}

func (h *cryptoHandlers) deleteSource(w http.ResponseWriter, r *http.Request, id string) {
	pd, ok := h.gate(w, r, "crypto_source.delete", "crypto_source", id, true)
	if !ok {
		return
	}
	current, err := h.svc.Store.GetSource(r.Context(), cryptoScope(pd), id)
	if err == nil && current.Scope.FromEnvironment {
		err = errCryptoSourceReadOnly
	}
	if err == nil {
		err = h.svc.Store.DeleteSource(r.Context(), current.Tenant, id)
	}
	if err != nil {
		emitAuditEvent(r, h.audit, pd.ID, "crypto_source.delete", "crypto_source", id, AuditOutcomeFailure)
		if !h.writeSourceError(w, err) {
			h.unavailable(w, r, pd, "crypto_source.delete", "crypto_source", id, err)
		}
		return
	}
	emitAuditEventDetail(r, h.audit, pd.ID, "crypto_source.delete", "crypto_source", id, AuditOutcomeSuccess, sourceSummary(current))
	w.WriteHeader(http.StatusNoContent)
}

func (h *cryptoHandlers) refreshSource(w http.ResponseWriter, r *http.Request, id string) {
	pd, ok := h.gate(w, r, "crypto_source.refresh_request", "crypto_source", id, true)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	src, err := h.svc.Store.GetSource(r.Context(), cryptoScope(pd), id)
	if err == nil {
		err = h.svc.Runner.RunAsync(r.Context(), src, pd.ID)
	}
	switch {
	case err == nil:
		emitAuditEvent(r, h.audit, pd.ID, "crypto_source.refresh_request", "crypto_source", id, AuditOutcomeSuccess)
		writeJSONStatus(w, http.StatusAccepted, struct {
			Data map[string]string `json:"data"`
		}{Data: map[string]string{"status": "started"}})
	case errors.Is(err, cryptoinventory.ErrRunning):
		emitAuditEvent(r, h.audit, pd.ID, "crypto_source.refresh_request", "crypto_source", id, AuditOutcomeFailure)
		writeConflict(w, err.Error())
	default:
		emitAuditEvent(r, h.audit, pd.ID, "crypto_source.refresh_request", "crypto_source", id, AuditOutcomeFailure)
		if !h.writeSourceError(w, err) {
			h.unavailable(w, r, pd, "crypto_source.refresh_request", "crypto_source", id, err)
		}
	}
}
