// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
	"kryptkeeper/internal/hostcrypto"
	"kryptkeeper/internal/logging"
)

// W41-08 (D-340): the crypto inventory API. Preview: the shapes may grow in
// 1.x but nothing is removed. Everything here is read-only metadata; no
// response carries a key policy document, a secret value or key material.

const (
	cryptoListDefault = 100
	cryptoListMax     = 500
	cryptoBodyMax     = 64 << 10
)

// cryptoScope is what a principal may read: everything for an unscoped
// platform caller, else its own tenant.
func cryptoScope(pd AuthPrincipal) cryptoinventory.Scope {
	if tenantBypass(pd) {
		return cryptoinventory.Scope{All: true}
	}
	return cryptoinventory.Scope{Tenant: cryptoTenant(pd.Tenant)}
}

type cryptoAssetView struct {
	cryptoinventory.Asset
	FindingCount int    `json:"finding_count"`
	TopSeverity  string `json:"top_severity,omitempty"`
}

type cryptoRelatedView struct {
	Direction  string `json:"direction"` // out: this asset acts on the other end; in: the other end acts on it
	Relation   string `json:"relation"`
	Type       string `json:"type"`
	ID         string `json:"id"`
	Name       string `json:"name,omitempty"`
	Kind       string `json:"kind,omitempty"`
	Subtype    string `json:"subtype,omitempty"`
	Encryption string `json:"encryption,omitempty"`
	State      string `json:"state,omitempty"`
}

type cryptoAssetDetail struct {
	Asset     cryptoAssetView     `json:"asset"`
	Relations []cryptoRelatedView `json:"relations"`
	Findings  []CryptoFinding     `json:"findings"`
	Source    *cryptoSourceView   `json:"source,omitempty"`
}

type cryptoHandlers struct {
	auth  *Authenticator
	roles *CustomRoleStore
	svc   *CryptoInventoryService
	audit AuditProvider
}

// gate authenticates and authorizes a request, writing the refusal itself. A
// read needs key.manage or report.read (the 1.2 key inventory rule, CLOUD-001);
// a write needs discovery.manage, which the write gate has already checked and
// is checked again here so the handler is safe without it.
func (h *cryptoHandlers) gate(w http.ResponseWriter, r *http.Request, action, resourceType, resourceID string, write bool) (AuthPrincipal, bool) {
	pd, err := h.auth.AuthenticatePrincipalDetails(r, time.Now())
	if err != nil {
		emitAuditEvent(r, h.audit, "", action, resourceType, resourceID, AuditOutcomeDenied)
		writeUnauthorized(w)
		return AuthPrincipal{}, false
	}
	perms, admin := principalPermissions(pd, h.roles)
	allowed := admin || perms["key.manage"] || perms["report.read"]
	if write {
		allowed = admin || perms["discovery.manage"]
	}
	if !allowed {
		emitAuditEvent(r, h.audit, pd.ID, action, resourceType, resourceID, AuditOutcomeDenied)
		if write {
			writeForbidden(w, "discovery.manage permission required")
		} else {
			writeForbidden(w, "key.manage or report.read permission required")
		}
		return AuthPrincipal{}, false
	}
	if h.svc == nil {
		emitAuditEvent(r, h.audit, pd.ID, action, resourceType, resourceID, AuditOutcomeFailure)
		writeServiceUnavailable(w, "crypto inventory unavailable")
		return AuthPrincipal{}, false
	}
	return pd, true
}

func (h *cryptoHandlers) unavailable(w http.ResponseWriter, r *http.Request, pd AuthPrincipal, action, resourceType, resourceID string, err error) {
	logging.Warnf("crypto inventory %s: %v", action, err)
	emitAuditEvent(r, h.audit, pd.ID, action, resourceType, resourceID, AuditOutcomeFailure)
	writeServiceUnavailable(w, "crypto inventory unavailable")
}

func severityRank(s string) int {
	switch s {
	case cryptoinventory.SeverityCritical:
		return 0
	case cryptoinventory.SeverityHigh:
		return 1
	case cryptoinventory.SeverityMedium:
		return 2
	case cryptoinventory.SeverityLow:
		return 3
	default:
		return 4
	}
}

// findingIndex groups findings by asset id; suppressed ones do not count.
func findingIndex(found []CryptoFinding) map[string][]CryptoFinding {
	out := map[string][]CryptoFinding{}
	for _, f := range found {
		out[f.AssetID] = append(out[f.AssetID], f)
	}
	return out
}

func viewOf(a cryptoinventory.Asset, found []CryptoFinding) cryptoAssetView {
	v := cryptoAssetView{Asset: a}
	for _, f := range found {
		if f.Suppressed {
			continue
		}
		v.FindingCount++
		if v.TopSeverity == "" || severityRank(f.Severity) < severityRank(v.TopSeverity) {
			v.TopSeverity = f.Severity
		}
	}
	return v
}

func (h *cryptoHandlers) list(w http.ResponseWriter, r *http.Request) {
	pd, ok := h.gate(w, r, "crypto.assets.list", "crypto_asset", "assets", false)
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	q := r.URL.Query()
	scope := cryptoScope(pd)
	assets, err := h.svc.Store.List(r.Context(), cryptoinventory.Filter{
		Scope: scope, Kind: q.Get("kind"), Subtype: q.Get("subtype"), SourceID: q.Get("source"), Custody: q.Get("custody"),
		Encryption: q.Get("encryption"), Query: q.Get("q"), IncludeRetired: q.Get("state") == "retired" || q.Get("state") == "all",
		AfterID: q.Get("cursor"),
	})
	if err != nil {
		h.unavailable(w, r, pd, "crypto.assets.list", "crypto_asset", "assets", err)
		return
	}
	found, err := h.svc.Findings(r.Context(), scope, time.Now())
	if err != nil {
		h.unavailable(w, r, pd, "crypto.assets.list", "crypto_asset", "assets", err)
		return
	}
	byAsset := findingIndex(found)
	wantCode, wantSeverity := q.Get("finding"), q.Get("severity")
	limit := parseLimit(q.Get("limit"), cryptoListDefault, cryptoListMax)
	views := make([]cryptoAssetView, 0, min(len(assets), limit))
	next := ""
	for _, a := range assets {
		if q.Get("state") == "retired" && a.CurrentlyActive {
			continue
		}
		if wantCode != "" || wantSeverity != "" {
			match := false
			for _, f := range byAsset[a.ID] {
				if !f.Suppressed && (wantCode == "" || f.Code == wantCode || wantCode == "any") && (wantSeverity == "" || f.Severity == wantSeverity) {
					match = true
				}
			}
			if !match {
				continue
			}
		}
		if len(views) == limit {
			next = views[len(views)-1].ID
			break
		}
		views = append(views, viewOf(a, byAsset[a.ID]))
	}
	emitAuditEvent(r, h.audit, pd.ID, "crypto.assets.list", "crypto_asset", "assets", AuditOutcomeSuccess)
	writeJSONData(w, map[string]any{"assets": views, "next_cursor": next})
}

func (h *cryptoHandlers) detail(w http.ResponseWriter, r *http.Request, id string) {
	pd, ok := h.gate(w, r, "crypto.asset.get", "crypto_asset", id, false)
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	scope := cryptoScope(pd)
	asset, err := h.svc.Store.Get(r.Context(), scope, id)
	if errors.Is(err, cryptoinventory.ErrNotFound) {
		emitAuditEvent(r, h.audit, pd.ID, "crypto.asset.get", "crypto_asset", id, AuditOutcomeFailure)
		writeNotFound(w, "crypto asset not found")
		return
	}
	if err != nil {
		h.unavailable(w, r, pd, "crypto.asset.get", "crypto_asset", id, err)
		return
	}
	relations, err := h.svc.Store.Relations(r.Context(), scope, id)
	if err != nil {
		h.unavailable(w, r, pd, "crypto.asset.get", "crypto_asset", id, err)
		return
	}
	found, err := h.svc.Findings(r.Context(), cryptoinventory.Scope{Tenant: asset.Tenant}, time.Now())
	if err != nil {
		h.unavailable(w, r, pd, "crypto.asset.get", "crypto_asset", id, err)
		return
	}
	mine := findingIndex(found)[id]
	if mine == nil {
		mine = []CryptoFinding{}
	}
	detail := cryptoAssetDetail{Asset: viewOf(asset, mine), Findings: mine, Relations: []cryptoRelatedView{}}
	for _, rel := range relations {
		view := cryptoRelatedView{Relation: rel.Relation}
		other, otherType := rel.ToID, rel.ToType
		view.Direction = "out"
		if rel.ToType == cryptoinventory.TypeAsset && rel.ToID == id {
			other, otherType, view.Direction = rel.FromID, rel.FromType, "in"
		}
		view.Type, view.ID = otherType, other
		if otherType == cryptoinventory.TypeAsset {
			if o, err := h.svc.Store.Get(r.Context(), scope, other); err == nil {
				view.Name, view.Kind, view.Subtype, view.Encryption, view.State = o.Name, o.Kind, o.Subtype, o.Encryption, o.State
			}
		}
		detail.Relations = append(detail.Relations, view)
	}
	sort.SliceStable(detail.Relations, func(i, j int) bool {
		a, b := detail.Relations[i], detail.Relations[j]
		if a.Direction != b.Direction {
			return a.Direction > b.Direction
		}
		return a.Name < b.Name
	})
	if src, err := h.svc.Store.GetSource(r.Context(), scope, asset.SourceID); err == nil {
		v := h.sourceView(r.Context(), src)
		detail.Source = &v
	}
	emitAuditEvent(r, h.audit, pd.ID, "crypto.asset.get", "crypto_asset", id, AuditOutcomeSuccess)
	writeJSONData(w, detail)
}

func (h *cryptoHandlers) findings(w http.ResponseWriter, r *http.Request) {
	pd, ok := h.gate(w, r, "crypto.findings.list", "crypto_finding", "findings", false)
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	found, err := h.svc.Findings(r.Context(), cryptoScope(pd), time.Now())
	if err != nil {
		h.unavailable(w, r, pd, "crypto.findings.list", "crypto_finding", "findings", err)
		return
	}
	q := r.URL.Query()
	out := make([]CryptoFinding, 0, len(found))
	for _, f := range found {
		if (q.Get("severity") != "" && f.Severity != q.Get("severity")) || (q.Get("code") != "" && f.Code != q.Get("code")) ||
			(q.Get("suppressed") == "false" && f.Suppressed) || (q.Get("today") == "true" && (!f.Today || f.Suppressed)) {
			continue
		}
		out = append(out, f)
	}
	emitAuditEvent(r, h.audit, pd.ID, "crypto.findings.list", "crypto_finding", "findings", AuditOutcomeSuccess)
	writeJSONData(w, map[string]any{"findings": out, "codes": slices.Concat(cryptoinventory.FindingCodes, cryptoinventory.HostEncryptionFindingCodes)})
}

type cryptoSummary struct {
	GeneratedAt string `json:"generated_at"`
	Preview     bool   `json:"preview"`
	Keys        struct {
		Total      int            `json:"total"`
		ByCustody  map[string]int `json:"by_custody"`
		ByQuantum  map[string]int `json:"by_quantum"`
		NotVisible int            `json:"not_visible"`
	} `json:"keys"`
	Resources struct {
		Total        int            `json:"total"`
		ByEncryption map[string]int `json:"by_encryption"`
		ByCustody    map[string]int `json:"by_custody"`
		BySubtype    map[string]int `json:"by_subtype"`
	} `json:"resources"`
	Secrets struct {
		Total           int `json:"total"`
		RotationEnabled int `json:"rotation_enabled"`
	} `json:"secrets"`
	Findings struct {
		Open       int            `json:"open"`
		Suppressed int            `json:"suppressed"`
		Today      int            `json:"today"`
		BySeverity map[string]int `json:"by_severity"`
		ByCode     map[string]int `json:"by_code"`
	} `json:"findings"`
	Bluetooth struct {
		Adapters       int            `json:"adapters"`
		Bonds          int            `json:"bonds"`
		ByPairingClass map[string]int `json:"by_pairing_class"`
	} `json:"bluetooth"`
	// HostEncryption counts what hosts, databases, clusters and Vault servers
	// show about encryption at rest (W44-13). Volumes are local os and data
	// volumes only, the ones the disk findings judge.
	HostEncryption struct {
		Volumes struct {
			Total       int `json:"total"`
			Encrypted   int `json:"encrypted"`
			Unencrypted int `json:"unencrypted"`
			Unknown     int `json:"unknown"`
		} `json:"volumes"`
		Databases struct {
			Total        int `json:"total"`
			NoEncryption int `json:"no_encryption_at_rest"`
		} `json:"databases"`
		Kubernetes struct {
			Clusters            int `json:"clusters"`
			SecretsNotEncrypted int `json:"secrets_not_encrypted"`
		} `json:"kubernetes"`
		VaultServers int            `json:"vault_servers"`
		BySeverity   map[string]int `json:"findings_by_severity"`
	} `json:"host_encryption"`
	Sources struct {
		Total   int `json:"total"`
		OK      int `json:"ok"`
		Partial int `json:"partial"`
		Failed  int `json:"failed"`
		Pending int `json:"pending"`
	} `json:"sources"`
}

func (h *cryptoHandlers) summary(w http.ResponseWriter, r *http.Request) {
	pd, ok := h.gate(w, r, "crypto.summary", "crypto_asset", "summary", false)
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	scope := cryptoScope(pd)
	assets, err := h.svc.Store.List(r.Context(), cryptoinventory.Filter{Scope: scope})
	if err == nil {
		var found []CryptoFinding
		var sources []cryptoinventory.Source
		if found, err = h.svc.Findings(r.Context(), scope, time.Now()); err == nil {
			if sources, err = h.svc.Store.ListSources(r.Context(), scope); err == nil {
				writeJSONDataAudited(w, r, h.audit, pd.ID, "crypto.summary", buildCryptoSummary(assets, found, sources, time.Now()))
				return
			}
		}
	}
	h.unavailable(w, r, pd, "crypto.summary", "crypto_asset", "summary", err)
}

func writeJSONDataAudited(w http.ResponseWriter, r *http.Request, audit AuditProvider, principal, action string, v any) {
	emitAuditEvent(r, audit, principal, action, "crypto_asset", "summary", AuditOutcomeSuccess)
	writeJSONData(w, v)
}

func buildCryptoSummary(assets []cryptoinventory.Asset, found []CryptoFinding, sources []cryptoinventory.Source, now time.Time) cryptoSummary {
	var s cryptoSummary
	s.GeneratedAt, s.Preview = now.UTC().Format(time.RFC3339), true
	s.Keys.ByCustody, s.Keys.ByQuantum = map[string]int{}, map[string]int{}
	s.Resources.ByEncryption, s.Resources.ByCustody, s.Resources.BySubtype = map[string]int{}, map[string]int{}, map[string]int{}
	s.Findings.BySeverity, s.Findings.ByCode = map[string]int{}, map[string]int{}
	s.Bluetooth.ByPairingClass = map[string]int{}
	s.HostEncryption.BySeverity = map[string]int{}
	for _, c := range cryptoinventory.BondPairingClasses {
		s.Bluetooth.ByPairingClass[c] = 0
	}
	for _, a := range assets {
		switch a.Kind {
		case cryptoinventory.KindRadioLink:
			switch a.Subtype {
			case cryptoinventory.SubtypeBTAdapter:
				s.Bluetooth.Adapters++
			case cryptoinventory.SubtypeBTBond:
				s.Bluetooth.Bonds++
				s.Bluetooth.ByPairingClass[cryptoinventory.BondPairingClass(a.Attributes)]++
			}
		case cryptoinventory.KindKey:
			s.Keys.Total++
			if a.State == cryptoinventory.StateNotVisible {
				s.Keys.NotVisible++
				continue
			}
			s.Keys.ByCustody[orUnknown(a.Custody)]++
			s.Keys.ByQuantum[orUnknown(a.PQCReadiness)]++
		case cryptoinventory.KindResource:
			countHostEncryption(&s, a)
			s.Resources.Total++
			s.Resources.ByEncryption[orUnknown(a.Encryption)]++
			s.Resources.ByCustody[orUnknown(a.Custody)]++
			s.Resources.BySubtype[orUnknown(a.Subtype)]++
		case cryptoinventory.KindSecret:
			s.Secrets.Total++
			if a.RotationEnabled != nil && *a.RotationEnabled {
				s.Secrets.RotationEnabled++
			}
		}
	}
	for _, f := range found {
		if f.Suppressed {
			s.Findings.Suppressed++
			continue
		}
		s.Findings.Open++
		s.Findings.BySeverity[f.Severity]++
		s.Findings.ByCode[f.Code]++
		if hostEncryptionCodes[f.Code] {
			s.HostEncryption.BySeverity[f.Severity]++
			if f.Code == cryptoinventory.FindingK8sSecretsNotEncrypted {
				s.HostEncryption.Kubernetes.SecretsNotEncrypted++
			}
		}
		if f.Today {
			s.Findings.Today++
		}
	}
	s.Sources.Total = len(sources)
	for _, src := range sources {
		switch src.LastStatus {
		case cryptoinventory.StatusOK:
			s.Sources.OK++
		case cryptoinventory.StatusPartial:
			s.Sources.Partial++
		case cryptoinventory.StatusFailed:
			s.Sources.Failed++
		default:
			s.Sources.Pending++
		}
	}
	return s
}

var hostEncryptionCodes = func() map[string]bool {
	m := map[string]bool{}
	for _, c := range cryptoinventory.HostEncryptionFindingCodes {
		m[c] = true
	}
	return m
}()

// countHostEncryption tallies one resource into the host encryption block.
// Databases without native encryption count from the finding's own facts, so
// the number matches db.unencrypted_at_rest and an unknown is never counted.
func countHostEncryption(s *cryptoSummary, a cryptoinventory.Asset) {
	h := &s.HostEncryption
	switch {
	case a.Subtype == cryptoinventory.SubtypeHostVolume:
		role, _ := a.Attributes["role"].(string)
		if notLocal, _ := a.Attributes["not_local"].(bool); notLocal || (role != hostcrypto.RoleOS && role != hostcrypto.RoleData) {
			return
		}
		h.Volumes.Total++
		switch a.Encryption {
		case cryptoinventory.EncryptionNone:
			h.Volumes.Unencrypted++
		case "", cryptoinventory.EncryptionUnknown:
			h.Volumes.Unknown++
		default:
			h.Volumes.Encrypted++
		}
	case strings.HasPrefix(a.Subtype, "db-"):
		h.Databases.Total++
		if native, _ := a.Attributes["native_encryption"].(string); native == hostcrypto.NativeOff {
			if vol, _ := a.Attributes["volume_encryption"].(string); vol == cryptoinventory.EncryptionNone {
				h.Databases.NoEncryption++
			}
		}
	case a.Subtype == cryptoinventory.SubtypeK8sClusterAsset:
		h.Kubernetes.Clusters++
	case a.Subtype == cryptoinventory.SubtypeVaultServer:
		h.VaultServers++
	}
}

type cryptoPolicyView struct {
	cryptopolicy.Settings
	Profiles []string `json:"profiles"`
}

func (h *cryptoHandlers) policy(w http.ResponseWriter, r *http.Request) {
	write := r.Method == http.MethodPut
	action := "crypto.policy.get"
	if write {
		action = "crypto.policy.update"
	}
	pd, ok := h.gate(w, r, action, "crypto_policy", "policy", false)
	if !ok {
		return
	}
	tenant := cryptoTenant(pd.Tenant)
	current, err := h.svc.Store.Policy(r.Context(), tenant)
	if err != nil {
		h.unavailable(w, r, pd, action, "crypto_policy", "policy", err)
		return
	}
	profiles := []string{cryptopolicy.ProfileNIST2030, cryptopolicy.ProfileCNSA20}
	switch r.Method {
	case http.MethodGet:
		emitAuditEvent(r, h.audit, pd.ID, action, "crypto_policy", "policy", AuditOutcomeSuccess)
		writeJSONData(w, cryptoPolicyView{Settings: current, Profiles: profiles})
	case http.MethodPut:
		// Changing what counts as a finding is an administrator's decision.
		if _, admin := principalPermissions(pd, h.roles); !admin {
			emitAuditEvent(r, h.audit, pd.ID, action, "crypto_policy", "policy", AuditOutcomeDenied)
			writeForbidden(w, "administrator role required")
			return
		}
		var next cryptopolicy.Settings
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, cryptoBodyMax))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&next); err != nil {
			if rejectOversizeBody(w, err) {
				return
			}
			emitAuditEvent(r, h.audit, pd.ID, action, "crypto_policy", "policy", AuditOutcomeFailure)
			writeBadRequestJSON(w, "invalid request body")
			return
		}
		if err := h.svc.Store.SetPolicy(r.Context(), tenant, next, pd.ID, time.Now()); err != nil {
			emitAuditEvent(r, h.audit, pd.ID, action, "crypto_policy", "policy", AuditOutcomeFailure)
			if strings.Contains(err.Error(), "must be") {
				writeBadRequestJSON(w, err.Error())
				return
			}
			h.unavailable(w, r, pd, action, "crypto_policy", "policy", err)
			return
		}
		summary, _ := json.Marshal(map[string]any{"from": current, "to": next})
		emitAuditEventDetail(r, h.audit, pd.ID, action, "crypto_policy", "policy", AuditOutcomeSuccess, string(summary))
		writeJSONData(w, cryptoPolicyView{Settings: next, Profiles: profiles})
	default:
		writeMethodNotAllowed(w, http.MethodGet+", "+http.MethodPut)
	}
}

// registerCryptoHandlers mounts the crypto inventory API (W41-08). svc may be
// nil: every route then answers 503 after authenticating.
func registerCryptoHandlers(mux *http.ServeMux, auth *Authenticator, roles *CustomRoleStore, svc *CryptoInventoryService, audit AuditProvider) {
	h := &cryptoHandlers{auth: auth, roles: roles, svc: svc, audit: audit}
	mux.HandleFunc("/api/v1/crypto/assets", h.list)
	mux.HandleFunc("/api/v1/crypto/assets/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/crypto/assets/")
		if id == "" || strings.Contains(id, "/") {
			writeNotFound(w, "crypto asset not found")
			return
		}
		h.detail(w, r, id)
	})
	mux.HandleFunc("/api/v1/crypto/findings", h.findings)
	mux.HandleFunc("/api/v1/crypto/summary", h.summary)
	mux.HandleFunc("/api/v1/crypto/policy", h.policy)
	h.registerSources(mux)
}
