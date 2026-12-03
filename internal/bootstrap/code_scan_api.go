// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"kryptkeeper/internal/codeinventory"
	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
)

// W42-12 (D-346): the code scan upload and the read API behind the Code page.
// Only finding metadata arrives here; the body has no field for source text
// and the store keeps none.

const (
	// RoleCodeScanner is the role of a CI upload key. It holds no permission of
	// its own: the scope below is the whole of its power, and the scope opens
	// POST /api/v1/code/scans and nothing else.
	RoleCodeScanner = "code-scanner"
	// ScopeCodeScanUpload is the one scope a code-scanner key carries.
	ScopeCodeScanUpload = "code-scan:upload"

	permCodeScanUpload = "code_scan.upload"

	codeScanBodyMax     = 20 << 20
	codeScanMaxFindings = 20000
	codeScanRateLimit   = 30
	codeScanListMax     = 50

	// codeGitHostsEnv lists the self-hosted Git hosts (such as Forgejo) whose
	// repositories the console may link to. Unset: any host.
	codeGitHostsEnv = "KRYPTKEEPER_CODE_GIT_HOSTS"
)

// checkCodeScannerKey refuses a key that mixes the upload scope with any other
// scope or role. A single-purpose key is what makes "the scope opens no other
// route" checkable: a leaked CI secret can add findings for its own tenant and
// do nothing else.
func checkCodeScannerKey(role string, scopes []string) error {
	isScanner := strings.TrimSpace(role) == RoleCodeScanner
	hasUpload := false
	for _, s := range scopes {
		if strings.TrimSpace(s) == ScopeCodeScanUpload {
			hasUpload = true
		}
	}
	switch {
	case !isScanner && !hasUpload:
		return nil
	case isScanner && hasUpload && len(scopes) == 1:
		return nil
	default:
		return errors.New("the " + ScopeCodeScanUpload + " scope and the " + RoleCodeScanner +
			" role belong together and nothing else: a CI upload key carries that one scope under that one role, so a leaked key can only add findings")
	}
}

// uploadRequest is the scanner's JSON result (schema 1) plus the repository the
// CI knows. Unknown fields are refused.
type uploadRequest struct {
	codescan.Result
	Repository uploadRepository `json:"repository"`
}

type uploadRepository struct {
	URL           string `json:"url"`
	Commit        string `json:"commit"`
	Ref           string `json:"ref"`
	DefaultBranch bool   `json:"default_branch"`
}

var (
	commitRe   = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)
	hostRe     = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	repoPartRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	scpLikeRe  = regexp.MustCompile(`^[^/@:\s]+@([^/:\s]+):(.+)$`)
)

// normalizeRepositoryURL reduces a clone or web URL to host/owner/name.
func normalizeRepositoryURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 512 {
		return "", errors.New("repository.url is required and at most 512 bytes")
	}
	if strings.ContainsAny(raw, "?#") {
		return "", errors.New("repository.url must not carry a query or fragment")
	}
	if m := scpLikeRe.FindStringSubmatch(raw); m != nil && !strings.Contains(raw, "://") {
		raw = "ssh://" + m[1] + "/" + m[2]
	} else if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", errors.New("repository.url is not a valid URL")
	}
	host := strings.ToLower(u.Hostname())
	if !hostRe.MatchString(host) {
		return "", errors.New("repository.url has an invalid host")
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if n := len(parts); n > 0 {
		parts[n-1] = strings.TrimSuffix(parts[n-1], ".git")
	}
	if len(parts) < 2 {
		return "", errors.New("repository.url needs an owner and a name")
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." || !repoPartRe.MatchString(p) {
			return "", errors.New("repository.url has an invalid path")
		}
	}
	return host + "/" + strings.Join(parts, "/"), nil
}

// findingSubtype is the code_usage subtype a finding is stored under.
func findingSubtype(f codescan.Finding) string {
	switch {
	case f.Code == cryptoinventory.CodePrivateKeyCommitted:
		return codeinventory.SubtypePrivateKey
	case strings.HasPrefix(f.Code, "code.dependency_"):
		return codeinventory.SubtypeDependency
	case f.RuleID == "KK0304": // a certificate signed with a broken hash
		return codeinventory.SubtypeCertificate
	default:
		return codeinventory.SubtypeAPICall
	}
}

func printable(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

// scanInputFrom validates the upload and maps it. Every refusal names a field
// and never echoes a value.
func scanInputFrom(req uploadRequest, pd AuthPrincipal, now time.Time) (codeinventory.ScanInput, error) {
	var zero codeinventory.ScanInput
	if req.SchemaVersion != codescan.SchemaVersion {
		return zero, fmt.Errorf("schema_version must be %d", codescan.SchemaVersion)
	}
	if len(req.Findings) > codeScanMaxFindings {
		return zero, fmt.Errorf("findings: at most %d per upload", codeScanMaxFindings)
	}
	repo, err := normalizeRepositoryURL(req.Repository.URL)
	if err != nil {
		return zero, err
	}
	if !commitRe.MatchString(req.Repository.Commit) {
		return zero, errors.New("repository.commit must be 7 to 64 hex characters")
	}
	if ref := req.Repository.Ref; ref == "" || len(ref) > 255 || !printable(ref) {
		return zero, errors.New("repository.ref is required, at most 255 bytes and printable")
	}
	for _, v := range []struct{ name, val string }{
		{"scanner_version", req.ScannerVersion}, {"ruleset_version", req.RulesetVersion}, {"profile", req.Profile},
	} {
		if v.val == "" || len(v.val) > 64 || !printable(v.val) {
			return zero, fmt.Errorf("%s is required, at most 64 bytes and printable", v.name)
		}
	}
	in := codeinventory.ScanInput{
		Tenant: cryptoTenant(pd.Tenant), APIKeyID: pd.Kid, Repository: repo,
		Commit: strings.ToLower(req.Repository.Commit), Ref: req.Repository.Ref, DefaultBranch: req.Repository.DefaultBranch,
		Partial: req.Summary.Partial, ScannerVersion: req.ScannerVersion, RulesetVersion: req.RulesetVersion,
		Profile: req.Profile, At: now,
		Findings: make([]codeinventory.FindingInput, 0, len(req.Findings)),
	}
	for _, f := range req.Findings {
		fi := codeinventory.FindingInput{
			Fingerprint: f.Fingerprint, Code: f.Code, RuleID: f.RuleID, Severity: f.Severity, Confidence: f.Confidence,
			Path: f.Path, Line: f.Line, Language: f.Language, Algorithm: f.Algorithm, Mode: f.Mode, Curve: f.Curve,
			KeyBits: f.KeyBits, Subtype: findingSubtype(f), SPKISHA256: f.SPKISHA256, New: f.BaselineState == codescan.BaselineNew,
		}
		if f.Suppression != nil {
			fi.Suppressed, fi.SuppressionReason = true, f.Suppression.Reason
		}
		in.Findings = append(in.Findings, fi)
	}
	return in, nil
}

type codeHandlers struct {
	crypto *cryptoHandlers
	auth   *Authenticator
	roles  *CustomRoleStore
	svc    *CryptoInventoryService
	audit  AuditProvider

	once  sync.Once
	store *codeinventory.Store
	err   error

	// connOnce opens the Git connection store the repository list reads its
	// scan mode from (W45-06).
	connOnce  sync.Once
	linkConns *codeinventory.ConnectionStore
	connErr   error
}

// codeStore opens the code scan store on the crypto inventory's database the
// first time it is needed.
func (h *codeHandlers) codeStore() (*codeinventory.Store, error) {
	h.once.Do(func() {
		db, postgres := h.svc.Store.Handle()
		s := codeinventory.NewStore(db, postgres, h.svc.Store)
		if err := s.EnsureSchema(context.Background()); err != nil {
			h.err = err
			return
		}
		h.store = s
	})
	return h.store, h.err
}

// registerCodeScanHandlers mounts the upload and read API. svc may be nil:
// every route then answers 503 after authenticating.
func registerCodeScanHandlers(mux *http.ServeMux, auth *Authenticator, roles *CustomRoleStore, svc *CryptoInventoryService, audit AuditProvider, opts codeScanOptions) {
	h := &codeHandlers{
		crypto: &cryptoHandlers{auth: auth, roles: roles, svc: svc, audit: audit},
		auth:   auth, roles: roles, svc: svc, audit: audit,
	}
	(&codeConnections{codeHandlers: h, opts: opts}).register(mux)
	mux.Handle("/api/v1/code/scans", rateLimitByPrincipal(auth, "code-scan-upload", codeScanRateLimit, rateLimitWindow, http.HandlerFunc(h.upload)))
	mux.HandleFunc("/api/v1/code/repositories", h.listRepositories)
	mux.HandleFunc("/api/v1/code/repositories/", func(w http.ResponseWriter, r *http.Request) {
		tail := strings.TrimPrefix(r.URL.Path, "/api/v1/code/repositories/")
		id, rest, _ := strings.Cut(tail, "/")
		switch {
		case id == "" || (rest != "" && rest != "scans") || strings.Contains(rest, "/"):
			writeNotFound(w, "code repository not found")
		case rest == "scans":
			h.listScans(w, r, id)
		default:
			h.getRepository(w, r, id)
		}
	})
}

// upload is POST /api/v1/code/scans.
func (h *codeHandlers) upload(w http.ResponseWriter, r *http.Request) {
	const action, resType = "code_scan.upload", "code_repository"
	pd, err := h.auth.AuthenticatePrincipalDetails(r, time.Now())
	if err != nil {
		emitAuditEvent(r, h.audit, "", action, resType, "scans", AuditOutcomeDenied)
		writeUnauthorized(w)
		return
	}
	perms, admin := principalPermissions(pd, h.roles)
	if !admin && !perms[permCodeScanUpload] {
		emitAuditEvent(r, h.audit, pd.ID, action, resType, "scans", AuditOutcomeDenied)
		writeForbidden(w, permCodeScanUpload+" permission required")
		return
	}
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	if h.svc == nil {
		emitAuditEvent(r, h.audit, pd.ID, action, resType, "scans", AuditOutcomeFailure)
		writeServiceUnavailable(w, "code inventory unavailable")
		return
	}
	var req uploadRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, codeScanBodyMax))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		emitAuditEvent(r, h.audit, pd.ID, action, resType, "scans", AuditOutcomeFailure)
		if !rejectOversizeBody(w, err) {
			writeBadRequestJSON(w, "invalid request body")
		}
		return
	}
	in, err := scanInputFrom(req, pd, time.Now())
	if err != nil {
		emitAuditEvent(r, h.audit, pd.ID, action, resType, "scans", AuditOutcomeFailure)
		writeBadRequestJSON(w, err.Error())
		return
	}
	store, err := h.codeStore()
	var rec codeinventory.ScanRecord
	if err == nil {
		rec, err = store.Ingest(r.Context(), in)
	}
	switch {
	case errors.Is(err, codeinventory.ErrInvalidScan):
		emitAuditEvent(r, h.audit, pd.ID, action, resType, "scans", AuditOutcomeFailure)
		writeBadRequestJSON(w, err.Error())
		return
	case err != nil:
		h.crypto.unavailable(w, r, pd, action, resType, "scans", err)
		return
	}
	detail, _ := json.Marshal(map[string]any{
		"repository": in.Repository, "commit": in.Commit, "ref": in.Ref, "default_branch": in.DefaultBranch,
		"findings_total": rec.FindingsTotal, "findings_new": rec.FindingsNew, "key_matches": rec.KeyMatches, "outcome": rec.Outcome,
	})
	emitAuditEventDetail(r, h.audit, pd.ID, action, resType, rec.SourceID, AuditOutcomeSuccess, string(detail))
	writeJSONStatus(w, http.StatusCreated, struct {
		Data map[string]any `json:"data"`
	}{Data: map[string]any{
		"scan_id": rec.ID, "outcome": rec.Outcome, "findings_total": rec.FindingsTotal,
		"findings_new": rec.FindingsNew, "key_matches": rec.KeyMatches,
	}})
}

type codeScanView struct {
	ID              string         `json:"id"`
	Commit          string         `json:"commit"`
	Ref             string         `json:"ref"`
	DefaultBranch   bool           `json:"default_branch"`
	CreatedAt       string         `json:"created_at"`
	Outcome         string         `json:"outcome"`
	Profile         string         `json:"profile"`
	Partial         bool           `json:"partial"`
	ScannerVersion  string         `json:"scanner_version"`
	RulesetVersion  string         `json:"ruleset_version"`
	FindingsTotal   int            `json:"findings_total"`
	FindingsNew     int            `json:"findings_new"`
	Counts          map[string]int `json:"counts"`
	NewFingerprints []string       `json:"new_fingerprints"`
}

func scanView(s codeinventory.ScanRecord) codeScanView {
	v := codeScanView{
		ID: s.ID, Commit: s.Commit, Ref: s.Ref, DefaultBranch: s.DefaultBranch, CreatedAt: s.CreatedAt, Outcome: s.Outcome,
		Profile: s.Profile, Partial: s.Partial, ScannerVersion: s.ScannerVersion, RulesetVersion: s.RulesetVersion,
		FindingsTotal: s.FindingsTotal, FindingsNew: s.FindingsNew, Counts: s.Counts, NewFingerprints: s.NewFingerprints,
	}
	if v.Counts == nil {
		v.Counts = map[string]int{}
	}
	if v.NewFingerprints == nil {
		v.NewFingerprints = []string{}
	}
	return v
}

type codeRepositoryView struct {
	ID         string        `json:"id"`
	Repository string        `json:"repository"`
	WebBase    string        `json:"web_base,omitempty"`
	LastScan   *codeScanView `json:"last_scan"`
	// Counts are the unsuppressed findings of the inventory as the default
	// branch left it, by severity, not those of the latest scan (which may be
	// a feature branch).
	Counts            map[string]int `json:"counts"`
	QuantumVulnerable int            `json:"quantum_vulnerable"`
	ProfileDiffers    bool           `json:"profile_differs"`
	TenantProfile     string         `json:"tenant_profile"`
	// W45-06: how the repository is scanned. last_upload is the newest
	// pipeline upload, last_scheduled the newest hub-scheduled scan.
	ScanMode      string `json:"scan_mode"`
	ConnectionID  string `json:"connection_id,omitempty"`
	LastUpload    string `json:"last_upload,omitempty"`
	LastScheduled string `json:"last_scheduled,omitempty"`
}

// webBase derives the Git host link of a normalised repository. GitHub, GitLab
// and the configured self-hosted hosts only; with none configured, any host.
func webBase(repository string) string {
	host, path, ok := strings.Cut(repository, "/")
	if !ok {
		return ""
	}
	allowed := host == "github.com" || host == "gitlab.com"
	configured := false
	for _, h := range strings.Split(os.Getenv(codeGitHostsEnv), ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			configured = true
			allowed = allowed || h == host
		}
	}
	if !allowed && configured {
		return ""
	}
	return "https://" + host + "/" + path
}

func (h *codeHandlers) repositoryView(r *http.Request, store *codeinventory.Store, modes *scanModes, scope cryptoinventory.Scope, repo codeinventory.Repository, policy map[string]string) (codeRepositoryView, error) {
	v := codeRepositoryView{ID: repo.SourceID, Repository: repo.Name, WebBase: webBase(repo.Name), Counts: map[string]int{}}
	if repo.LastScan != nil {
		s := scanView(*repo.LastScan)
		v.LastScan = &s
	}
	assets, err := h.svc.Store.List(r.Context(), cryptoinventory.Filter{Scope: scope, Kind: cryptoinventory.KindCodeUsage, SourceID: repo.SourceID})
	if err != nil {
		return v, err
	}
	for _, a := range assets {
		if suppressed, _ := a.Attributes["suppressed"].(bool); !suppressed {
			sev, _ := a.Attributes["severity"].(string)
			v.Counts[sev]++
		}
		if a.PQCReadiness == cryptopolicy.Vulnerable {
			v.QuantumVulnerable++
		}
	}
	profile, ok := policy[repo.Tenant]
	if !ok {
		settings, err := h.svc.Store.Policy(r.Context(), repo.Tenant)
		if err != nil {
			return v, err
		}
		profile = settings.Profile
		policy[repo.Tenant] = profile
	}
	v.TenantProfile = profile
	v.ProfileDiffers = repo.LastScan != nil && repo.LastScan.Profile != profile
	mode, err := modes.of(r.Context(), store, repo)
	if err != nil {
		return v, err
	}
	v.ScanMode, v.ConnectionID, v.LastUpload, v.LastScheduled = mode.Mode, mode.ConnectionID, mode.LastUpload, mode.LastScheduled
	return v, nil
}

func (h *codeHandlers) readGate(w http.ResponseWriter, r *http.Request, action, id string) (AuthPrincipal, *codeinventory.Store, bool) {
	pd, ok := h.crypto.gate(w, r, action, "code_repository", id, false)
	if !ok {
		return pd, nil, false
	}
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return pd, nil, false
	}
	store, err := h.codeStore()
	if err != nil {
		h.crypto.unavailable(w, r, pd, action, "code_repository", id, err)
		return pd, nil, false
	}
	return pd, store, true
}

func (h *codeHandlers) listRepositories(w http.ResponseWriter, r *http.Request) {
	const action = "code_repository.list"
	pd, store, ok := h.readGate(w, r, action, "repositories")
	if !ok {
		return
	}
	scope := cryptoScope(pd)
	repos, err := store.Repositories(r.Context(), scope)
	views := make([]codeRepositoryView, 0, len(repos))
	policy, modes := map[string]string{}, h.newScanModes()
	for i := 0; err == nil && i < len(repos); i++ {
		var v codeRepositoryView
		if v, err = h.repositoryView(r, store, modes, scope, repos[i], policy); err == nil {
			views = append(views, v)
		}
	}
	if err != nil {
		h.crypto.unavailable(w, r, pd, action, "code_repository", "repositories", err)
		return
	}
	emitAuditEvent(r, h.audit, pd.ID, action, "code_repository", "repositories", AuditOutcomeSuccess)
	writeJSONData(w, views)
}

// findRepository returns the repository id names inside scope; another
// tenant's id is indistinguishable from an unknown one.
func findRepository(repos []codeinventory.Repository, id string) (codeinventory.Repository, bool) {
	for _, r := range repos {
		if r.SourceID == id {
			return r, true
		}
	}
	return codeinventory.Repository{}, false
}

func (h *codeHandlers) getRepository(w http.ResponseWriter, r *http.Request, id string) {
	const action = "code_repository.get"
	pd, store, ok := h.readGate(w, r, action, id)
	if !ok {
		return
	}
	scope := cryptoScope(pd)
	repos, err := store.Repositories(r.Context(), scope)
	if err != nil {
		h.crypto.unavailable(w, r, pd, action, "code_repository", id, err)
		return
	}
	repo, found := findRepository(repos, id)
	if !found {
		emitAuditEvent(r, h.audit, pd.ID, action, "code_repository", id, AuditOutcomeFailure)
		writeNotFound(w, "code repository not found")
		return
	}
	v, err := h.repositoryView(r, store, h.newScanModes(), scope, repo, map[string]string{})
	if err != nil {
		h.crypto.unavailable(w, r, pd, action, "code_repository", id, err)
		return
	}
	emitAuditEvent(r, h.audit, pd.ID, action, "code_repository", id, AuditOutcomeSuccess)
	writeJSONData(w, v)
}

func (h *codeHandlers) listScans(w http.ResponseWriter, r *http.Request, id string) {
	const action = "code_repository.scans"
	pd, store, ok := h.readGate(w, r, action, id)
	if !ok {
		return
	}
	scope := cryptoScope(pd)
	repos, err := store.Repositories(r.Context(), scope)
	if err != nil {
		h.crypto.unavailable(w, r, pd, action, "code_repository", id, err)
		return
	}
	if _, found := findRepository(repos, id); !found {
		emitAuditEvent(r, h.audit, pd.ID, action, "code_repository", id, AuditOutcomeFailure)
		writeNotFound(w, "code repository not found")
		return
	}
	scans, err := store.Scans(r.Context(), scope, id, codeScanListMax)
	if err != nil {
		h.crypto.unavailable(w, r, pd, action, "code_repository", id, err)
		return
	}
	views := make([]codeScanView, 0, len(scans))
	for _, s := range scans {
		views = append(views, scanView(s))
	}
	emitAuditEvent(r, h.audit, pd.ID, action, "code_repository", id, AuditOutcomeSuccess)
	writeJSONData(w, views)
}
