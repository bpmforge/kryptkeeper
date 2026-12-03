// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"kryptkeeper/internal/codeinventory"
	"kryptkeeper/internal/codescan/upload"
	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/gitprovider"
)

// canary is a distinctive token: no response, audit row, log line or stored
// connection row may carry it.
const canary = "ghp_CANARY0123456789abcdefTOKENvalue"

// memCreds is a tenant-aware in-memory credential store.
type memCreds struct {
	mu        sync.Mutex
	meta      map[string]OutboundCredentialMeta
	secret    map[string][]byte
	createErr error
}

func newMemCreds() *memCreds {
	return &memCreds{meta: map[string]OutboundCredentialMeta{}, secret: map[string][]byte{}}
}
func (m *memCreds) EnsureSchema(context.Context) error { return nil }
func (m *memCreds) Create(_ context.Context, id, name, typ, tenant string, plain []byte) (OutboundCredentialMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.createErr != nil {
		return OutboundCredentialMeta{}, m.createErr
	}
	meta := OutboundCredentialMeta{ID: id, Name: name, CredentialType: typ, Tenant: tenant}
	m.meta[id], m.secret[id] = meta, append([]byte(nil), plain...)
	return meta, nil
}
func (m *memCreds) Get(_ context.Context, id string) (OutboundCredentialMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if meta, ok := m.meta[id]; ok {
		return meta, nil
	}
	return OutboundCredentialMeta{}, errOutboundCredentialNotFound
}
func (m *memCreds) List(context.Context) ([]OutboundCredentialMeta, error) { return nil, nil }
func (m *memCreds) Delete(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.meta[id]; !ok {
		return errOutboundCredentialNotFound
	}
	delete(m.meta, id)
	delete(m.secret, id)
	return nil
}
func (m *memCreds) Resolve(_ context.Context, id string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.secret[id]; ok {
		return append([]byte(nil), s...), nil
	}
	return nil, errOutboundCredentialNotFound
}
func (m *memCreds) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.meta)
}

// fakeProvider answers the connection test.
type fakeProvider struct {
	info    gitprovider.TokenInfo
	repos   map[string][]gitprovider.Repo
	listErr error
	gotCfg  gitprovider.Config
}

func (f *fakeProvider) ListRepos(_ context.Context, owner string, _ int) ([]gitprovider.Repo, error) {
	return f.repos[owner], f.listErr
}
func (f *fakeProvider) HeadCommit(context.Context, string, string) (string, error) { return "", nil }
func (f *fakeProvider) Archive(context.Context, string, string) (io.ReadCloser, error) {
	return nil, errors.New("not used")
}
func (f *fakeProvider) TokenInfo(context.Context) (gitprovider.TokenInfo, error) { return f.info, nil }

type fakeEnqueuer struct {
	err   error
	calls []string
	store *codeinventory.JobStore
}

func (f *fakeEnqueuer) EnqueueNow(ctx context.Context, tenant, id, repo string) ([]codeinventory.Job, error) {
	f.calls = append(f.calls, tenant+"/"+id+"/"+repo)
	if f.err != nil {
		return nil, f.err
	}
	j, err := f.store.Enqueue(ctx, tenant, codeinventory.JobInput{ConnectionID: id, Repo: "acme/svc"}, time.Now())
	return []codeinventory.Job{j}, err
}

type connEnv struct {
	*codeScanEnv
	creds    *memCreds
	provider *fakeProvider
	enq      *fakeEnqueuer
	acme     string // admin tokens
	globex   string
	viewer   string
	scanner  string
	logs     *bytes.Buffer
}

func newConnEnv(t *testing.T, enabled bool) *connEnv {
	t.Helper()
	if enabled {
		t.Setenv(codeScanEnabledDef.EnvVar, "true")
	} else {
		t.Setenv(codeScanEnabledDef.EnvVar, "")
	}
	e := newCodeScanEnv(t)
	c := &connEnv{codeScanEnv: e, creds: newMemCreds(), logs: &bytes.Buffer{}}
	e.svc.creds = c.creds
	c.provider = &fakeProvider{repos: map[string][]gitprovider.Repo{"acme": {
		{FullName: "acme/svc"}, {FullName: "acme/old", Archived: true}, {FullName: "acme/fork", Fork: true},
	}}}
	// Rebuild the mux with the fakes: newCodeScanEnv mounted the routes without them.
	auth := NewAuthenticatorFromEnv()
	roles, _ := newCustomRoleStore(t)
	mux := http.NewServeMux()
	registerAuthHandlers(mux, auth, e.audit)
	registerCryptoHandlers(mux, auth, roles, e.svc, e.audit)
	_, jobs, err := (&codeConnections{codeHandlers: &codeHandlers{svc: e.svc}}).stores()
	if err != nil {
		t.Fatal(err)
	}
	c.enq = &fakeEnqueuer{store: jobs}
	registerCodeScanHandlers(mux, auth, roles, e.svc, e.audit, codeScanOptions{
		Enqueuer: c.enq,
		NewClient: func(cfg gitprovider.Config) (gitprovider.Client, error) {
			c.provider.gotCfg = cfg
			return c.provider, nil
		},
	})
	e.gate = withWriteAuthorization(mux, auth, roles, e.audit)
	e.srv = httptest.NewServer(e.gate)
	t.Cleanup(e.srv.Close)
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(c.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	mustMint := func(tenant, role string, scopes []string) string {
		tok, rec := e.mint(tenant, role, scopes)
		if tok == "" {
			t.Fatalf("mint %s/%s: %d %s", tenant, role, rec.Code, rec.Body.String())
		}
		return tok
	}
	c.acme = mustMint("acme", "pki-admin", []string{"*"})
	c.globex = mustMint("globex", "pki-admin", []string{"*"})
	c.viewer = mustMint("acme", "viewer", nil)
	c.scanner = mustMint("acme", RoleCodeScanner, []string{ScopeCodeScanUpload})
	return c
}

func (c *connEnv) create(tok string, body map[string]any) *httptest.ResponseRecorder {
	return c.do(tok, http.MethodPost, "/api/v1/code/connections", body)
}

func validBody(name string) map[string]any {
	return map[string]any{"name": name, "provider": "github", "owners": []string{"acme"}, "token": canary}
}

func (c *connEnv) auditDump() string {
	b, _ := json.Marshal(c.audit.since(0))
	return string(b)
}

// assertNoCanary checks everything an operator or an attacker could read.
func (c *connEnv) assertNoCanary(t *testing.T, responses ...string) {
	t.Helper()
	for i, r := range responses {
		if strings.Contains(r, canary) {
			t.Errorf("response %d carries the token", i)
		}
	}
	if strings.Contains(c.auditDump(), canary) {
		t.Error("an audit row carries the token")
	}
	if strings.Contains(c.logs.String(), canary) {
		t.Error("a log line carries the token")
	}
	db, _ := c.svc.Store.Handle()
	rows, err := db.Query(`SELECT name || provider || base_url || credential_ref || owners || include_patterns || exclude_patterns FROM git_connections`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		if strings.Contains(s, canary) {
			t.Error("git_connections row carries the token")
		}
	}
}

type connData struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	CredentialRef string   `json:"credential_ref"`
	Owners        []string `json:"owners"`
	Schedule      string   `json:"schedule"`
	Enabled       bool     `json:"enabled"`
	MaxRepos      int      `json:"max_repos"`
	Repositories  []any    `json:"repositories"`
}

func TestCodeConnectionsFeatureOff(t *testing.T) {
	c := newConnEnv(t, false)
	routes := []struct{ method, path string }{
		{"GET", "/api/v1/code/connections"}, {"POST", "/api/v1/code/connections"},
		{"GET", "/api/v1/code/connections/x"}, {"PATCH", "/api/v1/code/connections/x"}, {"DELETE", "/api/v1/code/connections/x"},
		{"POST", "/api/v1/code/connections/x/test"}, {"POST", "/api/v1/code/connections/x/scan"}, {"GET", "/api/v1/code/jobs"},
	}
	for _, rt := range routes {
		before := c.audit.count()
		rec := c.do(c.acme, rt.method, rt.path, "{}")
		if rec.Code != http.StatusNotImplemented || !strings.Contains(rec.Body.String(), "not_supported") {
			t.Errorf("%s %s with the flag off: %d %s", rt.method, rt.path, rec.Code, rec.Body.String())
		}
		if len(c.audit.since(before)) == 0 {
			t.Errorf("%s %s left no audit row", rt.method, rt.path)
		}
		// Authorization comes first: a caller without the permission learns nothing of the flag.
		for name, tok := range map[string]string{"scanner": c.scanner, "none": "bogus"} {
			if rec := c.do(tok, rt.method, rt.path, "{}"); rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
				t.Errorf("%s %s as %s: %d", rt.method, rt.path, name, rec.Code)
			}
		}
	}
}

func TestCodeConnectionsAuthz(t *testing.T) {
	c := newConnEnv(t, true)
	rec := c.create(c.acme, validBody("main"))
	var conn connData
	c.data(rec, &conn)
	base := "/api/v1/code/connections/" + conn.ID

	// A code-scan:upload key opens none of the routes, reads included.
	for _, rt := range []struct{ method, path string }{
		{"GET", "/api/v1/code/connections"}, {"POST", "/api/v1/code/connections"}, {"GET", base}, {"PATCH", base},
		{"DELETE", base}, {"POST", base + "/test"}, {"POST", base + "/scan"}, {"GET", "/api/v1/code/jobs"},
	} {
		if rec := c.do(c.scanner, rt.method, rt.path, "{}"); rec.Code != http.StatusForbidden {
			t.Errorf("scanner key %s %s: %d", rt.method, rt.path, rec.Code)
		}
	}
	// A reader reads and cannot write.
	for _, p := range []string{"/api/v1/code/connections", base, "/api/v1/code/jobs"} {
		if rec := c.do(c.viewer, http.MethodGet, p, nil); rec.Code != http.StatusOK {
			t.Errorf("viewer GET %s: %d", p, rec.Code)
		}
	}
	for _, rt := range []struct{ method, path string }{
		{"POST", "/api/v1/code/connections"}, {"PATCH", base}, {"DELETE", base}, {"POST", base + "/test"}, {"POST", base + "/scan"},
	} {
		before := c.audit.count()
		if rec := c.do(c.viewer, rt.method, rt.path, "{}"); rec.Code != http.StatusForbidden {
			t.Errorf("viewer %s %s: %d", rt.method, rt.path, rec.Code)
		}
		denied := false
		for _, a := range c.audit.since(before) {
			denied = denied || a.Outcome == AuditOutcomeDenied
		}
		if !denied {
			t.Errorf("viewer %s %s left no denied row", rt.method, rt.path)
		}
	}
}

func TestCodeConnectionLifecycleKeepsTokenWriteOnly(t *testing.T) {
	c := newConnEnv(t, true)
	var responses []string
	note := func(rec *httptest.ResponseRecorder) *httptest.ResponseRecorder {
		responses = append(responses, rec.Body.String())
		return rec
	}

	rec := note(c.create(c.acme, validBody("main")))
	var conn connData
	c.data(rec, &conn)
	if conn.CredentialRef == "" || !strings.HasPrefix(conn.CredentialRef, codeCredentialPrefix) || conn.Schedule != "daily" || !conn.Enabled || conn.MaxRepos != 500 {
		t.Fatalf("created %+v", conn)
	}
	if string(c.creds.secret[conn.CredentialRef]) != canary {
		t.Fatal("the token did not reach the credential store")
	}
	base := "/api/v1/code/connections/" + conn.ID

	var list []connData
	c.data(note(c.do(c.viewer, http.MethodGet, "/api/v1/code/connections", nil)), &list)
	if len(list) != 1 {
		t.Fatalf("list %+v", list)
	}
	note(c.do(c.acme, http.MethodGet, base, nil))

	// Duplicate name and missing owners.
	if rec := note(c.create(c.acme, validBody("main"))); rec.Code != http.StatusConflict {
		t.Errorf("duplicate: %d", rec.Code)
	}
	if c.creds.count() != 1 {
		t.Errorf("a refused create left a credential behind: %d", c.creds.count())
	}
	bad := validBody("noowner")
	delete(bad, "owners")
	if rec := note(c.create(c.acme, bad)); rec.Code != http.StatusBadRequest {
		t.Errorf("no owners: %d", rec.Code)
	}
	if rec := note(c.create(c.acme, map[string]any{"name": "x", "provider": "github", "owners": []string{"a"}})); rec.Code != http.StatusBadRequest {
		t.Errorf("no token: %d", rec.Code)
	}
	// Unknown field next to a token: the refusal must not echo the body.
	if rec := note(c.do(c.acme, http.MethodPost, "/api/v1/code/connections", fmt.Sprintf(`{"token":%q,"surprise":1}`, canary))); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown field: %d", rec.Code)
	}
	// A failing credential store.
	c.creds.createErr = errors.New("store down " + canary)
	if rec := note(c.create(c.acme, validBody("second"))); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("credential store down: %d", rec.Code)
	}
	c.creds.createErr = nil

	// Partial update; the token and the credential stay.
	rec = note(c.do(c.acme, http.MethodPatch, base, map[string]any{"schedule": "weekly", "enabled": false}))
	c.data(rec, &conn)
	if conn.Schedule != "weekly" || conn.Enabled || conn.MaxRepos != 500 || len(conn.Owners) != 1 {
		t.Fatalf("patched %+v", conn)
	}
	oldRef := conn.CredentialRef
	// Pointing the stored token at another host is refused.
	if rec := note(c.do(c.acme, http.MethodPatch, base, map[string]any{"base_url": "https://evil.example.com"})); rec.Code != http.StatusBadRequest {
		t.Errorf("base_url change without a token: %d", rec.Code)
	}
	if rec := note(c.do(c.acme, http.MethodPatch, base, map[string]any{"base_url": "http://plain.example.com", "token": canary})); rec.Code != http.StatusBadRequest {
		t.Errorf("http base_url: %d", rec.Code)
	}
	// Replacing the token makes a new credential and removes the one this API made.
	rec = note(c.do(c.acme, http.MethodPatch, base, map[string]any{"token": canary + "2"}))
	c.data(rec, &conn)
	if conn.CredentialRef == oldRef || c.creds.count() != 1 {
		t.Errorf("token replace: ref %q (was %q), %d credentials", conn.CredentialRef, oldRef, c.creds.count())
	}

	// Test connection: a role-only answer (write bit unknown) is not claimed as
	// "the token can write"; it gets the softer scope-unverified note.
	c.provider.info = gitprovider.TokenInfo{CanWrite: true, WriteKnown: false, Detection: "role"}
	rec = note(c.do(c.acme, http.MethodPost, base+"/test", nil))
	var tr codeTestResult
	c.data(rec, &tr)
	if !tr.OK || tr.TokenCanWrite || tr.WriteKnown || tr.Matched != 1 || len(tr.Warnings) != 1 || tr.Warnings[0].Code != WarnTokenScopeUnverified {
		t.Fatalf("test result %+v", tr)
	}
	// A known write scope warns with the firm code.
	c.provider.info = gitprovider.TokenInfo{CanWrite: true, WriteKnown: true, Detection: "scopes"}
	c.data(note(c.do(c.acme, http.MethodPost, base+"/test", nil)), &tr)
	if !tr.OK || !tr.TokenCanWrite || !tr.WriteKnown || len(tr.Warnings) != 1 || tr.Warnings[0].Code != WarnTokenCanWrite {
		t.Fatalf("known-write result %+v", tr)
	}
	c.provider.info = gitprovider.TokenInfo{CanWrite: true, WriteKnown: false, Detection: "role"}
	if c.provider.gotCfg.Token != canary+"2" || c.provider.gotCfg.Provider != "github" {
		t.Error("the provider client was built without the stored token")
	}
	c.provider.info = gitprovider.TokenInfo{WriteKnown: true}
	c.data(note(c.do(c.acme, http.MethodPost, base+"/test", nil)), &tr)
	if !tr.OK || tr.TokenCanWrite || len(tr.Warnings) != 0 {
		t.Fatalf("read-only token result %+v", tr)
	}
	// A provider failure that quotes the token answers a class and nothing else.
	c.provider.listErr = &cryptoinventory.ClassedError{Class: cryptoinventory.ClassAccessDenied, Err: errors.New("denied for " + canary)}
	c.data(note(c.do(c.acme, http.MethodPost, base+"/test", nil)), &tr)
	if tr.OK || tr.ErrorClass != cryptoinventory.ClassAccessDenied {
		t.Fatalf("failed test result %+v", tr)
	}
	c.provider.listErr = nil

	// Scan now goes through the enqueuer, for one repository when asked.
	rec = note(c.do(c.acme, http.MethodPost, base+"/scan", map[string]any{"repository": "acme/svc"}))
	if rec.Code != http.StatusAccepted || len(c.enq.calls) != 1 || !strings.HasSuffix(c.enq.calls[0], "/"+conn.ID+"/acme/svc") {
		t.Fatalf("scan: %d %s calls %v", rec.Code, rec.Body.String(), c.enq.calls)
	}
	c.enq.err = codeinventory.ErrSchedulerDisabled
	if rec := note(c.do(c.acme, http.MethodPost, base+"/scan", nil)); rec.Code != http.StatusNotImplemented {
		t.Errorf("scheduler off: %d", rec.Code)
	}
	c.enq.err = nil
	// A failed listing answers its class, never the opaque 503 or provider text.
	c.enq.err = &codeinventory.ListingError{Class: cryptoinventory.ClassAccessDenied, Err: errors.New("HTTP 401 for token " + canary)}
	rec = note(c.do(c.acme, http.MethodPost, base+"/scan", nil))
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "access_denied") || strings.Contains(rec.Body.String(), canary) {
		t.Errorf("listing failure: %d %s", rec.Code, rec.Body.String())
	}
	c.enq.err = &codeinventory.ListingError{Class: cryptoinventory.ClassCredential, Err: errors.New("x")}
	if rec := note(c.do(c.acme, http.MethodPost, base+"/scan", nil)); rec.Code != http.StatusConflict {
		t.Errorf("credential listing failure: %d", rec.Code)
	}
	c.enq.err = nil

	// Jobs: filters, validation and counts by error class.
	_, jobs, _ := (&codeConnections{codeHandlers: &codeHandlers{svc: c.svc}}).stores()
	failed, _ := jobs.Enqueue(context.Background(), "acme", codeinventory.JobInput{ConnectionID: conn.ID, Repo: "acme/bad"}, time.Now())
	if err := jobs.MarkRunning(context.Background(), "acme", failed.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := jobs.Finish(context.Background(), "acme", failed.ID, codeinventory.FinishInput{Status: codeinventory.JobFailed, ErrorClass: "too_large"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	var jr struct {
		Jobs            []codeJobView      `json:"jobs"`
		FailuresByClass []codeFailureClass `json:"failures_by_class"`
	}
	c.data(note(c.do(c.viewer, http.MethodGet, "/api/v1/code/jobs?connection="+conn.ID+"&status=failed", nil)), &jr)
	if len(jr.Jobs) != 1 || jr.Jobs[0].ErrorClass != "too_large" || len(jr.FailuresByClass) != 1 || jr.FailuresByClass[0].Count != 1 {
		t.Fatalf("jobs %+v", jr)
	}
	c.data(note(c.do(c.viewer, http.MethodGet, "/api/v1/code/jobs", nil)), &jr)
	if len(jr.Jobs) != 2 {
		t.Fatalf("all jobs %+v", jr.Jobs)
	}
	if rec := note(c.do(c.viewer, http.MethodGet, "/api/v1/code/jobs?status=bogus", nil)); rec.Code != http.StatusBadRequest {
		t.Errorf("bad status: %d", rec.Code)
	}

	// Delete removes the connection and the credential it made.
	if rec := note(c.do(c.acme, http.MethodDelete, base, nil)); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", rec.Code)
	}
	if c.creds.count() != 0 {
		t.Errorf("credential survived the connection: %d", c.creds.count())
	}
	if rec := c.do(c.acme, http.MethodGet, base, nil); rec.Code != http.StatusNotFound {
		t.Errorf("get after delete: %d", rec.Code)
	}
	c.assertNoCanary(t, responses...)
}

func TestCodeConnectionBoundCredentialSurvivesDelete(t *testing.T) {
	c := newConnEnv(t, true)
	if _, err := c.creds.Create(context.Background(), "cred-ops", "ops token", CredentialTypeAPIToken, "acme", []byte(canary)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.creds.Create(context.Background(), "cred-globex", "g", CredentialTypeAPIToken, "globex", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.creds.Create(context.Background(), "cred-ssh", "s", CredentialTypeSSHKey, "acme", []byte("x")); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"cred-globex", "cred-ssh", "cred-nope"} {
		if rec := c.create(c.acme, map[string]any{"name": ref, "provider": "github", "owners": []string{"a"}, "credential_ref": ref}); rec.Code != http.StatusBadRequest {
			t.Errorf("credential_ref %s: %d", ref, rec.Code)
		}
	}
	var conn connData
	c.data(c.create(c.acme, map[string]any{"name": "bound", "provider": "github", "owners": []string{"a"}, "credential_ref": "cred-ops"}), &conn)
	if rec := c.do(c.acme, http.MethodDelete, "/api/v1/code/connections/"+conn.ID, nil); rec.Code != http.StatusNoContent {
		t.Fatal(rec.Code)
	}
	if _, err := c.creds.Get(context.Background(), "cred-ops"); err != nil {
		t.Error("deleting a connection removed a credential it did not make")
	}
}

func TestCodeConnectionsAreTenantScoped(t *testing.T) {
	c := newConnEnv(t, true)
	var conn connData
	c.data(c.create(c.acme, validBody("main")), &conn)
	base := "/api/v1/code/connections/" + conn.ID
	_, jobs, _ := (&codeConnections{codeHandlers: &codeHandlers{svc: c.svc}}).stores()
	if _, err := jobs.Enqueue(context.Background(), "acme", codeinventory.JobInput{ConnectionID: conn.ID, Repo: "acme/svc"}, time.Now()); err != nil {
		t.Fatal(err)
	}

	for _, rt := range []struct{ method, path string }{
		{"GET", base}, {"PATCH", base}, {"DELETE", base}, {"POST", base + "/test"}, {"POST", base + "/scan"},
	} {
		if rec := c.do(c.globex, rt.method, rt.path, `{"name":"stolen"}`); rec.Code != http.StatusNotFound {
			t.Errorf("globex %s %s: %d", rt.method, rt.path, rec.Code)
		}
	}
	if len(c.enq.calls) != 0 {
		t.Errorf("a scan was enqueued across tenants: %v", c.enq.calls)
	}
	var list []connData
	c.data(c.do(c.globex, http.MethodGet, "/api/v1/code/connections", nil), &list)
	if len(list) != 0 {
		t.Errorf("globex lists %+v", list)
	}
	var jr struct{ Jobs []codeJobView }
	c.data(c.do(c.globex, http.MethodGet, "/api/v1/code/jobs?connection="+conn.ID, nil), &jr)
	if len(jr.Jobs) != 0 {
		t.Errorf("globex sees jobs %+v", jr.Jobs)
	}
	// A credential of the other tenant cannot be bound.
	if rec := c.create(c.globex, map[string]any{"name": "x", "provider": "github", "owners": []string{"a"}, "credential_ref": conn.CredentialRef}); rec.Code != http.StatusBadRequest {
		t.Errorf("binding acme's credential: %d", rec.Code)
	}
	// The same name is free in another tenant.
	if rec := c.create(c.globex, validBody("main")); rec.Code != http.StatusCreated {
		t.Errorf("globex create: %d %s", rec.Code, rec.Body.String())
	}
	// Still intact.
	if rec := c.do(c.acme, http.MethodGet, base, nil); rec.Code != http.StatusOK {
		t.Errorf("acme lost its connection: %d", rec.Code)
	}
}

func TestCodeRepositoryScanMode(t *testing.T) {
	c := newConnEnv(t, true)
	res, _ := scanTree(t)
	key, _ := c.mint("acme", RoleCodeScanner, []string{ScopeCodeScanUpload})
	repo := upload.RepoInfo{URL: "https://github.com/Acme/Svc", Commit: "abcdef1234567", Ref: "refs/heads/main", DefaultBranch: true}
	if _, err := c.upload(key, res, repo); err != nil {
		t.Fatal(err)
	}
	read := func() codeRepositoryView {
		var repos []codeRepositoryView
		c.data(c.do(c.viewer, http.MethodGet, "/api/v1/code/repositories", nil), &repos)
		if len(repos) != 1 {
			t.Fatalf("repositories %+v", repos)
		}
		return repos[0]
	}
	if r := read(); r.ScanMode != "upload" || r.LastUpload == "" || r.ConnectionID != "" || r.LastScheduled != "" {
		t.Fatalf("upload only: %+v", r)
	}

	var conn connData
	c.data(c.create(c.acme, validBody("main")), &conn)
	conns, _, _ := (&codeConnections{codeHandlers: &codeHandlers{svc: c.svc}}).stores()
	src := read().ID
	if err := conns.ApplyListing(context.Background(), "acme", conn.ID, []codeinventory.ListedRepo{{FullName: "Acme/Svc", DefaultBranch: "main"}}); err != nil {
		t.Fatal(err)
	}
	if err := conns.RecordScheduledScan(context.Background(), "acme", conn.ID, "Acme/Svc", src, "abc", "1", "1", time.Now()); err != nil {
		t.Fatal(err)
	}
	r := read()
	if r.ScanMode != "both" || r.ConnectionID != conn.ID || r.LastScheduled == "" || r.LastUpload == "" {
		t.Fatalf("both: %+v", r)
	}
	var one codeRepositoryView
	c.data(c.do(c.viewer, http.MethodGet, "/api/v1/code/repositories/"+src, nil), &one)
	if one.ScanMode != "both" {
		t.Errorf("detail: %+v", one)
	}
	// Another tenant's link never colours this tenant's repository.
	var other codeRepositoryView
	_ = other
	var none []codeRepositoryView
	gv, _ := c.mint("globex", "viewer", nil)
	c.data(c.do(gv, http.MethodGet, "/api/v1/code/repositories", nil), &none)
	if len(none) != 0 {
		t.Errorf("globex sees repositories %+v", none)
	}
}

func TestCodeScanConfigKeys(t *testing.T) {
	if err := validateConfigValue(configKeyCodeScanEnabled, "maybe"); err == nil {
		t.Error("enabled accepted maybe")
	}
	if err := validateConfigValue(configKeyCodeScanEnabled, "true"); err != nil {
		t.Error(err)
	}
	for v, ok := range map[string]bool{"1": true, "4": true, "0": false, "5": false, "x": false} {
		if err := validateConfigValue(configKeyCodeScanConcurrency, v); (err == nil) != ok {
			t.Errorf("concurrency %q: %v", v, err)
		}
	}
	for _, def := range []configKeyDef{codeScanEnabledDef, codeScanConcurrencyDef} {
		if _, ok := lookupConfigKey(def.Key); !ok {
			t.Errorf("%s is not registered", def.Key)
		}
	}
	t.Setenv(codeScanEnabledDef.EnvVar, "")
	t.Setenv(codeScanConcurrencyDef.EnvVar, "9")
	if on, _ := CodeScanScheduledEnabled(context.Background(), nil); on {
		t.Error("enabled by default")
	}
	if n, _ := CodeScanScheduledConcurrency(context.Background(), nil); n != 1 {
		t.Errorf("out-of-range concurrency read as %d", n)
	}
	t.Setenv(codeScanConcurrencyDef.EnvVar, "3")
	if n, _ := CodeScanScheduledConcurrency(context.Background(), nil); n != 3 {
		t.Errorf("concurrency %d", n)
	}
}
