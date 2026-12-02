// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const bootstrapTestSecret = "fake-bootstrap-secret-do-not-leak" // secret-scan:allow fake fixture

type bootstrapFixture struct {
	targets *sqliteManagedTargetStore
	creds   *sqliteOutboundCredentialStore
	audit   *sshRecordingAudit
	mux     *http.ServeMux
	clock   time.Time
}

func newBootstrapFixture(t *testing.T) *bootstrapFixture {
	t.Helper()
	targets, creds := winrmTestStores(t)
	f := &bootstrapFixture{targets: targets, creds: creds, audit: &sshRecordingAudit{}, clock: time.Now().UTC()}
	creds.usage.now = func() time.Time { return f.clock }
	f.mux = http.NewServeMux()
	registerCredentialBootstrapHandlers(f.mux, newReportsTestAuth(t), creds, targets, f.audit)
	return f
}

func (f *bootstrapFixture) expiry() *BootstrapExpiry {
	return &BootstrapExpiry{Creds: f.creds, Targets: f.targets, Audit: f.audit, Now: func() time.Time { return f.clock }}
}

func (f *bootstrapFixture) cred(t *testing.T, id, tenant string) {
	t.Helper()
	if _, err := f.creds.Create(context.Background(), id, id, CredentialTypeAPIToken, tenant, []byte(`{"token":"`+bootstrapTestSecret+`"}`)); err != nil {
		t.Fatal(err)
	}
}

func (f *bootstrapFixture) target(t *testing.T, id, ref string) {
	t.Helper()
	if _, err := f.targets.Create(context.Background(), ManagedTarget{ID: id, Name: id, Host: "h-" + id, DiscoveryMode: "network", InstallMode: "ssh",
		RenewalMethod: "manual", CredentialRef: ref, Tenant: "default"}); err != nil {
		t.Fatal(err)
	}
}

func (f *bootstrapFixture) do(method, path, body string) *httptest.ResponseRecorder {
	var b []byte
	if body != "" {
		b = []byte(body)
	}
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, authedReq(method, path, b))
	return rec
}

func (f *bootstrapFixture) auditActions() []string {
	var out []string
	for _, e := range f.audit.entries {
		out = append(out, e.Action+":"+string(e.Outcome))
	}
	return out
}

func noSecret(t *testing.T, what, s string) {
	t.Helper()
	if strings.Contains(s, bootstrapTestSecret) {
		t.Fatalf("%s leaked the secret", what)
	}
}

func TestBootstrapMarkExtendAndCap(t *testing.T) {
	f := newBootstrapFixture(t)
	f.cred(t, "c1", "default")

	rec := f.do(http.MethodPut, "/api/v1/credentials/c1/bootstrap", "")
	if rec.Code != 200 {
		t.Fatalf("mark: %d %s", rec.Code, rec.Body)
	}
	noSecret(t, "mark response", rec.Body.String())
	m, _ := f.creds.Get(context.Background(), "c1")
	exp, _ := time.Parse(time.RFC3339, m.BootstrapExpiresAt)
	if !m.Bootstrap || m.BootstrapState != "active" || m.BootstrapMarkedAt == "" || time.Until(exp) < 6*bootstrapDay {
		t.Fatalf("default 7 days not applied: %+v", m)
	}
	for _, bad := range []string{`{"expires_in_days":0}`, `{"expires_in_days":31}`, `{"expires_in_days":"x"}`} {
		if rec := f.do(http.MethodPut, "/api/v1/credentials/c1/bootstrap", bad); rec.Code != 400 {
			t.Fatalf("%s: want 400 got %d", bad, rec.Code)
		}
	}
	// Extension within the cap: marked now, so 30 days from now is at the limit
	// only if no time has passed; push marked_at back to make the cap bite.
	if _, err := f.creds.db.Exec(`UPDATE outbound_credentials SET bootstrap_marked_at = ? WHERE id = 'c1'`, time.Now().UTC().Add(-20*bootstrapDay).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if rec := f.do(http.MethodPut, "/api/v1/credentials/c1/bootstrap", `{"expires_in_days":5}`); rec.Code != 200 {
		t.Fatalf("extend within cap: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(http.MethodPut, "/api/v1/credentials/c1/bootstrap", `{"expires_in_days":11}`); rec.Code != 400 {
		t.Fatalf("extend past marked+30d must be 400, got %d", rec.Code)
	}
	got := strings.Join(f.auditActions(), ",")
	if !strings.Contains(got, "credential.bootstrap_set:success") || !strings.Contains(got, "credential.bootstrap_extended:success") {
		t.Fatalf("audit: %s", got)
	}
	for _, e := range f.audit.entries {
		if e.Action == "credential.bootstrap_extended" && e.Outcome == AuditOutcomeSuccess && !strings.Contains(e.ChangeSummary, "old_expires_at") {
			t.Fatalf("extension audit lacks old/new expiry: %s", e.ChangeSummary)
		}
	}
}

func TestBootstrapExpiryDestroysEnvelopeKeepsRowAndBlocksTargets(t *testing.T) {
	f := newBootstrapFixture(t)
	ctx := context.Background()
	f.cred(t, "c1", "default")
	f.cred(t, "other", "default")
	f.target(t, "t1", "c1")
	f.target(t, "t2", "c1")
	f.target(t, "t3", "other")
	if rec := f.do(http.MethodPut, "/api/v1/credentials/c1/bootstrap", `{"expires_in_days":1}`); rec.Code != 200 {
		t.Fatalf("mark: %d", rec.Code)
	}
	if _, err := f.creds.Resolve(ctx, "c1"); err != nil {
		t.Fatalf("active credential must resolve: %v", err)
	}
	if n, err := f.expiry().RunOnce(ctx); err != nil || n != 0 {
		t.Fatalf("nothing is due yet: %d %v", n, err)
	}

	f.clock = f.clock.Add(25 * time.Hour)
	// Fail closed before the sweep has run: the envelope is still intact.
	if _, err := f.creds.Resolve(ctx, "c1"); err == nil {
		t.Fatal("Resolve must refuse past expiry before the scheduler runs")
	}
	var env string
	_ = f.creds.db.QueryRow(`SELECT envelope FROM outbound_credentials WHERE id = 'c1'`).Scan(&env)
	if env == expiredEnvelope || env == "" {
		t.Fatalf("test precondition: envelope should still be sealed, got %q", env)
	}

	n, err := f.expiry().RunOnce(ctx)
	if err != nil || n != 1 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	_ = f.creds.db.QueryRow(`SELECT envelope FROM outbound_credentials WHERE id = 'c1'`).Scan(&env)
	if env != expiredEnvelope {
		t.Fatalf("envelope not destroyed: %q", env)
	}
	if strings.Contains(env, "=") || len(env) > 16 {
		t.Fatal("something sealed is still in the column")
	}
	m, err := f.creds.Get(ctx, "c1")
	if err != nil || m.BootstrapState != BootstrapStateExpired {
		t.Fatalf("row must stay, state expired: %+v %v", m, err)
	}
	if b, err := f.creds.Resolve(ctx, "c1"); err == nil || len(b) != 0 {
		t.Fatalf("Resolve after expiry must fail: %v", err)
	} else {
		noSecret(t, "resolve error", err.Error())
	}
	// Even if the clock went back, an expired state never resolves.
	f.clock = f.clock.Add(-48 * time.Hour)
	if _, err := f.creds.Resolve(ctx, "c1"); err == nil {
		t.Fatal("expired state must refuse regardless of the clock")
	}
	// openEnvelope itself treats the marker as no secret.
	if _, err := openEnvelope(f.creds.passphrase, expiredEnvelope); err == nil {
		t.Fatal("marker must not decrypt")
	}

	st, _ := f.targets.TargetStates(ctx)
	for _, id := range []string{"t1", "t2"} {
		if st[id].BlockedKind != BlockKindCredentialExpired || !strings.Contains(st[id].BlockedReason, "no longer holds") {
			t.Fatalf("%s not blocked: %+v", id, st[id])
		}
	}
	if st["t3"].BlockedKind != "" {
		t.Fatal("unrelated target blocked")
	}
	list, _ := f.targets.List(ctx)
	shown := withTargetState(ctx, f.targets, f.creds, list)
	for _, tg := range shown {
		if tg.ID == "t1" && (tg.Blocked == nil || tg.Blocked.Kind != BlockKindCredentialExpired || tg.Blocked.Fix == "") {
			t.Fatalf("t1 Blocked verdict: %+v", tg.Blocked)
		}
		if tg.ID == "t3" && tg.Blocked != nil {
			t.Fatal("t3 must not show Blocked")
		}
	}
	var expiredAudit *AuditEntry
	for i, e := range f.audit.entries {
		if e.Action == "credential.bootstrap_expired" {
			expiredAudit = &f.audit.entries[i]
		}
	}
	if expiredAudit == nil || !strings.Contains(expiredAudit.ChangeSummary, `"targets":2`) {
		t.Fatalf("expiry audit: %+v", expiredAudit)
	}
	noSecret(t, "audit", expiredAudit.ChangeSummary)
	// A second sweep is silent.
	before := len(f.audit.entries)
	if n, _ := f.expiry().RunOnce(ctx); n != 0 || len(f.audit.entries) != before {
		t.Fatal("expiry must audit once")
	}

	// Extension of an expired credential is refused.
	if rec := f.do(http.MethodPut, "/api/v1/credentials/c1/bootstrap", `{"expires_in_days":2}`); rec.Code != 409 {
		t.Fatalf("extend expired: %d", rec.Code)
	}
	// Repointing the target clears the stale block for the sweep.
	if _, err := f.targets.db.Exec(`UPDATE managed_targets SET credential_ref = 'other' WHERE id = 't1'`); err != nil {
		t.Fatal(err)
	}
	list, _ = f.targets.List(ctx)
	for _, tg := range withTargetState(ctx, f.targets, f.creds, list) {
		if tg.ID == "t1" && tg.Blocked != nil {
			t.Fatal("a target moved off the expired credential must not stay Blocked")
		}
	}
}

func TestBootstrapExpiryExternalCredentialStoresNothing(t *testing.T) {
	f := newBootstrapFixture(t)
	ctx := context.Background()
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := f.creds.db.Exec(`INSERT INTO outbound_credentials (id, name, credential_type, tenant, envelope, created_at, updated_at, source, source_id, source_ref,
		bootstrap, bootstrap_marked_at, bootstrap_expires_at, bootstrap_state)
		VALUES ('pam1', 'pam', 'ssh_key', 'default', '', ?, ?, 'external', 'src1', '{}', 1, ?, ?, 'active')`,
		now, now, now, time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	f.target(t, "t1", "pam1")
	if n, err := f.expiry().RunOnce(ctx); err != nil || n != 1 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	var env string
	_ = f.creds.db.QueryRow(`SELECT envelope FROM outbound_credentials WHERE id = 'pam1'`).Scan(&env)
	if env != "" {
		t.Fatalf("PAM-backed expiry must not touch the envelope: %q", env)
	}
	if m, _ := f.creds.Get(ctx, "pam1"); m.BootstrapState != BootstrapStateExpired {
		t.Fatalf("state: %+v", m)
	}
	if st, _ := f.targets.TargetStates(ctx); st["t1"].BlockedKind != BlockKindCredentialExpired {
		t.Fatal("PAM-backed target must be Blocked")
	}
	if _, err := f.creds.Resolve(ctx, "pam1"); err == nil || !strings.Contains(err.Error(), "bootstrap credential expired") {
		t.Fatalf("PAM-backed expired credential must refuse before any source call: %v", err)
	}
}

func TestBootstrapRetireEarlyAndSourceDisabled(t *testing.T) {
	f := newBootstrapFixture(t)
	ctx := context.Background()
	f.cred(t, "c1", "default")
	f.target(t, "t1", "c1")
	if rec := f.do(http.MethodPost, "/api/v1/credentials/c1/source-disabled", `{}`); rec.Code != 409 {
		t.Fatalf("confirm on a non-bootstrap credential: %d", rec.Code)
	}
	f.do(http.MethodPut, "/api/v1/credentials/c1/bootstrap", `{"expires_in_days":3}`)
	if rec := f.do(http.MethodPost, "/api/v1/credentials/c1/source-disabled", `{}`); rec.Code != 409 {
		t.Fatalf("confirm while still active: %d", rec.Code)
	}
	rec := f.do(http.MethodDelete, "/api/v1/credentials/c1/bootstrap", "")
	if rec.Code != 200 {
		t.Fatalf("retire: %d %s", rec.Code, rec.Body)
	}
	noSecret(t, "retire response", rec.Body.String())
	m, _ := f.creds.Get(ctx, "c1")
	if m.BootstrapState != BootstrapStateRetired {
		t.Fatalf("state: %+v", m)
	}
	if _, err := f.creds.Resolve(ctx, "c1"); err == nil {
		t.Fatal("retired credential must not resolve")
	}
	if st, _ := f.targets.TargetStates(ctx); st["t1"].BlockedKind != BlockKindCredentialExpired {
		t.Fatal("retire must block targets")
	}
	if rec := f.do(http.MethodDelete, "/api/v1/credentials/c1/bootstrap", ""); rec.Code != 409 {
		t.Fatalf("second retire: %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, "/api/v1/credentials/c1/source-disabled", `{"note":"`+strings.Repeat("x", 501)+`"}`); rec.Code != 400 {
		t.Fatalf("long note: %d", rec.Code)
	}
	rec = f.do(http.MethodPost, "/api/v1/credentials/c1/source-disabled", `{"note":"disabled in AD by ticket 42"}`)
	if rec.Code != 200 {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Body)
	}
	var resp struct{ Data OutboundCredentialMeta }
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	noSecret(t, "source-disabled response", rec.Body.String())
	if resp.Data.SourceDisabledConfirmedAt == "" || resp.Data.SourceDisabledConfirmedBy == "" || strings.Contains(rec.Body.String(), "ticket 42") {
		t.Fatalf("confirmation fields / note must stay in audit only: %s", rec.Body)
	}
	var note bool
	for _, e := range f.audit.entries {
		if e.Action == "credential.source_disabled_confirmed" && e.Outcome == AuditOutcomeSuccess && strings.Contains(e.ChangeSummary, "ticket 42") {
			note = true
		}
	}
	if !note {
		t.Fatalf("audit: %v", f.auditActions())
	}
	if !strings.Contains(strings.Join(f.auditActions(), ","), "credential.bootstrap_retired:success") {
		t.Fatalf("audit: %v", f.auditActions())
	}
}

func TestBootstrapRoutesTenantIsolationAndAuth(t *testing.T) {
	t.Setenv("MULTI_TENANCY", "on")
	f := newBootstrapFixture(t)
	f.cred(t, "foreign", "tenant-b")
	f.mux = http.NewServeMux()
	registerCredentialBootstrapHandlers(f.mux, newReportsTestAuth(t), f.creds, f.targets, f.audit)
	// The test principal belongs to the default tenant (and has no bypass), so
	// another tenant's credential must look absent on every route.
	asOther := func(method, path, body string) *httptest.ResponseRecorder {
		var b []byte
		if body != "" {
			b = []byte(body)
		}
		req := authedReq(method, path, b)
		req.Header.Set("X-Tenant", "default")
		rec := httptest.NewRecorder()
		f.mux.ServeHTTP(rec, req)
		return rec
	}
	req := authedReq("GET", "/", nil)
	req.Header.Set("X-Tenant", "default")
	pd, err := newReportsTestAuth(t).AuthenticatePrincipalDetails(req, time.Now())
	if err != nil || tenantBypass(pd) {
		t.Fatalf("test principal must be tenant-scoped: %+v %v", pd, err)
	}
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPut, "/api/v1/credentials/foreign/bootstrap", `{}`},
		{http.MethodDelete, "/api/v1/credentials/foreign/bootstrap", ""},
		{http.MethodPost, "/api/v1/credentials/foreign/source-disabled", `{}`},
		{http.MethodPut, "/api/v1/credentials/missing/bootstrap", `{}`},
	} {
		if rec := asOther(c.method, c.path, c.body); rec.Code != 404 {
			t.Fatalf("%s %s: want 404 got %d", c.method, c.path, rec.Code)
		}
	}
	m, _ := f.creds.Get(context.Background(), "foreign")
	if m.Bootstrap {
		t.Fatal("foreign credential was modified")
	}
	// No bearer: 401 and an audited denial.
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/v1/credentials/foreign/bootstrap", nil))
	if rec.Code != 401 {
		t.Fatalf("unauthenticated: %d", rec.Code)
	}
}

func TestPostgresBootstrapExpiryDestroysEnvelope(t *testing.T) {
	db, err := sql.Open("pgx", freshPostgresForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ctx := context.Background()
	store := &postgresOutboundCredentialStore{db: db, passphrase: []byte("handler-test-passphrase-32bytes!")}
	if err := store.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Create(ctx, "c1", "ops", CredentialTypeAPIToken, "", []byte(bootstrapTestSecret)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.SetBootstrap(ctx, "c1", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Resolve(ctx, "c1"); err != nil {
		t.Fatalf("active must resolve: %v", err)
	}
	if changed, err := store.ExpireBootstrap(ctx, "c1", BootstrapStateExpired, now); err != nil || !changed {
		t.Fatalf("expire: %v %v", changed, err)
	}
	if changed, _ := store.ExpireBootstrap(ctx, "c1", BootstrapStateExpired, now); changed {
		t.Fatal("second expire must be a no-op")
	}
	var env string
	if err := db.QueryRow(`SELECT envelope FROM outbound_credentials WHERE id = 'c1'`).Scan(&env); err != nil || env != expiredEnvelope {
		t.Fatalf("envelope: %q %v", env, err)
	}
	if _, err := store.Resolve(ctx, "c1"); err == nil {
		t.Fatal("expired must not resolve")
	}
	if err := store.SetBootstrap(ctx, "c1", now, now.Add(time.Hour)); err == nil {
		t.Fatal("expired credential must not be re-marked")
	}
	if err := store.ConfirmSourceDisabled(ctx, "c1", "manual:u1", now); err != nil {
		t.Fatal(err)
	}
}
