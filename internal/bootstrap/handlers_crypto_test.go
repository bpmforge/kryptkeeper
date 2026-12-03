// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
	"kryptkeeper/internal/sshkeys"
)

// W41-08: the crypto inventory API, its tenant gates and the key inventory
// served from the store.

type cryptoCollector struct {
	mu       sync.Mutex
	identity string
	result   cryptoinventory.Result
	block    chan struct{}
	calls    int
}

func (c *cryptoCollector) Provider() string { return cryptoinventory.ProviderAWS }
func (c *cryptoCollector) Identity(context.Context, cryptoinventory.Source, cryptoinventory.Credentials) (string, error) {
	return c.identity, nil
}
func (c *cryptoCollector) Collect(context.Context, cryptoinventory.Source, cryptoinventory.Credentials) (cryptoinventory.Result, error) {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	if c.block != nil {
		<-c.block
	}
	return c.result, nil
}

type cryptoEnv struct {
	t     *testing.T
	mux   *http.ServeMux
	auth  *Authenticator
	svc   *CryptoInventoryService
	audit *upstreamRecordingAudit
	coll  *cryptoCollector
	roles *CustomRoleStore
}

func newCryptoEnv(t *testing.T) *cryptoEnv {
	t.Helper()
	t.Setenv("AUTH_MODE", "bootstrap")
	t.Setenv("APP_BOOTSTRAP_TOKEN", "crypto-test-token")
	t.Setenv("APP_API_KEY_PEPPER", "test-pepper-32chars-minimum!!!!!")
	t.Setenv("APP_API_KEY_AUTH_ENABLED", "true")
	t.Setenv("KRYPTKEEPER_DATA_DIR", t.TempDir())
	t.Setenv(cryptoinventory.EndpointAllowEnv, "")
	clearCryptoEnv(t)
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "crypto.db")+sqliteDSNParams)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store := cryptoinventory.NewStore(db, false)
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	excs := &sqliteFindingExceptionStore{db: db}
	if err := excs.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := excs.EnsureTenantSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	ident := &sqlFindingIdentityStore{db: db}
	if err := ident.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	creds := &upstreamTestCreds{
		payloads: map[string]string{"mine": `{"access_key_id":"AKIAEXAMPLE","secret_access_key":"s"}`, "theirs": `{"access_key_id":"x","secret_access_key":"y"}`},
		meta: map[string]OutboundCredentialMeta{
			"mine":   {ID: "mine", CredentialType: CredentialTypeCloudIAM, Tenant: DefaultTenant},
			"theirs": {ID: "theirs", CredentialType: CredentialTypeCloudIAM, Tenant: "globex"},
		},
	}
	e := &cryptoEnv{t: t, mux: http.NewServeMux(), audit: &upstreamRecordingAudit{}, coll: &cryptoCollector{identity: "123456789012"}}
	e.auth = NewAuthenticatorFromEnv()
	e.roles, _ = newCustomRoleStore(t)
	e.svc = &CryptoInventoryService{Store: store, creds: creds, exceptions: excs, identities: ident}
	e.svc.Runner = &cryptoinventory.Runner{
		Store: store, Collectors: map[string]cryptoinventory.Collector{cryptoinventory.ProviderAWS: e.coll},
		Resolve: cryptoCredentialResolver(creds), Report: cryptoRefreshReport(e.audit), Applied: e.svc.observeFindings,
	}
	registerCryptoHandlers(e.mux, e.auth, e.roles, e.svc, e.audit)
	registerKeyInventoryHandler(e.mux, e.auth, e.roles, e.audit, nil, e.svc)
	t.Cleanup(func() { keyInventoryCrypto = nil })
	return e
}

func (e *cryptoEnv) key(role, tenant string) string {
	e.t.Helper()
	_, tok, err := e.auth.CreateAPIKey("k-"+role+tenant, "p-"+role+tenant, role, nil, "", tenant, time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

func (e *cryptoEnv) do(token, method, path string, body any) *httptest.ResponseRecorder {
	var buf *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		buf = bytes.NewReader(raw)
	} else {
		buf = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, buf)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var out struct {
		Data T `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return out.Data
}

func (e *cryptoEnv) seed(tenant, source string, r cryptoinventory.Result) {
	e.t.Helper()
	if _, err := e.svc.Store.Apply(context.Background(), cryptoinventory.Refresh{Tenant: tenant, SourceID: source, Result: r, At: time.Now()}); err != nil {
		e.t.Fatal(err)
	}
}

func rotationOff() *bool { b := false; return &b }

func estate() cryptoinventory.Result {
	rot := rotationOff()
	return cryptoinventory.Result{
		Assets: []cryptoinventory.Asset{
			{Kind: cryptoinventory.KindKey, NativeID: "arn:key/app", Name: "alias/app", Subtype: "aws-kms-key", Custody: cryptoinventory.CustodyCustomerManaged,
				Algorithm: "SYMMETRIC_DEFAULT", StrengthBits: 256, State: "Enabled", RotationEnabled: rot, PQCReadiness: "quantum_safe", Region: "us-east-1",
				Attributes: cryptoinventory.Attributes{"key_id": "app-id", "location": "us-east-1", "created_at": "2026-01-02T03:04:05Z"}},
			{Kind: cryptoinventory.KindResource, NativeID: "arn:s3:::logs", Name: "logs", Subtype: "s3-bucket", Encryption: cryptoinventory.EncryptionNone},
			{Kind: cryptoinventory.KindResource, NativeID: "arn:s3:::data", Name: "data", Subtype: "s3-bucket", Encryption: cryptoinventory.EncryptionKMS,
				Custody: cryptoinventory.CustodyCustomerManaged},
		},
		Links: []cryptoinventory.Link{{From: cryptoinventory.KeyEnd("arn:key/app"), Relation: cryptoinventory.RelProtects,
			To: cryptoinventory.Endpoint{Kind: cryptoinventory.KindResource, NativeID: "arn:s3:::data"}}},
	}
}

type assetPage struct {
	Assets     []cryptoAssetView `json:"assets"`
	NextCursor string            `json:"next_cursor"`
}

func TestCryptoAssetsListFilterAndDetail(t *testing.T) {
	e := newCryptoEnv(t)
	e.seed("", "s1", estate())
	admin := "crypto-test-token"

	page := decode[assetPage](t, e.do(admin, http.MethodGet, "/api/v1/crypto/assets", nil))
	if len(page.Assets) != 3 || page.NextCursor != "" {
		t.Fatalf("list: %+v", page)
	}
	byName := map[string]cryptoAssetView{}
	for _, a := range page.Assets {
		byName[a.Name] = a
	}
	if byName["alias/app"].FindingCount != 1 || byName["alias/app"].TopSeverity != "medium" || byName["logs"].TopSeverity != "high" || byName["data"].FindingCount != 0 {
		t.Fatalf("finding rollup: %+v", byName)
	}
	for q, want := range map[string]int{
		"?kind=key": 1, "?kind=protected_resource": 2, "?encryption=none": 1, "?custody=customer_managed": 2,
		"?finding=resource.unencrypted": 1, "?finding=any": 2, "?severity=high": 1, "?severity=critical": 0,
		"?q=LOGS": 1, "?subtype=s3-bucket": 2, "?source=other": 0,
	} {
		if got := decode[assetPage](t, e.do(admin, http.MethodGet, "/api/v1/crypto/assets"+q, nil)); len(got.Assets) != want {
			t.Errorf("%s: %d assets, want %d", q, len(got.Assets), want)
		}
	}
	first := decode[assetPage](t, e.do(admin, http.MethodGet, "/api/v1/crypto/assets?limit=2", nil))
	if len(first.Assets) != 2 || first.NextCursor == "" {
		t.Fatalf("first page: %+v", first)
	}
	rest := decode[assetPage](t, e.do(admin, http.MethodGet, "/api/v1/crypto/assets?limit=2&cursor="+first.NextCursor, nil))
	if len(rest.Assets) != 1 || rest.NextCursor != "" || rest.Assets[0].ID == first.Assets[0].ID || rest.Assets[0].ID == first.Assets[1].ID {
		t.Fatalf("second page: %+v", rest)
	}

	detail := decode[cryptoAssetDetail](t, e.do(admin, http.MethodGet, "/api/v1/crypto/assets/"+byName["alias/app"].ID, nil))
	if detail.Asset.Name != "alias/app" || len(detail.Findings) != 1 || detail.Findings[0].Code != "key.rotation_disabled" ||
		len(detail.Relations) != 1 || detail.Relations[0].Direction != "out" || detail.Relations[0].Name != "data" || detail.Relations[0].Relation != "protects" {
		t.Fatalf("key detail: %+v", detail)
	}
	back := decode[cryptoAssetDetail](t, e.do(admin, http.MethodGet, "/api/v1/crypto/assets/"+byName["data"].ID, nil))
	if len(back.Relations) != 1 || back.Relations[0].Direction != "in" || back.Relations[0].Name != "alias/app" {
		t.Fatalf("resource detail: %+v", back.Relations)
	}
	if rec := e.do(admin, http.MethodGet, "/api/v1/crypto/assets/nope", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("missing: %d", rec.Code)
	}
	if rec := e.do(admin, http.MethodGet, "/api/v1/crypto/assets/a/b", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("path with a slash: %d", rec.Code)
	}

	sum := decode[cryptoSummary](t, e.do(admin, http.MethodGet, "/api/v1/crypto/summary", nil))
	if !sum.Preview || sum.Keys.Total != 1 || sum.Resources.Total != 2 || sum.Resources.ByEncryption["none"] != 1 ||
		sum.Findings.Open != 2 || sum.Findings.Today != 1 || sum.Findings.BySeverity["high"] != 1 || sum.Keys.ByCustody["customer_managed"] != 1 {
		t.Fatalf("summary: %+v", sum)
	}
	fs := decode[struct {
		Findings []CryptoFinding `json:"findings"`
		Codes    []string        `json:"codes"`
	}](t, e.do(admin, http.MethodGet, "/api/v1/crypto/findings", nil))
	if len(fs.Findings) != 2 || fs.Findings[0].Code != "resource.unencrypted" || len(fs.Codes) != 13+len(cryptoinventory.HostEncryptionFindingCodes) {
		t.Fatalf("findings: %+v", fs)
	}
	if got := decode[struct {
		Findings []CryptoFinding `json:"findings"`
	}](t, e.do(admin, http.MethodGet, "/api/v1/crypto/findings?today=true", nil)); len(got.Findings) != 1 {
		t.Fatalf("today: %+v", got)
	}
}

func TestCryptoReadPermissionGate(t *testing.T) {
	e := newCryptoEnv(t)
	if _, err := e.roles.CreateRole(CustomRole{Name: "cert-only", Permissions: []string{"certificate.read"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.roles.CreateRole(CustomRole{Name: "key-mgr", Permissions: []string{"key.manage"}}); err != nil {
		t.Fatal(err)
	}
	paths := []string{"/api/v1/crypto/assets", "/api/v1/crypto/assets/x", "/api/v1/crypto/findings", "/api/v1/crypto/summary", "/api/v1/crypto/policy", "/api/v1/crypto/sources", "/api/v1/crypto/sources/x"}
	for _, p := range paths {
		if rec := e.do("bogus", http.MethodGet, p, nil); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s anonymous: %d", p, rec.Code)
		}
		for role, want := range map[string]bool{"viewer": true, "auditor": true, "key-mgr": true, "pki-admin": true,
			RoleMCPAgent: false, "cert-only": false, "service-account": false} {
			rec := e.do(e.key(role, ""), http.MethodGet, p, nil)
			if allowed := rec.Code != http.StatusForbidden; allowed != want {
				t.Errorf("%s as %s: %d", p, role, rec.Code)
			}
		}
	}
	// A refusal leaves a denied row.
	var denied int
	for _, a := range e.audit.entries {
		if a.Outcome == AuditOutcomeDenied && strings.HasPrefix(a.Action, "crypto") {
			denied++
		}
	}
	if denied == 0 {
		t.Error("no denied audit rows")
	}
}

func TestCryptoWritesNeedDiscoveryManage(t *testing.T) {
	e := newCryptoEnv(t)
	body := map[string]any{"provider": "aws", "name": "prod", "scope": map[string]any{"regions": []string{"us-east-1"}}, "cloud_identity": "123456789012"}
	for _, role := range []string{"viewer", "auditor", RoleMCPAgent} {
		if rec := e.do(e.key(role, ""), http.MethodPost, "/api/v1/crypto/sources", body); rec.Code != http.StatusForbidden {
			t.Errorf("%s created a source: %d", role, rec.Code)
		}
	}
	if rec := e.do(e.key("discovery-operator", ""), http.MethodPost, "/api/v1/crypto/sources", body); rec.Code != http.StatusCreated {
		t.Fatalf("discovery-operator: %d %s", rec.Code, rec.Body.String())
	}
}

func TestCryptoSourceLifecycle(t *testing.T) {
	e := newCryptoEnv(t)
	admin := "crypto-test-token"
	t.Setenv(cryptoinventory.EndpointAllowEnv, "127.0.0.1:4566")
	body := func(mut func(m map[string]any)) map[string]any {
		m := map[string]any{"provider": "aws", "name": "prod", "scope": map[string]any{"regions": []string{"us-east-1"}}, "credential_ref": "mine"}
		if mut != nil {
			mut(m)
		}
		return m
	}
	rec := e.do(admin, http.MethodPost, "/api/v1/crypto/sources", body(nil))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	src := decode[cryptoSourceView](t, rec)
	if src.ID == "" || src.ScheduleMinutes != 360 || !src.Enabled || src.Tenant != "" || src.ReadOnly || src.CredentialRef != "mine" {
		t.Fatalf("created: %+v", src)
	}
	if strings.Contains(rec.Body.String(), "AKIA") {
		t.Fatalf("a secret reached the response: %s", rec.Body.String())
	}
	if rec := e.do(admin, http.MethodPost, "/api/v1/crypto/sources", body(nil)); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate: %d", rec.Code)
	}
	for name, mut := range map[string]func(map[string]any){
		"foreign credential": func(m map[string]any) { m["credential_ref"] = "theirs" },
		"missing credential": func(m map[string]any) { m["credential_ref"] = "nope" },
		"bad region":         func(m map[string]any) { m["scope"] = map[string]any{"regions": []string{"evil.example/"}} },
		"unlisted endpoint":  func(m map[string]any) { m["name"], m["endpoint_url"] = "e1", "http://127.0.0.1:9999" },
		"ambient no pin":     func(m map[string]any) { m["name"], m["credential_ref"] = "e2", "" },
		"schedule":           func(m map[string]any) { m["name"], m["schedule_minutes"] = "e3", 1 },
		"env flag": func(m map[string]any) {
			m["name"] = "e4"
			m["scope"] = map[string]any{"regions": []string{"us-east-1"}, "from_environment": true}
		},
	} {
		rec := e.do(admin, http.MethodPost, "/api/v1/crypto/sources", body(mut))
		// from_environment is dropped, so that body is valid: it must not make a read-only source.
		if name == "env flag" {
			if rec.Code != http.StatusCreated || decode[cryptoSourceView](t, rec).ReadOnly {
				t.Errorf("env flag: %d %s", rec.Code, rec.Body.String())
			}
			continue
		}
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "evil.example") {
			t.Errorf("%s echoed the value", name)
		}
	}
	if rec := e.do(admin, http.MethodPost, "/api/v1/crypto/sources", body(func(m map[string]any) { m["name"], m["endpoint_url"] = "emu", "http://127.0.0.1:4566" })); rec.Code != http.StatusCreated {
		t.Fatalf("allow-listed endpoint: %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.do(admin, http.MethodPost, "/api/v1/crypto/sources", map[string]any{"provider": "aws", "bogus": 1}); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field: %d", rec.Code)
	}

	// Update replaces settings; the provider cannot change.
	upd := body(func(m map[string]any) { m["schedule_minutes"], m["enabled"] = 60, false })
	got := decode[cryptoSourceView](t, e.do(admin, http.MethodPut, "/api/v1/crypto/sources/"+src.ID, upd))
	if got.ScheduleMinutes != 60 || got.Enabled {
		t.Fatalf("update: %+v", got)
	}
	if rec := e.do(admin, http.MethodPut, "/api/v1/crypto/sources/"+src.ID, body(func(m map[string]any) { m["provider"] = "gcp" })); rec.Code != http.StatusBadRequest {
		t.Fatalf("provider change: %d", rec.Code)
	}

	// Refresh runs in the background and is audited; a second refresh while one runs conflicts.
	e.coll.result = estate()
	e.coll.block = make(chan struct{})
	started := e.do(admin, http.MethodPost, "/api/v1/crypto/sources/"+src.ID+"/refresh", nil)
	if started.Code != http.StatusAccepted {
		t.Fatalf("refresh: %d %s", started.Code, started.Body.String())
	}
	if rec := e.do(admin, http.MethodPost, "/api/v1/crypto/sources/"+src.ID+"/refresh", nil); rec.Code != http.StatusConflict {
		t.Fatalf("second refresh: %d", rec.Code)
	}
	if !decode[cryptoSourceView](t, e.do(admin, http.MethodGet, "/api/v1/crypto/sources/"+src.ID, nil)).Running {
		t.Error("running not reported")
	}
	close(e.coll.block)
	deadline := time.Now().Add(5 * time.Second)
	var done cryptoSourceView
	for time.Now().Before(deadline) {
		done = decode[cryptoSourceView](t, e.do(admin, http.MethodGet, "/api/v1/crypto/sources/"+src.ID, nil))
		if done.LastStatus == cryptoinventory.StatusOK && !done.Running {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if done.LastStatus != cryptoinventory.StatusOK || done.AssetCount != 3 || done.CloudIdentity != "123456789012" || done.NextRunAt != "" {
		t.Fatalf("after refresh: %+v", done)
	}
	if rec := e.do(admin, http.MethodPost, "/api/v1/crypto/sources/nope/refresh", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("refresh of a missing source: %d", rec.Code)
	}

	// Delete removes the inventory with it.
	if rec := e.do(admin, http.MethodDelete, "/api/v1/crypto/sources/"+src.ID, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", rec.Code)
	}
	if page := decode[assetPage](t, e.do(admin, http.MethodGet, "/api/v1/crypto/assets", nil)); len(page.Assets) != 0 {
		t.Fatalf("assets survived their source: %d", len(page.Assets))
	}
	for _, action := range []string{"crypto_source.create", "crypto_source.update", "crypto_source.refresh_request", "crypto_source.refresh", "crypto_source.delete"} {
		found := false
		for _, a := range e.audit.entries {
			found = found || (a.Action == action && a.Outcome == AuditOutcomeSuccess)
		}
		if !found {
			t.Errorf("no %s audit row", action)
		}
	}
}

func TestCryptoEnvironmentSourcesAreReadOnly(t *testing.T) {
	e := newCryptoEnv(t)
	t.Setenv("AWS_REGION", "us-east-1")
	if err := syncEnvironmentCryptoSources(context.Background(), e.svc.Store, time.Now()); err != nil {
		t.Fatal(err)
	}
	admin := "crypto-test-token"
	got := decode[[]cryptoSourceView](t, e.do(admin, http.MethodGet, "/api/v1/crypto/sources", nil))
	if len(got) != 1 || !got[0].ReadOnly || got[0].ID != "env-aws" {
		t.Fatalf("list: %+v", got)
	}
	if rec := e.do(admin, http.MethodPut, "/api/v1/crypto/sources/env-aws", map[string]any{"provider": "aws", "name": "x"}); rec.Code != http.StatusConflict {
		t.Fatalf("update: %d", rec.Code)
	}
	if rec := e.do(admin, http.MethodDelete, "/api/v1/crypto/sources/env-aws", nil); rec.Code != http.StatusConflict {
		t.Fatalf("delete: %d", rec.Code)
	}
	if rec := e.do(admin, http.MethodPost, "/api/v1/crypto/sources/env-aws/refresh", nil); rec.Code != http.StatusAccepted {
		t.Fatalf("refresh of an environment source: %d", rec.Code)
	}
	// Let the background run finish before the database is closed.
	for i := 0; i < 250 && e.svc.Runner.Running("env-aws"); i++ {
		time.Sleep(20 * time.Millisecond)
	}
}

func TestCryptoPolicyEndpoints(t *testing.T) {
	e := newCryptoEnv(t)
	admin := "crypto-test-token"
	p := decode[cryptoPolicyView](t, e.do(admin, http.MethodGet, "/api/v1/crypto/policy", nil))
	if p.Profile != "nist-2030" || p.RequireCustomerManagedKeys || len(p.Profiles) != 2 {
		t.Fatalf("default: %+v", p)
	}
	next := cryptopolicy.DefaultSettings()
	next.RequireCustomerManagedKeys, next.Profile = true, "cnsa-2.0"
	if rec := e.do(e.key("viewer", ""), http.MethodPut, "/api/v1/crypto/policy", next); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer put: %d", rec.Code)
	}
	if rec := e.do(admin, http.MethodPut, "/api/v1/crypto/policy", next); rec.Code != http.StatusOK {
		t.Fatalf("put: %d %s", rec.Code, rec.Body.String())
	}
	bad := next
	bad.MaxRotationDays = 1
	if rec := e.do(admin, http.MethodPut, "/api/v1/crypto/policy", bad); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad put: %d %s", rec.Code, rec.Body.String())
	}
	// The policy changes what is raised: provider-managed keys now count.
	res := estate()
	res.Assets = append(res.Assets, cryptoinventory.Asset{Kind: cryptoinventory.KindResource, NativeID: "arn:sqs:q", Name: "q", Subtype: "sqs-queue",
		Encryption: cryptoinventory.EncryptionProviderDefault, Custody: cryptoinventory.CustodyProviderOwned})
	e.seed("", "s1", res)
	got := decode[struct {
		Findings []CryptoFinding `json:"findings"`
	}](t, e.do(admin, http.MethodGet, "/api/v1/crypto/findings", nil))
	var providerKey bool
	for _, f := range got.Findings {
		providerKey = providerKey || f.Code == "resource.provider_managed_key"
	}
	if !providerKey {
		t.Fatalf("policy not applied: %+v", got.Findings)
	}
	updates := 0
	for _, a := range e.audit.entries {
		if a.Action == "crypto.policy.update" && a.Outcome == AuditOutcomeSuccess && strings.Contains(a.ChangeSummary, "cnsa-2.0") {
			updates++
		}
	}
	if updates != 1 {
		t.Fatalf("policy change audited %d times", updates)
	}
}

func TestCryptoTenantIsolation(t *testing.T) {
	e := newCryptoEnv(t)
	t.Setenv("MULTI_TENANCY", "on")
	e.seed("acme", "s-acme", estate())
	e.seed("globex", "s-globex", estate())
	acme, globex := e.key("pki-admin", "acme"), e.key("pki-admin", "globex")
	acmeSrc := decode[cryptoSourceView](t, e.do(acme, http.MethodPost, "/api/v1/crypto/sources",
		map[string]any{"provider": "aws", "name": "prod", "scope": map[string]any{"regions": []string{"us-east-1"}}, "cloud_identity": "123456789012"}))
	if acmeSrc.Tenant != "acme" {
		t.Fatalf("source tenant: %+v", acmeSrc)
	}
	// Each tenant sees only its own estate.
	if page := decode[assetPage](t, e.do(acme, http.MethodGet, "/api/v1/crypto/assets", nil)); len(page.Assets) != 3 {
		t.Fatalf("acme sees %d assets", len(page.Assets))
	}
	for _, a := range decode[assetPage](t, e.do(globex, http.MethodGet, "/api/v1/crypto/assets", nil)).Assets {
		if a.Tenant != "globex" {
			t.Fatalf("globex sees %+v", a)
		}
	}
	var globexAsset string
	for _, a := range decode[assetPage](t, e.do(globex, http.MethodGet, "/api/v1/crypto/assets", nil)).Assets {
		globexAsset = a.ID
	}
	// Another tenant's asset, source and credential are indistinguishable from nothing.
	foreign := e.do(acme, http.MethodGet, "/api/v1/crypto/assets/"+globexAsset, nil)
	missing := e.do(acme, http.MethodGet, "/api/v1/crypto/assets/no-such-asset", nil)
	if foreign.Code != http.StatusNotFound || foreign.Body.String() != missing.Body.String() {
		t.Fatalf("asset oracle: %d %s vs %s", foreign.Code, foreign.Body.String(), missing.Body.String())
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/crypto/sources/" + acmeSrc.ID}, {http.MethodPut, "/api/v1/crypto/sources/" + acmeSrc.ID},
		{http.MethodDelete, "/api/v1/crypto/sources/" + acmeSrc.ID}, {http.MethodPost, "/api/v1/crypto/sources/" + acmeSrc.ID + "/refresh"},
	} {
		rec := e.do(globex, c.method, c.path, map[string]any{"provider": "aws", "name": "x"})
		if rec.Code != http.StatusNotFound {
			t.Errorf("globex %s %s: %d", c.method, c.path, rec.Code)
		}
	}
	if got := decode[[]cryptoSourceView](t, e.do(globex, http.MethodGet, "/api/v1/crypto/sources", nil)); len(got) != 0 {
		t.Fatalf("globex lists acme's sources: %+v", got)
	}
	// "mine" belongs to the default tenant, "theirs" to globex.
	for _, ref := range []string{"mine", "theirs"} {
		rec := e.do(acme, http.MethodPost, "/api/v1/crypto/sources", map[string]any{"provider": "aws", "name": "c-" + ref,
			"scope": map[string]any{"regions": []string{"us-east-1"}}, "credential_ref": ref})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("acme bound %s: %d", ref, rec.Code)
		}
	}
	// Findings and the summary are tenant-scoped too, and so is the policy.
	if f := decode[struct {
		Findings []CryptoFinding `json:"findings"`
	}](t, e.do(acme, http.MethodGet, "/api/v1/crypto/findings", nil)); len(f.Findings) != 2 {
		t.Fatalf("acme findings: %d", len(f.Findings))
	}
	if s := decode[cryptoSummary](t, e.do(acme, http.MethodGet, "/api/v1/crypto/summary", nil)); s.Keys.Total != 1 || s.Sources.Total != 1 {
		t.Fatalf("acme summary: %+v", s)
	}
	next := cryptopolicy.DefaultSettings()
	next.RequireCustomerManagedKeys = true
	if rec := e.do(acme, http.MethodPut, "/api/v1/crypto/policy", next); rec.Code != http.StatusOK {
		t.Fatalf("acme policy: %d", rec.Code)
	}
	if p := decode[cryptoPolicyView](t, e.do(globex, http.MethodGet, "/api/v1/crypto/policy", nil)); p.RequireCustomerManagedKeys {
		t.Fatal("acme's policy applies to globex")
	}
}

func TestKeyInventoryServedFromTheStore(t *testing.T) {
	e := newCryptoEnv(t)
	ctx := context.Background()
	for _, name := range []string{"aws"} {
		if _, err := e.svc.Store.CreateSource(ctx, cryptoinventory.Source{ID: "s1", Provider: name, Name: name, CloudIdentity: "123456789012",
			Scope: cryptoinventory.SourceScope{Regions: []string{"us-east-1"}}, ScheduleMinutes: 60, Enabled: true}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	admin := "crypto-test-token"
	read := func() keyInvBody {
		var out keyInvBody
		rec := e.do(admin, http.MethodGet, "/api/v1/inventory/keys", nil)
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("inventory: %d %s", rec.Code, rec.Body.String())
		}
		return out
	}
	withSSHUserInventoryEmpty(t)
	if got := read(); got.Data.Total != 0 || len(got.Data.Errors) != 1 || got.Data.Errors[0] != "cloud key inventory unavailable: aws-kms" {
		t.Fatalf("before the first refresh: %+v", got.Data)
	}
	e.seed("", "s1", estate())
	if err := e.svc.Store.RecordRun(ctx, "s1", cryptoinventory.StatusOK, "", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	got := read()
	if got.Data.Total != 1 || len(got.Data.Errors) != 0 || strings.Join(got.Data.Providers, ",") != "aws-kms" {
		t.Fatalf("after: %+v", got.Data)
	}
	k := got.Data.Keys[0]
	if k.Provider != "aws-kms" || k.Location != "us-east-1" || k.KeyID != "app-id" || k.Algorithm != "SYMMETRIC_DEFAULT" ||
		k.PQCReadiness != "quantum_safe" || k.RotationEnabled || k.CreatedAt != "2026-01-02T03:04:05Z" {
		t.Fatalf("1.2 shape: %+v", k)
	}
	if err := e.svc.Store.RecordRun(ctx, "s1", cryptoinventory.StatusFailed, "access_denied", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := read(); got.Data.Total != 1 || len(got.Data.Errors) != 1 {
		t.Fatalf("a failed refresh keeps the last keys and says so: %+v", got.Data)
	}
}

func withSSHUserInventoryEmpty(t *testing.T) {
	t.Helper()
	withSSHUserInventory(t, sshkeys.NewInventory())
}
