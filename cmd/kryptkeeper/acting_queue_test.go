// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"kryptkeeper/internal/bootstrap"
	"kryptkeeper/internal/cryptoact"
	inv "kryptkeeper/internal/cryptoinventory"
	kkdb "kryptkeeper/internal/db"
)

const actMarker = "SECRET-MARKER-5d21aa"

type routeFake struct {
	typ   string
	calls *[]string
	name  string
}

func (f routeFake) Type() string           { return f.typ }
func (f routeFake) Class() cryptoact.Class { return cryptoact.ClassA }
func (f routeFake) Plan(context.Context, cryptoact.PlanRequest) (cryptoact.Plan, error) {
	*f.calls = append(*f.calls, f.name+":plan")
	return cryptoact.Plan{}, nil
}
func (f routeFake) Execute(context.Context, cryptoact.StepInput) error {
	*f.calls = append(*f.calls, f.name+":exec")
	return nil
}
func (f routeFake) Undo(context.Context, cryptoact.StepInput) error {
	*f.calls = append(*f.calls, f.name+":undo")
	return nil
}
func (f routeFake) Verify(context.Context, cryptoact.Plan) (cryptoact.VerifyResult, error) {
	*f.calls = append(*f.calls, f.name+":verify")
	return cryptoact.VerifyResult{OK: true}, nil
}

func TestRouterSendsEachCallToTheSourcesProvider(t *testing.T) {
	var calls []string
	mk := func(name string) *cryptoact.Registry {
		r := cryptoact.NewRegistry()
		if err := r.Register(routeFake{"crypto.key.enable_rotation", &calls, name}); err != nil {
			t.Fatal(err)
		}
		return r
	}
	var seenTenants []string
	of := func(_ context.Context, tenant, id string) (string, error) {
		seenTenants = append(seenTenants, tenant)
		switch id {
		case "a":
			return "aws", nil
		case "g":
			return "gcp", nil
		case "z":
			return "azure", nil // no registry for it
		}
		return "", errors.New("no source")
	}
	reg, err := buildRoutedRegistry(map[string]*cryptoact.Registry{"aws": mk("aws"), "gcp": mk("gcp")}, of)
	if err != nil {
		t.Fatal(err)
	}
	act, err := reg.Get("crypto.key.enable_rotation")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	plan := func(src string) cryptoact.Plan { return cryptoact.Plan{Resource: cryptoact.Resource{SourceID: src}} }
	_, _ = act.Plan(ctx, cryptoact.PlanRequest{Tenant: "t", SourceID: "a"})
	_ = act.Execute(ctx, cryptoact.StepInput{Tenant: "t", Plan: plan("g")})
	_, _ = act.Verify(ctx, plan("a"))
	_ = act.Undo(ctx, cryptoact.StepInput{Tenant: "t", Plan: plan("g")})
	if strings.Join(calls, ",") != "aws:plan,gcp:exec,aws:verify,gcp:undo" {
		t.Fatalf("calls: %v", calls)
	}
	if seenTenants[2] != "" || seenTenants[0] != "t" {
		t.Errorf("tenants %v: verify must look the source up by id alone", seenTenants)
	}
	for _, src := range []string{"z", "missing"} {
		if err := act.Execute(ctx, cryptoact.StepInput{Tenant: "t", Plan: plan(src)}); !errors.Is(err, cryptoact.ErrUnknownType) {
			t.Errorf("source %s: %v", src, err)
		}
	}
}

func TestRegisterProvidersRegistersBothTypes(t *testing.T) {
	c := &actClients{creds: &bootstrap.ActionCredentials{}}
	reg, err := c.registerProviders()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(reg.Types(), ","); got != "crypto.default_encryption.set,crypto.key.enable_rotation" {
		t.Fatalf("types: %s", got)
	}
	for _, ty := range reg.Types() {
		a, _ := reg.Get(ty)
		if a.Class() != cryptoact.ClassA {
			t.Errorf("%s class %s", ty, a.Class())
		}
	}
}

func TestAWSConfigRefusesWhatItCannotDoHonestly(t *testing.T) {
	c := &actClients{}
	src := inv.Source{Provider: inv.ProviderAWS, CloudIdentity: "123456789012", Scope: inv.SourceScope{Regions: []string{"eu-west-1"}}}
	cfg, owner, err := c.awsConfig(src, inv.Credentials{AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: actMarker}, "")
	if err != nil || cfg.Region != "eu-west-1" || owner != "123456789012" || cfg.RetryMaxAttempts != 1 {
		t.Fatalf("config: %+v %q %v", cfg, owner, err)
	}
	cfg, _, _ = c.awsConfig(src, inv.Credentials{AccessKeyID: "A", SecretAccessKey: "B"}, "us-east-2")
	if cfg.Region != "us-east-2" {
		t.Error("explicit region ignored")
	}
	for name, tc := range map[string]struct {
		src inv.Source
		cr  inv.Credentials
	}{
		"ambient identity": {src, inv.Credentials{}},
		"half a key":       {src, inv.Credentials{AccessKeyID: "A"}},
		"no region":        {inv.Source{Provider: inv.ProviderAWS}, inv.Credentials{AccessKeyID: "A", SecretAccessKey: actMarker}},
		"other provider":   {inv.Source{Provider: inv.ProviderGCP}, inv.Credentials{AccessKeyID: "A", SecretAccessKey: actMarker}},
	} {
		_, _, err := c.awsConfig(tc.src, tc.cr, "")
		if err == nil || strings.Contains(err.Error(), actMarker) {
			t.Errorf("%s: err %v", name, err)
		}
	}
}

// A source of a provider with no registered executor: the router says so
// instead of trying a credential it cannot use.
func TestUnregisteredProviderSourcesAreNotRoutable(t *testing.T) {
	c := &actClients{creds: &bootstrap.ActionCredentials{}}
	reg, err := c.registerProviders()
	if err != nil {
		t.Fatal(err)
	}
	act, _ := reg.Get("crypto.key.enable_rotation")
	for _, prov := range []string{inv.ProviderVault, "other"} {
		r := act.(*providerRouter)
		r.providerOf = func(context.Context, string, string) (string, error) { return prov, nil }
		if err := act.Execute(context.Background(), cryptoact.StepInput{Tenant: "t", Plan: cryptoact.Plan{Resource: cryptoact.Resource{SourceID: "s"}}}); !errors.Is(err, cryptoact.ErrUnknownType) {
			t.Errorf("%s: %v", prov, err)
		}
	}
}

type captureAudit struct {
	bootstrap.AuditProvider
	entries []bootstrap.AuditEntry
}

func (c *captureAudit) AppendEntry(_ context.Context, e bootstrap.AuditEntry) error {
	c.entries = append(c.entries, e)
	return nil
}

func TestNeedsAttentionHookWritesAuditRowAndLogWithoutSecrets(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	plan := cryptoact.Plan{ActionType: "crypto.key.enable_rotation", Class: cryptoact.ClassA,
		Resource: cryptoact.Resource{SourceID: "s", Kind: "kms_key", ID: "arn:key/1"}}
	pj, _ := plan.Marshal()
	a := &captureAudit{}
	needsAttentionHook(a)(context.Background(), cryptoact.Run{ID: "run-1", Tenant: "acme", State: cryptoact.StateNeedsAttention,
		ErrorClass: "undo_error", PlanJSON: pj})
	if len(a.entries) != 1 {
		t.Fatalf("entries %d", len(a.entries))
	}
	e := a.entries[0]
	if e.Action != "action.run.needs_attention" || e.Outcome != bootstrap.AuditOutcomeFailure || e.ResourceID != "run-1" || e.Tenant != "acme" ||
		!strings.Contains(e.ChangeSummary, "undo_error") || !strings.Contains(e.ChangeSummary, "arn:key/1") {
		t.Errorf("entry %+v", e)
	}
	if !strings.Contains(buf.String(), "needs attention") {
		t.Errorf("no log line: %q", buf.String())
	}
	needsAttentionHook(nil)(context.Background(), cryptoact.Run{ID: "x"}) // no audit provider: no panic
}

func actingTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "core.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	if err := kkdb.RunMigrations(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestActingQueueOptionsMountsRunAPIAndStops(t *testing.T) {
	t.Setenv("KRYPTKEEPER_DATA_DIR", t.TempDir())
	t.Setenv("APP_CREDENTIAL_STORE_PASSPHRASE", "test-passphrase-for-the-store-0001")
	t.Setenv(bootstrap.ActionsDisabledEnv, "true") // killed: no queue, run API and drain still on
	t.Setenv("AUTH_MODE", "bootstrap")
	t.Setenv("APP_BOOTSTRAP_TOKEN", "root-token")
	t.Setenv("APP_API_KEY_PEPPER", "test-pepper-32-chars-minimum!!!!")
	t.Setenv("APP_API_KEY_AUTH_ENABLED", "true")

	if opt, stop := actingQueueOptions(actingDeps{}); opt != nil {
		t.Fatal("no database must give no option")
	} else {
		stop()
	}
	db := actingTestDB(t)
	opt, stop := actingQueueOptions(actingDeps{DB: db, Auth: bootstrap.NewAuthenticatorFromEnv(), Config: nil})
	if opt == nil {
		t.Fatal("no option")
	}
	mux := http.NewServeMux()
	opt(&bootstrap.ServerConfig{Mux: mux})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/actions/runs", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("run API not mounted or open: %d", rec.Code)
	}
	// The proposal and settings routes are mounted too (401 without a token, not 404),
	// also with the kill switch set, so an operator can still switch things off.
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/actions/suggestions?asset_id=x"}, {http.MethodPost, "/api/v1/actions/dry-run"},
		{http.MethodPost, "/api/v1/actions/proposals"}, {http.MethodPost, "/api/v1/actions/test-write-access"},
		{http.MethodGet, "/api/v1/actions/settings"}, {http.MethodPut, "/api/v1/actions/settings"},
		{http.MethodPut, "/api/v1/actions/sources/s1"}, {http.MethodPut, "/api/v1/actions/sources/s1/write-credential"},
		{http.MethodDelete, "/api/v1/actions/sources/s1/write-credential"},
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(c.method, c.path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s: %d, want 401", c.method, c.path, rec.Code)
		}
	}
	done := make(chan struct{})
	go func() { stop(); stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not return")
	}
}
