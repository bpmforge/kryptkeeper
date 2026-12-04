// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	kkdb "kryptkeeper/internal/db"
)

const actionLeakMarker = "KK-PLANTED-WRITE-SECRET-7f3a91"

// fakeActionConfig overrides Get on a ConfigStore; other methods are not used.
type fakeActionConfig struct {
	ConfigStore
	m map[string]string
}

func (f fakeActionConfig) Get(_ context.Context, key string) (ConfigEntry, bool, error) {
	v, ok := f.m[key]
	return ConfigEntry{Key: key, Value: v}, ok, nil
}

// fakeActionCreds is an in-memory OutboundCredentialStore.
type fakeActionCreds struct {
	OutboundCredentialStore
	meta   map[string]OutboundCredentialMeta
	secret map[string][]byte
}

func newFakeActionCreds() *fakeActionCreds {
	return &fakeActionCreds{meta: map[string]OutboundCredentialMeta{}, secret: map[string][]byte{}}
}

func (f *fakeActionCreds) add(id, tenant, secret string) {
	f.meta[id] = OutboundCredentialMeta{ID: id, Name: id, Tenant: tenant}
	f.secret[id] = []byte(secret)
}

func (f *fakeActionCreds) Get(_ context.Context, id string) (OutboundCredentialMeta, error) {
	m, ok := f.meta[id]
	if !ok {
		return OutboundCredentialMeta{}, errOutboundCredentialNotFound
	}
	return m, nil
}

func (f *fakeActionCreds) Resolve(_ context.Context, id string) ([]byte, error) {
	s, ok := f.secret[id]
	if !ok {
		return nil, errOutboundCredentialNotFound
	}
	return slices.Clone(s), nil
}

type actionEnv struct {
	db    *sql.DB
	store *ActionSettingsStore
	creds *fakeActionCreds
	wc    *ActionWriteCredentials
}

func newActionEnv(t *testing.T) *actionEnv {
	t.Helper()
	t.Setenv(ActionsDisabledEnv, "")
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "act.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := kkdb.RunMigrations(db, "sqlite"); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	e := &actionEnv{db: db, store: NewActionSettingsStore(db, false), creds: newFakeActionCreds()}
	e.wc = &ActionWriteCredentials{Settings: e.store, Creds: e.creds}
	e.creds.add("read-a", "acme", "read-secret")
	e.creds.add("write-a", "acme", actionLeakMarker)
	e.creds.add("write-g", "globex", "other-tenant-secret")
	e.source(t, "src-a", "acme", "aws", "read-a")
	e.source(t, "src-g", "globex", "aws", "")
	return e
}

func (e *actionEnv) source(t *testing.T, id, tenant, provider, readRef string) {
	t.Helper()
	_, err := e.db.Exec(`INSERT INTO crypto_sources (id, tenant, provider, name, scope, credential_ref, created_at, updated_at)
VALUES (?, ?, ?, ?, '{}', ?, '2026-12-03T00:00:00Z', '2026-12-03T00:00:00Z')`, id, tenant, provider, id, readRef)
	if err != nil {
		t.Fatal(err)
	}
}

// turnOn makes src-a fully available.
func (e *actionEnv) turnOn(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	if err := e.store.SetTenantEnabled(ctx, "acme", true, "alice", "appr-1"); err != nil {
		t.Fatal(err)
	}
	if err := e.wc.Attach(ctx, "acme", "src-a", "write-a"); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetSourceEnabled(ctx, "acme", "src-a", true); err != nil {
		t.Fatal(err)
	}
}

func TestActionDefaultsOffOnFreshInstall(t *testing.T) {
	e := newActionEnv(t)
	ctx := context.Background()
	on, err := e.store.TenantEnabled(ctx, "acme")
	if err != nil || on {
		t.Fatalf("tenant switch = %v, %v; want off", on, err)
	}
	st, err := e.store.Source(ctx, "acme", "src-a")
	if err != nil || st.Enabled || st.WriteRef != "" {
		t.Fatalf("source = %+v, %v; want off with no write credential", st, err)
	}
	av, err := e.store.Gate(ctx, "acme", "src-a")
	if err != nil || av.Allowed || av.Reason != ActionTenantOff {
		t.Fatalf("gate = %+v, %v; want tenant_disabled", av, err)
	}
	// The database refuses an enabled tenant row without an approval id.
	if _, err := e.db.Exec(`INSERT INTO action_tenant_settings (tenant, enabled, updated_at) VALUES ('x', TRUE, 'now')`); err == nil {
		t.Fatal("enabled row without approval id was accepted")
	}
}

func TestActionLimitDefaultsAndOverrideOrder(t *testing.T) {
	ctx := context.Background()
	for _, k := range []string{actionMaxOpenDef.EnvVar, actionMaxRunsDef.EnvVar, actionObservationDef.EnvVar, actionRollbackDef.EnvVar} {
		t.Setenv(k, "")
	}
	want := ActionLimits{MaxOpenPerSource: 5, MaxRunsPerDay: 3, ObservationWindow: 7 * 24 * time.Hour, RollbackGrace: 24 * time.Hour}
	for name, store := range map[string]ConfigStore{"nil store": nil, "empty store": fakeActionConfig{m: map[string]string{}}} {
		got, err := LoadActionLimits(ctx, store)
		if err != nil || got != want {
			t.Fatalf("%s: got %+v, %v; want D-384 defaults %+v", name, got, err, want)
		}
	}

	t.Setenv(actionMaxOpenDef.EnvVar, "8")
	got, _ := LoadActionLimits(ctx, nil)
	if got.MaxOpenPerSource != 8 {
		t.Fatalf("env override: %d", got.MaxOpenPerSource)
	}
	// A stored value beats the environment.
	store := fakeActionConfig{m: map[string]string{configKeyActionMaxOpen: "2", configKeyActionRollback: "48", configKeyActionObservation: "14", configKeyActionMaxRuns: "1"}}
	got, _ = LoadActionLimits(ctx, store)
	if got.MaxOpenPerSource != 2 || got.RollbackGrace != 48*time.Hour || got.ObservationWindow != 14*24*time.Hour || got.MaxRunsPerDay != 1 {
		t.Fatalf("db override: %+v", got)
	}
	// Bad stored or env values fall back to the default, not to a wider limit.
	for _, bad := range []string{"0", "-1", "abc", "9999", "1.5"} {
		got, _ = LoadActionLimits(ctx, fakeActionConfig{m: map[string]string{configKeyActionMaxOpen: bad, configKeyActionMaxRuns: bad}})
		if got.MaxOpenPerSource != 5 || got.MaxRunsPerDay != 3 {
			t.Fatalf("bad value %q gave %+v", bad, got)
		}
	}
}

func TestActionsKilledValues(t *testing.T) {
	cases := map[string]bool{
		"": false, " ": false, "0": false, "false": false, "FALSE": false,
		"1": true, "true": true, "TRUE": true, "yes": true, "on": true, "garbage": true,
	}
	for v, want := range cases {
		t.Setenv(ActionsDisabledEnv, v)
		if got := ActionsKilled(); got != want {
			t.Errorf("%s=%q: killed = %v, want %v", ActionsDisabledEnv, v, got, want)
		}
	}
}

func TestActionGateOrder(t *testing.T) {
	ctx := context.Background()
	e := newActionEnv(t)

	step := func(name string, want ActionRefusal) {
		t.Helper()
		av, err := e.store.Gate(ctx, "acme", "src-a")
		if err != nil || av.Reason != want || av.Allowed != (want == ActionAllowed) {
			t.Fatalf("%s: gate = %+v, %v; want %q", name, av, err, want)
		}
		if want != ActionAllowed && av.Missing == "" {
			t.Fatalf("%s: refusal names no missing setting", name)
		}
	}
	step("fresh", ActionTenantOff)
	if err := e.store.SetTenantEnabled(ctx, "acme", true, "alice", "appr-1"); err != nil {
		t.Fatal(err)
	}
	step("tenant on", ActionSourceOff)
	if err := e.store.SetSourceEnabled(ctx, "acme", "src-a", true); !errors.Is(err, ErrActionNeedsCredential) {
		t.Fatalf("enabling a source with no write credential: %v", err)
	}
	if err := e.wc.Attach(ctx, "acme", "src-a", "write-a"); err != nil {
		t.Fatal(err)
	}
	step("credential, source still off", ActionSourceOff)
	if err := e.store.SetSourceEnabled(ctx, "acme", "src-a", true); err != nil {
		t.Fatal(err)
	}
	step("all on", ActionAllowed)

	// The kill switch overrides every setting, and is re-read on every call.
	t.Setenv(ActionsDisabledEnv, "1")
	step("kill switch", ActionKillSwitch)
	t.Setenv(ActionsDisabledEnv, "0")
	step("kill switch released", ActionAllowed)

	// The kill switch needs no database: it answers with the store closed.
	t.Setenv(ActionsDisabledEnv, "1")
	_ = e.db.Close()
	if av, err := e.store.Gate(ctx, "acme", "src-a"); err != nil || av.Reason != ActionKillSwitch {
		t.Fatalf("kill switch with database down: %+v, %v", av, err)
	}
}

func TestActionTenantEnableNeedsApproval(t *testing.T) {
	e := newActionEnv(t)
	ctx := context.Background()
	for _, c := range []struct{ by, appr string }{{"alice", ""}, {"", "appr-1"}, {" ", " "}} {
		if err := e.store.SetTenantEnabled(ctx, "acme", true, c.by, c.appr); !errors.Is(err, ErrActionApprovalRequired) {
			t.Errorf("by=%q approval=%q: %v", c.by, c.appr, err)
		}
	}
	if on, _ := e.store.TenantEnabled(ctx, "acme"); on {
		t.Fatal("refused enable still switched the tenant on")
	}
	if err := e.store.SetTenantEnabled(ctx, "acme", true, "alice", "appr-1"); err != nil {
		t.Fatal(err)
	}
	if on, _ := e.store.TenantEnabled(ctx, "acme"); !on {
		t.Fatal("tenant not on")
	}
	if on, _ := e.store.TenantEnabled(ctx, "globex"); on {
		t.Fatal("another tenant switched on")
	}
	// Turning off needs no approval.
	if err := e.store.SetTenantEnabled(ctx, "acme", false, "", ""); err != nil {
		t.Fatal(err)
	}
	if on, _ := e.store.TenantEnabled(ctx, "acme"); on {
		t.Fatal("tenant still on")
	}
}

func TestActionAttachWriteCredential(t *testing.T) {
	e := newActionEnv(t)
	ctx := context.Background()
	cases := []struct {
		name, tenant, source, ref string
		want                      error
	}{
		{"same as read credential", "acme", "src-a", "read-a", ErrWriteCredentialSameAsRead},
		{"reference from another tenant", "acme", "src-a", "write-g", ErrWriteCredentialUnknown},
		{"unknown reference", "acme", "src-a", "nope", ErrWriteCredentialUnknown},
		{"empty reference", "acme", "src-a", " ", ErrWriteCredentialUnknown},
		{"source of another tenant", "acme", "src-g", "write-a", ErrActionSourceNotFound},
		{"missing source", "acme", "src-zzz", "write-a", ErrActionSourceNotFound},
		{"valid", "acme", "src-a", "write-a", nil},
	}
	for _, c := range cases {
		err := e.wc.Attach(ctx, c.tenant, c.source, c.ref)
		if !errors.Is(err, c.want) && !(c.want == nil && err == nil) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
	st, _ := e.store.Source(ctx, "acme", "src-a")
	if st.WriteRef != "write-a" {
		t.Fatalf("write ref = %q", st.WriteRef)
	}
	if st.Enabled {
		t.Fatal("attaching a credential switched the source on")
	}
	foreign, _ := e.store.Source(ctx, "globex", "src-g")
	if foreign.WriteRef != "" {
		t.Fatal("a refused attach changed another tenant's source")
	}

	// Detach clears the credential and switches the source off.
	e.turnOn(t)
	if err := e.wc.Detach(ctx, "acme", "src-a"); err != nil {
		t.Fatal(err)
	}
	st, _ = e.store.Source(ctx, "acme", "src-a")
	if st.WriteRef != "" || st.Enabled {
		t.Fatalf("after detach: %+v", st)
	}
}

func TestActionResolveRechecksCredentialRules(t *testing.T) {
	e := newActionEnv(t)
	ctx := context.Background()
	e.turnOn(t)
	if c, err := e.wc.ResolveWriteCredential(ctx, "acme", "src-a"); err != nil || !bytes.Equal(c.Bytes(), []byte(actionLeakMarker)) {
		t.Fatalf("resolve: %v", err)
	}
	// A row edited behind the API to the read credential is refused at run time.
	if _, err := e.db.Exec(`UPDATE crypto_sources SET act_credential_ref = 'read-a' WHERE id = 'src-a'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.wc.ResolveWriteCredential(ctx, "acme", "src-a"); !errors.Is(err, ErrWriteCredentialSameAsRead) {
		t.Fatalf("read credential at run time: %v", err)
	}
	// ... and so is a credential that moved to another tenant.
	if _, err := e.db.Exec(`UPDATE crypto_sources SET act_credential_ref = 'write-g' WHERE id = 'src-a'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.wc.ResolveWriteCredential(ctx, "acme", "src-a"); !errors.Is(err, ErrWriteCredentialUnknown) {
		t.Fatalf("foreign credential at run time: %v", err)
	}
	// The kill switch stops resolution.
	_, _ = e.db.Exec(`UPDATE crypto_sources SET act_credential_ref = 'write-a' WHERE id = 'src-a'`)
	t.Setenv(ActionsDisabledEnv, "1")
	if _, err := e.wc.ResolveWriteCredential(ctx, "acme", "src-a"); err == nil {
		t.Fatal("resolved with the kill switch set")
	}
}

// No write credential value appears in an API view, a formatted value, JSON,
// an error, a log line or any column of the tables this ticket owns.
func TestActionWriteCredentialNeverLeaks(t *testing.T) {
	e := newActionEnv(t)
	ctx := context.Background()
	e.turnOn(t)

	var logs bytes.Buffer
	prevOut := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prevOut) })

	cred, err := e.wc.ResolveWriteCredential(ctx, "acme", "src-a")
	if err != nil {
		t.Fatal(err)
	}
	view, err := e.wc.View(ctx, "acme", "src-a")
	if err != nil {
		t.Fatal(err)
	}
	viewJSON, _ := json.Marshal(view)
	credJSON, _ := json.Marshal(map[string]any{"c": cred, "p": &cred})
	log.Printf("resolved %v %+v %#v %s %q", cred, cred, cred, cred, cred)

	probeErr := fmt.Errorf("provider said no to %s", actionLeakMarker)
	res, err := e.wc.TestWriteAccess(ctx, probeFunc(func(context.Context, string, WriteCredential) (AttachedPolicy, error) {
		return AttachedPolicy{}, probeErr
	}), "acme", "src-a")
	if err != nil {
		t.Fatal(err)
	}
	resJSON, _ := json.Marshal(res)

	outputs := map[string]string{
		"view": string(viewJSON), "credential json": string(credJSON), "log": logs.String(),
		"test result": string(resJSON), "String": cred.String(),
		"formatted": fmt.Sprintf("%v|%+v|%#v|%s|%q|%x", cred, cred, cred, cred, cred, cred),
	}
	if _, err := e.wc.ResolveWriteCredential(ctx, "acme", "src-zzz"); err != nil {
		outputs["error"] = err.Error()
	}
	for name, out := range outputs {
		if strings.Contains(out, actionLeakMarker) {
			t.Errorf("%s contains the write credential", name)
		}
	}
	if !strings.Contains(outputs["credential json"], redacted) {
		t.Errorf("credential JSON is not redacted: %s", credJSON)
	}

	// Every column of the tables this ticket owns.
	for _, q := range []string{`SELECT * FROM crypto_sources`, `SELECT * FROM action_tenant_settings`} {
		rows, err := e.db.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(fmt.Sprint(vals...), actionLeakMarker) {
				t.Errorf("%s holds the write credential value", q)
			}
		}
		_ = rows.Close()
	}

	// Zero wipes the held copy.
	held := cred.Bytes()
	cred.Zero()
	if bytes.Contains(held, []byte(actionLeakMarker)) {
		t.Error("Zero left the secret in memory")
	}
}

type probeFunc func(context.Context, string, WriteCredential) (AttachedPolicy, error)

func (f probeFunc) AttachedPolicy(ctx context.Context, p string, c WriteCredential) (AttachedPolicy, error) {
	return f(ctx, p, c)
}

func TestEvaluateWriteAccess(t *testing.T) {
	aws, _ := PublishedWritePolicyFor("aws")
	exact := slices.Clone(aws.Required)
	cases := []struct {
		name     string
		provider string
		in       AttachedPolicy
		state    WriteAccessState
		extra    []string
		missing  int
	}{
		{"exact required set", "aws", AttachedPolicy{Known: true, Permissions: exact}, WriteAccessMatches, nil, 0},
		{"required plus optional", "aws", AttachedPolicy{Known: true, Permissions: append(slices.Clone(exact), "kms:RotateKeyOnDemand")}, WriteAccessMatches, nil, 0},
		{"case differs", "aws", AttachedPolicy{Known: true, Permissions: []string{"KMS:ENABLEKEYROTATION", "kms:disablekeyrotation", "kms:getkeyrotationstatus", "s3:putencryptionconfiguration", "s3:getencryptionconfiguration"}}, WriteAccessMatches, nil, 0},
		{"missing one is not wider", "aws", AttachedPolicy{Known: true, Permissions: exact[1:]}, WriteAccessMatches, nil, 1},
		{"wildcard is wider", "aws", AttachedPolicy{Known: true, Permissions: append(slices.Clone(exact), "kms:*")}, WriteAccessWider, []string{"kms:*"}, 0},
		{"destructive extra", "aws", AttachedPolicy{Known: true, Permissions: append(slices.Clone(exact), "kms:ScheduleKeyDeletion", "kms:ScheduleKeyDeletion", "s3:PutObject")}, WriteAccessWider, []string{"kms:ScheduleKeyDeletion", "s3:PutObject"}, 0},
		{"wider and missing", "aws", AttachedPolicy{Known: true, Permissions: []string{"*"}}, WriteAccessWider, []string{"*"}, len(exact)},
		{"unreadable policy", "aws", AttachedPolicy{Known: false, Reason: "iam:GetRolePolicy denied"}, WriteAccessCannotTell, nil, 0},
		{"unreadable no reason", "azure", AttachedPolicy{Known: false}, WriteAccessCannotTell, nil, 0},
		{"unknown provider", "ibm", AttachedPolicy{Known: true}, WriteAccessCannotTell, nil, 0},
		{"gcp match", "gcp", AttachedPolicy{Known: true, Permissions: []string{"cloudkms.cryptoKeys.get", "cloudkms.cryptoKeys.update", "storage.buckets.get", "storage.buckets.update"}}, WriteAccessMatches, nil, 0},
		{"gcp owner role", "gcp", AttachedPolicy{Known: true, Permissions: []string{"cloudkms.cryptoKeys.get", "cloudkms.cryptoKeys.update", "storage.buckets.get", "storage.buckets.update", "cloudkms.cryptoKeys.setIamPolicy"}}, WriteAccessWider, []string{"cloudkms.cryptoKeys.setIamPolicy"}, 0},
	}
	for _, c := range cases {
		got := EvaluateWriteAccess(c.provider, c.in)
		if got.State != c.state || !slices.Equal(got.Extra, c.extra) || len(got.Missing) != c.missing {
			t.Errorf("%s: %+v; want state %s extra %v missing %d", c.name, got, c.state, c.extra, c.missing)
		}
		if got.State == WriteAccessCannotTell && got.Reason == "" {
			t.Errorf("%s: cannot_tell without a reason", c.name)
		}
	}
	// Every provider the source table allows for acting has a published policy.
	for _, p := range []string{"aws", "azure", "gcp", "vault"} {
		if pol, ok := PublishedWritePolicyFor(p); !ok || len(pol.Required) == 0 {
			t.Errorf("no published policy for %s", p)
		}
	}
	// The returned policy is a copy.
	pol, _ := PublishedWritePolicyFor("aws")
	pol.Required[0] = "tampered"
	if again, _ := PublishedWritePolicyFor("aws"); again.Required[0] == "tampered" {
		t.Error("PublishedWritePolicyFor leaks its backing array")
	}
}

func TestTestWriteAccessStates(t *testing.T) {
	e := newActionEnv(t)
	ctx := context.Background()
	aws, _ := PublishedWritePolicyFor("aws")
	probe := func(p AttachedPolicy, err error) WriteAccessProbe {
		return probeFunc(func(_ context.Context, provider string, c WriteCredential) (AttachedPolicy, error) {
			if provider != "aws" || len(c.Bytes()) == 0 {
				t.Errorf("probe got provider %q, credential length %d", provider, len(c.Bytes()))
			}
			return p, err
		})
	}

	// No credential yet.
	if r, err := e.wc.TestWriteAccess(ctx, probe(AttachedPolicy{}, nil), "acme", "src-a"); err != nil || r.State != WriteAccessCannotTell {
		t.Fatalf("no credential: %+v, %v", r, err)
	}
	if err := e.wc.Attach(ctx, "acme", "src-a", "write-a"); err != nil {
		t.Fatal(err)
	}
	// The test works before the source or tenant is switched on.
	r, err := e.wc.TestWriteAccess(ctx, probe(AttachedPolicy{Known: true, Permissions: aws.Required}, nil), "acme", "src-a")
	if err != nil || r.State != WriteAccessMatches {
		t.Fatalf("matches: %+v, %v", r, err)
	}
	r, _ = e.wc.TestWriteAccess(ctx, probe(AttachedPolicy{Known: true, Permissions: append(slices.Clone(aws.Required), "kms:*")}, nil), "acme", "src-a")
	if r.State != WriteAccessWider || !slices.Equal(r.Extra, []string{"kms:*"}) {
		t.Fatalf("wider: %+v", r)
	}
	r, _ = e.wc.TestWriteAccess(ctx, probe(AttachedPolicy{Known: false, Reason: "access policy model"}, nil), "acme", "src-a")
	if r.State != WriteAccessCannotTell || r.Reason != "access policy model" {
		t.Fatalf("cannot tell: %+v", r)
	}
	r, _ = e.wc.TestWriteAccess(ctx, probe(AttachedPolicy{}, errors.New("boom")), "acme", "src-a")
	if r.State != WriteAccessCannotTell || strings.Contains(r.Reason, "boom") {
		t.Fatalf("probe error: %+v", r)
	}
	r, _ = e.wc.TestWriteAccess(ctx, nil, "acme", "src-a")
	if r.State != WriteAccessCannotTell {
		t.Fatalf("nil probe: %+v", r)
	}
	// Tenant isolation.
	if _, err := e.wc.TestWriteAccess(ctx, probe(AttachedPolicy{}, nil), "globex", "src-a"); !errors.Is(err, ErrActionSourceNotFound) {
		t.Fatalf("foreign tenant: %v", err)
	}
	// The kill switch stops the probe.
	t.Setenv(ActionsDisabledEnv, "1")
	called := false
	r, _ = e.wc.TestWriteAccess(ctx, probeFunc(func(context.Context, string, WriteCredential) (AttachedPolicy, error) {
		called = true
		return AttachedPolicy{}, nil
	}), "acme", "src-a")
	if called || r.State != WriteAccessCannotTell {
		t.Fatalf("kill switch: called=%v %+v", called, r)
	}
}
