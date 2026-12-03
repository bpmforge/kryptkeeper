// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func awsSource() Source {
	return Source{
		Provider: ProviderAWS, Name: "prod", CredentialRef: "cred-1", ScheduleMinutes: 360, Enabled: true,
		Scope: SourceScope{Regions: []string{"us-east-1"}},
	}
}

func TestSourceValidate(t *testing.T) {
	const allow = "127.0.0.1:4566, emulator.test"
	ok := func(mut func(*Source)) Source {
		s := awsSource()
		mut(&s)
		return s
	}
	azure := func(mut func(*Source)) Source {
		s := Source{Provider: ProviderAzure, Name: "az", CredentialRef: "c", ScheduleMinutes: 60,
			Scope: SourceScope{SubscriptionID: "00000000-0000-0000-0000-000000000000"}}
		mut(&s)
		return s
	}
	gcp := func(mut func(*Source)) Source {
		s := Source{Provider: ProviderGCP, Name: "g", CredentialRef: "c", ScheduleMinutes: 60,
			Scope: SourceScope{ProjectID: "example-project"}}
		mut(&s)
		return s
	}
	valid := map[string]Source{
		"aws static":       awsSource(),
		"aws ambient":      ok(func(s *Source) { s.CredentialRef, s.CloudIdentity = "", "123456789012" }),
		"aws endpoint":     ok(func(s *Source) { s.EndpointURL = "http://127.0.0.1:4566" }),
		"aws endpoint dns": ok(func(s *Source) { s.EndpointURL = "https://emulator.test:8443/" }),
		"aws services":     ok(func(s *Source) { s.Scope.Services = []string{"kms", "s3"} }),
		"azure":            azure(func(*Source) {}),
		"azure vault":      azure(func(s *Source) { s.Scope.VaultURLs = []string{"https://team-kv.vault.azure.net"} }),
		"azure env": azure(func(s *Source) {
			s.CredentialRef = ""
			s.Scope = SourceScope{FromEnvironment: true, VaultURLs: []string{"https://team-kv.vault.azure.net/"}}
		}),
		"gcp":      gcp(func(*Source) {}),
		"gcp ring": gcp(func(s *Source) { s.Scope.KeyRings = []string{"projects/example-project/locations/global/keyRings/app"} }),
	}
	for name, s := range valid {
		if err := s.Validate(allow); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	invalidCases := map[string]Source{
		"provider":            ok(func(s *Source) { s.Provider = "oci" }),
		"no name":             ok(func(s *Source) { s.Name = " " }),
		"control in name":     ok(func(s *Source) { s.Name = "a\nb" }),
		"schedule":            ok(func(s *Source) { s.ScheduleMinutes = 1 }),
		"service":             ok(func(s *Source) { s.Scope.Services = []string{"lambda"} }),
		"no region":           ok(func(s *Source) { s.Scope.Regions = nil }),
		"region injects host": ok(func(s *Source) { s.Scope.Regions = []string{"us-east-1.attacker.test/"} }),
		"ambient unpinned":    ok(func(s *Source) { s.CredentialRef = "" }),
		"bad account":         ok(func(s *Source) { s.CloudIdentity = "12345" }),
		"endpoint not listed": ok(func(s *Source) { s.EndpointURL = "http://127.0.0.1:9999" }),
		"endpoint userinfo":   ok(func(s *Source) { s.EndpointURL = "http://u:p@127.0.0.1:4566" }),
		"endpoint path":       ok(func(s *Source) { s.EndpointURL = "http://emulator.test/steal" }),
		"endpoint scheme":     ok(func(s *Source) { s.EndpointURL = "file://emulator.test" }),
		"endpoint ambient": ok(func(s *Source) {
			s.EndpointURL, s.CredentialRef, s.CloudIdentity = "http://127.0.0.1:4566", "", "123456789012"
		}),
		"azure ambient":      azure(func(s *Source) { s.CredentialRef, s.CloudIdentity = "", s.Scope.SubscriptionID }),
		"gcp ambient":        gcp(func(s *Source) { s.CredentialRef, s.CloudIdentity = "", s.Scope.ProjectID }),
		"azure endpoint":     azure(func(s *Source) { s.EndpointURL = "http://127.0.0.1:4566" }),
		"azure no scope":     azure(func(s *Source) { s.Scope = SourceScope{} }),
		"azure sub":          azure(func(s *Source) { s.Scope.SubscriptionID = "../.." }),
		"azure foreign host": azure(func(s *Source) { s.Scope.VaultURLs = []string{"https://vault.azure.net.attacker.test"} }),
		"azure http vault":   azure(func(s *Source) { s.Scope.VaultURLs = []string{"http://team-kv.vault.azure.net"} }),
		"azure pin differs":  azure(func(s *Source) { s.CloudIdentity = "11111111-1111-1111-1111-111111111111" }),
		"gcp project":        gcp(func(s *Source) { s.Scope.ProjectID = "p/../q" }),
		"gcp ring path":      gcp(func(s *Source) { s.Scope.KeyRings = []string{"projects/example-project/../x"} }),
		"gcp pin differs":    gcp(func(s *Source) { s.CloudIdentity = "other-project" }),
	}
	for name, s := range invalidCases {
		err := s.Validate(allow)
		if !errors.Is(err, ErrInvalidSource) {
			t.Errorf("%s accepted: %v", name, err)
		}
		if err != nil && strings.Contains(err.Error(), "attacker.test") {
			t.Errorf("%s echoes the value: %v", name, err)
		}
	}
	if err := awsSource().Validate(""); err != nil {
		t.Errorf("no allow list must not affect real endpoints: %v", err)
	}
}

func TestSourceRowsAreTenantBound(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		src := awsSource()
		src.Tenant = "acme"
		created, err := s.CreateSource(ctx, src, t0)
		if err != nil || created.ID == "" {
			t.Fatalf("create: %v", err)
		}
		if _, err := s.CreateSource(ctx, src, t0); !errors.Is(err, ErrSourceExists) {
			t.Fatalf("duplicate name: %v", err)
		}
		src.Tenant = "globex"
		if _, err := s.CreateSource(ctx, src, t0); err != nil {
			t.Fatalf("same name in another tenant: %v", err)
		}
		if _, err := s.GetSource(ctx, Scope{Tenant: "globex"}, created.ID); !errors.Is(err, ErrSourceNotFound) {
			t.Fatalf("cross-tenant get: %v", err)
		}
		if l, err := s.ListSources(ctx, Scope{Tenant: "acme"}); err != nil || len(l) != 1 || l[0].Scope.Regions[0] != "us-east-1" {
			t.Fatalf("list: %+v %v", l, err)
		}
		stranger := created
		stranger.Tenant, stranger.Name = "globex", "taken over"
		if _, err := s.UpdateSource(ctx, stranger, t0); !errors.Is(err, ErrSourceNotFound) {
			t.Fatalf("cross-tenant update: %v", err)
		}
		if err := s.DeleteSource(ctx, "globex", created.ID); !errors.Is(err, ErrSourceNotFound) {
			t.Fatalf("cross-tenant delete: %v", err)
		}
		created.Enabled, created.ScheduleMinutes = false, 60
		updated, err := s.UpdateSource(ctx, created, t0.Add(time.Hour))
		if err != nil || updated.Enabled || updated.ScheduleMinutes != 60 || updated.UpdatedAt == updated.CreatedAt {
			t.Fatalf("update: %+v %v", updated, err)
		}
		if _, err := s.Apply(ctx, Refresh{Tenant: "acme", SourceID: created.ID, Result: sample(), At: t0}); err != nil {
			t.Fatal(err)
		}
		if err := s.DeleteSource(ctx, "acme", created.ID); err != nil {
			t.Fatal(err)
		}
		if n := len(list(t, s, Filter{Scope: Scope{All: true}, IncludeRetired: true})); n != 0 {
			t.Fatalf("inventory survived its source: %d", n)
		}
	})
}

type fakeCollector struct {
	identity    string
	identityErr error
	result      Result
	collectErr  error
	block       chan struct{}
	started     chan struct{}
	panics      bool
	during      func()

	mu    sync.Mutex
	calls int
}

func (f *fakeCollector) Provider() string { return ProviderAWS }
func (f *fakeCollector) Identity(context.Context, Source, Credentials) (string, error) {
	return f.identity, f.identityErr
}
func (f *fakeCollector) Collect(context.Context, Source, Credentials) (Result, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	if f.started != nil {
		f.started <- struct{}{}
	}
	if f.block != nil {
		<-f.block
	}
	if f.panics {
		panic("boom")
	}
	if f.during != nil {
		f.during()
	}
	return f.result, f.collectErr
}

func runnerFixture(t *testing.T, s *Store, c *fakeCollector) (*Runner, Source, *[]RunReport) {
	t.Helper()
	src, err := s.CreateSource(context.Background(), awsSource(), t0)
	if err != nil {
		t.Fatal(err)
	}
	var reports []RunReport
	var mu sync.Mutex
	return &Runner{
		Store: s, Collectors: map[string]Collector{ProviderAWS: c}, Now: func() time.Time { return t0.Add(time.Hour) },
		Report: func(_ context.Context, r RunReport) {
			mu.Lock()
			defer mu.Unlock()
			reports = append(reports, r)
		},
	}, src, &reports
}

func reload(t *testing.T, s *Store, id string) Source {
	t.Helper()
	src, err := s.GetSource(context.Background(), Scope{All: true}, id)
	if err != nil {
		t.Fatal(err)
	}
	return src
}

func TestRunnerPinsTheFirstIdentityAndFailsClosedOnAnother(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		first := sample()
		first.Facts = Attributes{"ebs_default_encryption": []string{"us-east-1"}}
		c := &fakeCollector{identity: "123456789012", result: first}
		r, src, reports := runnerFixture(t, s, c)
		got, err := r.Run(context.Background(), src, "schedule")
		if err != nil || got.Status != StatusOK || got.Stats.Added != 2 {
			t.Fatalf("first run: %+v %v", got, err)
		}
		pinned := reload(t, s, src.ID)
		if pinned.CloudIdentity != "123456789012" || pinned.LastStatus != StatusOK || pinned.LastRunAt == "" ||
			pinned.Facts["ebs_default_encryption"] == nil {
			t.Fatalf("not recorded: %+v", pinned)
		}

		c.identity, c.result = "999999999999", Result{}
		got, err = r.Run(context.Background(), pinned, "alice")
		if err != nil || got.Status != StatusFailed || got.ErrorClass != ClassIdentityMismatch {
			t.Fatalf("mismatch: %+v %v", got, err)
		}
		if c.calls != 1 || len(list(t, s, Filter{})) != 2 {
			t.Fatalf("mismatch collected or retired: calls %d", c.calls)
		}
		after := reload(t, s, src.ID)
		if after.CloudIdentity != "123456789012" || after.LastErrorClass != ClassIdentityMismatch {
			t.Fatalf("pin moved: %+v", after)
		}
		if len(*reports) != 2 || (*reports)[1].Trigger != "alice" {
			t.Fatalf("reports: %+v", *reports)
		}
	})
}

func TestRunnerOutcomes(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		c := &fakeCollector{identity: "123456789012", result: sample()}
		r, src, _ := runnerFixture(t, s, c)
		run := func() RunReport {
			t.Helper()
			got, err := r.Run(context.Background(), reload(t, s, src.ID), "schedule")
			if err != nil {
				t.Fatal(err)
			}
			return got
		}
		run()
		kept := func(label string) {
			t.Helper()
			if len(list(t, s, Filter{})) != 2 {
				t.Fatalf("%s retired assets", label)
			}
		}

		c.result = Result{ServiceErrors: []ServiceError{{Service: "s3", Class: ClassAccessDenied, Detail: "arn:secret"}}}
		if got := run(); got.Status != StatusPartial || got.ErrorClass != ClassAccessDenied {
			t.Fatalf("partial: %+v", got)
		}
		kept("partial")

		c.identityErr = errors.New("expired")
		if got := run(); got.Status != StatusFailed || got.ErrorClass != ClassIdentity {
			t.Fatalf("identity: %+v", got)
		}
		kept("identity failure")

		c.identityErr, c.collectErr = nil, context.DeadlineExceeded
		if got := run(); got.ErrorClass != ClassTimeout {
			t.Fatalf("timeout: %+v", got)
		}
		c.collectErr, c.panics = nil, true
		if got := run(); got.Status != StatusFailed || got.ErrorClass != ClassInternal {
			t.Fatalf("panic: %+v", got)
		}
		kept("panic")
		c.panics = false

		r.Resolve = func(context.Context, Source) (Credentials, error) { return Credentials{}, errors.New("gone") }
		if got := run(); got.ErrorClass != ClassCredential {
			t.Fatalf("credential: %+v", got)
		}
		r.Resolve = nil

		// An allow list tightened after the save refuses the next run.
		t.Setenv(EndpointAllowEnv, "127.0.0.1:4566")
		edited := reload(t, s, src.ID)
		edited.EndpointURL = "http://127.0.0.1:4566"
		if _, err := s.UpdateSource(context.Background(), edited, t0); err != nil {
			t.Fatal(err)
		}
		t.Setenv(EndpointAllowEnv, "")
		c.result = Result{}
		if got := run(); got.ErrorClass != ClassInvalidSource {
			t.Fatalf("endpoint: %+v", got)
		}
		kept("refused endpoint")
	})
}

func TestRunnerOneRunPerSourceAndStaleEdits(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		c := &fakeCollector{identity: "123456789012", result: sample(), block: make(chan struct{}), started: make(chan struct{}, 2)}
		r, src, _ := runnerFixture(t, s, c)
		done := make(chan RunReport, 1)
		go func() {
			got, _ := r.Run(context.Background(), src, "schedule")
			done <- got
		}()
		<-c.started
		if _, err := r.Run(context.Background(), src, "alice"); !errors.Is(err, ErrRunning) || !r.Running(src.ID) {
			t.Fatalf("second run: %v", err)
		}
		close(c.block)
		if got := <-done; got.Status != StatusOK || r.Running(src.ID) {
			t.Fatalf("first run: %+v", got)
		}

		// An edit while the cloud is being read discards that answer.
		c.block, c.started, c.result = nil, nil, Result{}
		c.during = func() {
			edited := reload(t, s, src.ID)
			edited.Scope.Regions = []string{"eu-west-1"}
			if _, err := s.UpdateSource(context.Background(), edited, t0.Add(48*time.Hour)); err != nil {
				t.Error(err)
			}
		}
		got, err := r.Run(context.Background(), reload(t, s, src.ID), "schedule")
		if err != nil || got.Status != StatusFailed || len(list(t, s, Filter{})) != 2 {
			t.Fatalf("stale answer applied: %+v %v", got, err)
		}
	})
}

func TestRunDue(t *testing.T) {
	now := t0.Add(24 * time.Hour)
	at := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }
	for name, c := range map[string]struct {
		src  Source
		want bool
	}{
		"never run": {Source{Enabled: true, ScheduleMinutes: 60}, true},
		"disabled":  {Source{ScheduleMinutes: 60}, false},
		"recent":    {Source{Enabled: true, ScheduleMinutes: 60, LastRunAt: at(59 * time.Minute)}, false},
		"due":       {Source{Enabled: true, ScheduleMinutes: 60, LastRunAt: at(time.Hour)}, true},
		"no period": {Source{Enabled: true, LastRunAt: at(time.Hour)}, false},
	} {
		if got := Due(c.src, now); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	forEachEngine(t, func(t *testing.T, s *Store) {
		c := &fakeCollector{identity: "123456789012", result: sample()}
		r, _, reports := runnerFixture(t, s, c)
		r.Gate = func(context.Context) bool { return false }
		r.RunDue(context.Background())
		if c.calls != 0 {
			t.Fatal("ran without the lease")
		}
		r.Gate = nil
		r.RunDue(context.Background())
		r.RunDue(context.Background())
		if c.calls != 1 || len(*reports) != 1 {
			t.Fatalf("due sweep ran %d times", c.calls)
		}
	})
}

// Two runs inside one second must not look like one: clients watch last_run_at.
func TestRecordRunKeepsSubSecondPrecision(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		src, err := s.CreateSource(ctx, awsSource(), t0)
		if err != nil {
			t.Fatal(err)
		}
		at := t0.Add(time.Hour)
		if err := s.RecordRun(ctx, src.ID, StatusOK, "", "", at); err != nil {
			t.Fatal(err)
		}
		first := reload(t, s, src.ID).LastRunAt
		if err := s.RecordRun(ctx, src.ID, StatusPartial, "access_denied", "", at.Add(300*time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		second := reload(t, s, src.ID)
		if first == second.LastRunAt {
			t.Fatalf("both runs read %q", first)
		}
		if _, err := time.Parse(time.RFC3339, second.LastRunAt); err != nil || Due(second, at.Add(time.Minute)) {
			t.Fatalf("the stored time must still parse and schedule: %q %v", second.LastRunAt, err)
		}
	})
}

func TestVaultSourceValidate(t *testing.T) {
	vault := func(mut func(*Source)) Source {
		s := Source{Provider: ProviderVault, Name: "bao", CredentialRef: "c", ScheduleMinutes: 60,
			EndpointURL: "https://vault.example.com:8200"}
		mut(&s)
		return s
	}
	valid := map[string]Source{
		"bare":  vault(func(*Source) {}),
		"slash": vault(func(s *Source) { s.EndpointURL = "https://vault.example.com/" }),
		"scoped": vault(func(s *Source) {
			s.Scope = SourceScope{KVMounts: []string{"secret", "team/kv"}, TransitMounts: []string{"transit"}, PathPrefixes: []string{"apps/web"}, MaxSecrets: 500, Services: []string{"kv"}}
		}),
		"pin":      vault(func(s *Source) { s.CloudIdentity = "VAULT.example.com:8200" }),
		"sys path": vault(func(s *Source) { s.Scope.PathPrefixes = []string{"sys/ok"} }),
	}
	for name, s := range valid {
		if err := s.Validate(""); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	invalid := map[string]Source{
		"no endpoint":    vault(func(s *Source) { s.EndpointURL = "" }),
		"http":           vault(func(s *Source) { s.EndpointURL = "http://vault.example.com:8200" }),
		"loopback http":  vault(func(s *Source) { s.EndpointURL = "http://127.0.0.1:8200" }),
		"userinfo":       vault(func(s *Source) { s.EndpointURL = "https://u:p@vault.example.com" }),
		"path":           vault(func(s *Source) { s.EndpointURL = "https://vault.example.com/v1" }),
		"query":          vault(func(s *Source) { s.EndpointURL = "https://vault.example.com/?x=1" }),
		"no credential":  vault(func(s *Source) { s.CredentialRef = "" }),
		"ambient":        vault(func(s *Source) { s.CredentialRef, s.CloudIdentity = "", "vault.example.com" }),
		"wrong pin":      vault(func(s *Source) { s.CloudIdentity = "other.example.com" }),
		"system mount":   vault(func(s *Source) { s.Scope.KVMounts = []string{"sys"} }),
		"auth mount":     vault(func(s *Source) { s.Scope.TransitMounts = []string{"auth/token"} }),
		"dot dot":        vault(func(s *Source) { s.Scope.PathPrefixes = []string{"a/../data"} }),
		"query in mount": vault(func(s *Source) { s.Scope.KVMounts = []string{"secret?x"} }),
		"leading slash":  vault(func(s *Source) { s.Scope.KVMounts = []string{"/secret"} }),
		"negative cap":   vault(func(s *Source) { s.Scope.MaxSecrets = -1 }),
		"huge cap":       vault(func(s *Source) { s.Scope.MaxSecrets = MaxVaultSecretsLimit + 1 }),
		"bad service":    vault(func(s *Source) { s.Scope.Services = []string{"kms"} }),
	}
	for name, s := range invalid {
		err := s.Validate("")
		if !errors.Is(err, ErrInvalidSource) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	if !ValidVaultMount("transit") || ValidVaultMount("cubbyhole") || ValidVaultMount("a//b") {
		t.Error("ValidVaultMount")
	}
}
