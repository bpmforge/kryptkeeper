// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoinventory"
)

// W41-03: from-environment sources, credential tenancy and the audit row.

func newTestCryptoStore(t *testing.T) *cryptoinventory.Store {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "crypto.db")+sqliteDSNParams)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s := cryptoinventory.NewStore(db, false)
	if err := s.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s
}

func clearCryptoEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"AWS_REGION", "AWS_DEFAULT_REGION", "AZURE_KEYVAULT_URL", "AZURE_ACCESS_TOKEN", "GCP_KMS_KEYRING", "GOOGLE_ACCESS_TOKEN"} {
		t.Setenv(name, "")
	}
}

func TestEnvironmentCryptoSourcesFollowTheVariables(t *testing.T) {
	clearCryptoEnv(t)
	store := newTestCryptoStore(t)
	ctx, now := context.Background(), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	sync := func() map[string]cryptoinventory.Source {
		t.Helper()
		if err := syncEnvironmentCryptoSources(ctx, store, now); err != nil {
			t.Fatal(err)
		}
		list, err := store.ListSources(ctx, cryptoinventory.Scope{All: true})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]cryptoinventory.Source{}
		for _, s := range list {
			out[s.ID] = s
		}
		return out
	}
	if got := sync(); len(got) != 0 {
		t.Fatalf("no variables, no sources: %v", got)
	}

	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AZURE_KEYVAULT_URL", "http://127.0.0.1:8200") // a stand-in vault, as 1.2 allowed
	t.Setenv("AZURE_ACCESS_TOKEN", "az-token")
	t.Setenv("GCP_KMS_KEYRING", "projects/example-project/locations/global/keyRings/app")
	got := sync()
	if len(got) != 2 {
		t.Fatalf("gcp has no token, so two sources: %v", got)
	}
	aws := got["env-aws"]
	if aws.Tenant != "" || !aws.Scope.FromEnvironment || aws.CredentialRef != "" || !aws.Enabled ||
		strings.Join(aws.Scope.Services, ",") != "kms" || aws.Scope.Regions[0] != "us-east-1" {
		t.Fatalf("aws env source: %+v", aws)
	}
	t.Setenv("GOOGLE_ACCESS_TOKEN", "g-token")
	if got = sync(); len(got) != 3 || got["env-gcp"].Scope.ProjectID != "example-project" {
		t.Fatalf("gcp env source: %+v", got["env-gcp"])
	}

	resolve := cryptoCredentialResolver(nil)
	for id, want := range map[string]string{"env-aws": "", "env-azure": "az-token", "env-gcp": "g-token"} {
		c, err := resolve(ctx, got[id])
		if err != nil || c.Token != want || c.AccessKeyID != "" {
			t.Fatalf("%s credentials: %q %v", id, c.Token, err)
		}
	}

	// An unchanged start keeps the pin and the inventory.
	if err := store.RecordRun(ctx, "env-aws", cryptoinventory.StatusOK, "", "123456789012", now); err != nil {
		t.Fatal(err)
	}
	if got = sync(); got["env-aws"].CloudIdentity != "123456789012" {
		t.Fatal("restart dropped the pin")
	}
	t.Setenv("AWS_REGION", "eu-west-1")
	if got = sync(); got["env-aws"].CloudIdentity != "" || got["env-aws"].Scope.Regions[0] != "eu-west-1" {
		t.Fatalf("region change: %+v", got["env-aws"])
	}
	t.Setenv("AWS_REGION", "")
	if got = sync(); len(got) != 2 {
		t.Fatalf("removed variable must remove its source: %v", got)
	}
}

func TestCryptoCredentialsStayInTheirTenant(t *testing.T) {
	creds := &upstreamTestCreds{
		payloads: map[string]string{
			"mine": `{"access_key_id":"AKIAEXAMPLE","secret_access_key":"s"}`, "empty": `{}`,
			"broken": `not-json-secret-value`, "theirs": `{"access_key_id":"x","secret_access_key":"y"}`,
			"tok": `{"token":"t"}`, "default": `{"access_key_id":"x","secret_access_key":"y"}`,
		},
		meta: map[string]OutboundCredentialMeta{
			"mine":    {ID: "mine", CredentialType: CredentialTypeCloudIAM, Tenant: "acme"},
			"empty":   {ID: "empty", CredentialType: CredentialTypeCloudIAM, Tenant: "acme"},
			"broken":  {ID: "broken", CredentialType: CredentialTypeCloudIAM, Tenant: "acme"},
			"theirs":  {ID: "theirs", CredentialType: CredentialTypeCloudIAM, Tenant: "globex"},
			"tok":     {ID: "tok", CredentialType: CredentialTypeAPIToken, Tenant: "acme"},
			"default": {ID: "default", CredentialType: CredentialTypeCloudIAM, Tenant: DefaultTenant},
		},
	}
	resolve := cryptoCredentialResolver(creds)
	src := func(ref string) cryptoinventory.Source {
		return cryptoinventory.Source{Tenant: "acme", Provider: cryptoinventory.ProviderAWS, CredentialRef: ref}
	}
	got, err := resolve(context.Background(), src("mine"))
	if err != nil || got.AccessKeyID != "AKIAEXAMPLE" {
		t.Fatalf("own credential: %v", err)
	}
	for _, ref := range []string{"theirs", "default", "tok", "missing"} {
		if _, err := resolve(context.Background(), src(ref)); !errors.Is(err, errCryptoCredential) {
			t.Errorf("%s: %v", ref, err)
		}
	}
	for _, ref := range []string{"empty", "broken"} {
		c, err := resolve(context.Background(), src(ref))
		if err == nil || c != (cryptoinventory.Credentials{}) || strings.Contains(err.Error(), "secret-value") {
			t.Errorf("%s: %v", ref, err)
		}
	}
	// The default tenant's rows are stamped "".
	if err := cryptoCredentialUsable(context.Background(), creds, "", cryptoinventory.ProviderAWS, "default"); err != nil {
		t.Errorf("default tenant: %v", err)
	}
	if err := cryptoCredentialUsable(context.Background(), creds, "", cryptoinventory.ProviderAWS, "mine"); err == nil {
		t.Error("default tenant must not use acme's credential")
	}
}

func TestCryptoRefreshIsAuditedWithoutResourceNames(t *testing.T) {
	audit := &upstreamRecordingAudit{}
	report := cryptoRefreshReport(audit)
	src := cryptoinventory.Source{ID: "s1", Tenant: "acme", Name: "prod"}
	report(context.Background(), cryptoinventory.RunReport{Source: src, Status: cryptoinventory.StatusPartial,
		ErrorClass: "access_denied", Trigger: "schedule", Stats: cryptoinventory.Stats{Seen: 7, Added: 2}})
	report(context.Background(), cryptoinventory.RunReport{Source: cryptoinventory.Source{ID: "s2", Name: "d"},
		Status: cryptoinventory.StatusFailed, ErrorClass: "identity_mismatch", Trigger: "alice"})
	if len(audit.entries) != 2 {
		t.Fatalf("entries: %d", len(audit.entries))
	}
	first, second := audit.entries[0], audit.entries[1]
	if first.Action != "crypto_source.refresh" || first.Outcome != AuditOutcomeSuccess || first.Tenant != "acme" ||
		first.ActorType != "system" || !strings.Contains(first.ChangeSummary, `"seen":7`) {
		t.Errorf("first: %+v", first)
	}
	if second.Outcome != AuditOutcomeFailure || second.Tenant != DefaultTenant || second.ActorID != "alice" {
		t.Errorf("second: %+v", second)
	}
}
