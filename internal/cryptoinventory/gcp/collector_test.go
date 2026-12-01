// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	inv "kryptkeeper/internal/cryptoinventory"
)

func collect(t *testing.T, f *fixture, src inv.Source, creds inv.Credentials) inv.Result {
	t.Helper()
	res, err := f.collector().Collect(context.Background(), src, creds)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	return res
}

func TestCollectorIsACollector(t *testing.T) {
	var c inv.Collector = New()
	if c.Provider() != inv.ProviderGCP {
		t.Errorf("provider %q", c.Provider())
	}
}

func TestDiscoversRingsAndReadsEveryService(t *testing.T) {
	f := newFixture(t)
	res := collect(t, f, source(), tokenCreds())
	if res.Partial() {
		t.Fatalf("service errors: %+v", res.ServiceErrors)
	}
	// Paging: both location pages, both ring pages, both key pages.
	for _, want := range []string{"pageToken=loc2", "pageToken=ring2", "pageToken=k2", "pageToken=b2", "pageToken=d2", "pageToken=q2", "pageToken=s2"} {
		if !f.called(want) {
			t.Errorf("never asked for %s", want)
		}
	}
	if f.called("evil") || f.called("projects/other") {
		t.Errorf("a malformed name from a response reached a request: %v", f.paths())
	}
	var keys, resources int
	for _, a := range res.Assets {
		if a.Account != project {
			t.Errorf("%s has account %q", a.NativeID, a.Account)
		}
		switch a.Kind {
		case inv.KindKey:
			keys++
		case inv.KindResource:
			resources++
		}
	}
	if keys != 6 || resources != 10 {
		t.Errorf("keys %d resources %d", keys, resources)
	}
}

func TestKeyShapes(t *testing.T) {
	res := collect(t, newFixture(t), source(), tokenCreds())

	sym := byNative(t, res, inv.KindKey, keySym)
	if sym.Name != "sym" || sym.Subtype != SubtypeKey || sym.Algorithm != "GOOGLE_SYMMETRIC_ENCRYPTION" || sym.Usage != "ENCRYPT_DECRYPT" {
		t.Errorf("sym: %+v", sym)
	}
	if sym.State != "ENABLED" || sym.Custody != inv.CustodyCustomerManaged || sym.Region != "global" {
		t.Errorf("sym state/custody/region: %+v", sym)
	}
	if sym.RotationEnabled == nil || !*sym.RotationEnabled || sym.RotationDays == nil || *sym.RotationDays != 90 {
		t.Errorf("sym rotation: %v %v", sym.RotationEnabled, sym.RotationDays)
	}
	if sym.StrengthBits != 256 || sym.PQCReadiness == "" {
		t.Errorf("sym policy: %d %q", sym.StrengthBits, sym.PQCReadiness)
	}
	for k, want := range map[string]any{"key_id": keySym, "location": ringGlobal, "created_at": "2026-01-02T03:04:05.678Z",
		"next_rotation_at": "2027-01-01T00:00:00Z", "rotation_period_days": 90} {
		if sym.Attributes[k] != want {
			t.Errorf("sym attribute %s = %v, want %v", k, sym.Attributes[k], want)
		}
	}

	ec := byNative(t, res, inv.KindKey, keyEC)
	if ec.Custody != inv.CustodyHSM || ec.Algorithm != "EC_SIGN_P256_SHA256" || ec.RotationEnabled != nil || ec.RotationDays != nil {
		t.Errorf("ec: %+v", ec)
	}
	if ec.State != "Enabled" || ec.StrengthBits != 128 || ec.PQCReadiness != "vulnerable" {
		t.Errorf("ec policy/state: %d %q %q", ec.StrengthBits, ec.PQCReadiness, ec.State)
	}
	if got := byNative(t, res, inv.KindKey, keyExternal).Custody; got != inv.CustodyExternal {
		t.Errorf("external custody %q", got)
	}
	imp := byNative(t, res, inv.KindKey, keyImported)
	if imp.Custody != inv.CustodyImported || imp.RotationEnabled != nil {
		t.Errorf("imported: %+v", imp)
	}
	mac := byNative(t, res, inv.KindKey, keyMAC)
	if mac.Usage != "MAC" || mac.RotationEnabled != nil || mac.Custody != inv.CustodyCustomerManaged {
		t.Errorf("mac: %+v", mac)
	}
	hsm := byNative(t, res, inv.KindKey, keyHSM)
	if hsm.Custody != inv.CustodyHSM || hsm.RotationDays == nil || *hsm.RotationDays != 30 {
		t.Errorf("hsm sym: %+v", hsm)
	}
}

func TestExplicitKeyRingsSkipDiscovery(t *testing.T) {
	f := newFixture(t)
	src := source()
	src.Scope.KeyRings = []string{ringEast}
	src.Scope.Services = []string{"kms"}
	res := collect(t, f, src, tokenCreds())
	for _, c := range f.paths() {
		if strings.Contains(c, "/locations") && !strings.Contains(c, "/cryptoKeys") {
			t.Errorf("discovery call %s", c)
		}
		if strings.Contains(c, "/storage/") || strings.Contains(c, "/aggregated/") || strings.Contains(c, "/instances") {
			t.Errorf("unwanted service call %s", c)
		}
	}
	if len(res.Assets) != 2 {
		t.Errorf("assets: %+v", res.Assets)
	}
}

func TestResourcesGoogleManagedAndCustomerKey(t *testing.T) {
	res := collect(t, newFixture(t), source(), tokenCreds())

	googleManaged := func(a inv.Asset) {
		t.Helper()
		if a.Encryption != inv.EncryptionProviderDefault || a.Custody != inv.CustodyProviderManaged || a.Kind != inv.KindResource {
			t.Errorf("%s is not Google-managed: %q %q", a.NativeID, a.Encryption, a.Custody)
		}
	}
	cmek := func(a inv.Asset, key, custody string) {
		t.Helper()
		if a.Encryption != inv.EncryptionKMS || a.Custody != custody || a.Attributes["kms_key"] != key {
			t.Errorf("%s: %q %q %v", a.NativeID, a.Encryption, a.Custody, a.Attributes["kms_key"])
		}
		for _, l := range res.Links {
			if l.Relation == inv.RelProtects && l.From == inv.KeyEnd(key) && l.To.NativeID == a.NativeID && l.To.Kind == inv.KindResource {
				return
			}
		}
		t.Errorf("no protects link from %s to %s", key, a.NativeID)
	}

	b := byNative(t, res, inv.KindResource, "projects/_/buckets/plain-bucket")
	googleManaged(b)
	if b.Subtype != SubtypeBucket || b.Region != "us" || b.Name != "plain-bucket" {
		t.Errorf("bucket: %+v", b)
	}
	cmek(byNative(t, res, inv.KindResource, "projects/_/buckets/cmek-bucket"), keySym, inv.CustodyCustomerManaged)

	boot := byNative(t, res, inv.KindResource, "projects/"+project+"/zones/us-central1-a/disks/boot")
	googleManaged(boot)
	if boot.Subtype != SubtypeDisk || boot.Region != "us-central1" || boot.Attributes["zone"] != "us-central1-a" {
		t.Errorf("disk: %+v", boot)
	}
	googleManaged(byNative(t, res, inv.KindResource, "projects/"+project+"/zones/us-east1-b/disks/scratch"))
	cmek(byNative(t, res, inv.KindResource, "projects/"+project+"/zones/europe-west1-b/disks/data"), keyHSM, inv.CustodyHSM)

	googleManaged(byNative(t, res, inv.KindResource, "projects/"+project+"/datasets/plain"))
	ds := byNative(t, res, inv.KindResource, "projects/"+project+"/datasets/cmek_ds")
	cmek(ds, keyMAC, inv.CustodyCustomerManaged)
	if ds.Subtype != SubtypeDataset || ds.Region != "eu" {
		t.Errorf("dataset: %+v", ds)
	}

	googleManaged(byNative(t, res, inv.KindResource, "projects/"+project+"/instances/pg-plain"))
	sqli := byNative(t, res, inv.KindResource, "projects/"+project+"/instances/pg-cmek")
	cmek(sqli, keyHSM, inv.CustodyHSM)
	if sqli.Subtype != SubtypeSQLInstance || sqli.Region != "europe-west1" {
		t.Errorf("sql: %+v", sqli)
	}

	for _, l := range res.Links {
		if strings.Contains(l.From.NativeID, "cryptoKeyVersions") {
			t.Errorf("link names a key version: %+v", l)
		}
	}
}

func TestUnreadableDatasetIsRecorded(t *testing.T) {
	res := collect(t, newFixture(t), source(), tokenCreds())
	if res.Partial() {
		t.Fatalf("a denied dataset must not fail the run: %+v", res.ServiceErrors)
	}
	h := byNative(t, res, inv.KindResource, "projects/"+project+"/datasets/hidden_ds")
	if h.Encryption != inv.EncryptionUnknown || fmt.Sprint(h.Attributes["unreadable"]) != "[encryption]" {
		t.Errorf("hidden dataset: %+v", h)
	}
}

func TestFailedDatasetIsSkippedAndPartial(t *testing.T) {
	f := newFixture(t)
	f.status["/bigquery/v2/projects/"+project+"/datasets/cmek_ds"] = 500
	res := collect(t, f, source(), tokenCreds())
	if len(res.ServiceErrors) != 1 || res.ServiceErrors[0].Service != "bigquery" || res.ServiceErrors[0].Class != inv.ClassInternal {
		t.Fatalf("errors: %+v", res.ServiceErrors)
	}
	for _, a := range res.Assets {
		if strings.HasSuffix(a.NativeID, "/datasets/cmek_ds") {
			t.Errorf("a dataset that could not be read was reported: %+v", a)
		}
	}
}

func TestDeniedServiceMakesOnlyThatServicePartial(t *testing.T) {
	f := newFixture(t)
	f.status["/storage/v1/b"] = 403
	res := collect(t, f, source(), tokenCreds())
	if len(res.ServiceErrors) != 1 {
		t.Fatalf("errors: %+v", res.ServiceErrors)
	}
	e := res.ServiceErrors[0]
	if e.Service != "storage" || e.Class != inv.ClassAccessDenied || !strings.Contains(e.Detail, "403") || !strings.Contains(e.Detail, "/storage/v1/b") {
		t.Errorf("error: %+v", e)
	}
	if !res.Partial() {
		t.Error("not partial")
	}
	byNative(t, res, inv.KindResource, "projects/"+project+"/instances/pg-cmek")
	byNative(t, res, inv.KindKey, keySym)
}

func TestDeniedRingIsReportedPerRing(t *testing.T) {
	f := newFixture(t)
	f.status["/v1/"+ringEast+"/cryptoKeys"] = 403
	res := collect(t, f, source(), tokenCreds())
	if len(res.ServiceErrors) != 1 || res.ServiceErrors[0].Service != "kms" || res.ServiceErrors[0].Region != "us-east1" ||
		res.ServiceErrors[0].Class != inv.ClassAccessDenied {
		t.Fatalf("errors: %+v", res.ServiceErrors)
	}
	byNative(t, res, inv.KindKey, keySym)
	byNative(t, res, inv.KindKey, keyMAC)
}

func TestFailureClasses(t *testing.T) {
	for code, class := range map[int]string{401: inv.ClassAccessDenied, 403: inv.ClassAccessDenied, 500: inv.ClassInternal, 404: inv.ClassInternal} {
		f := newFixture(t)
		f.status["/v1/projects/"+project+"/instances"] = code
		res := collect(t, f, source(), tokenCreds())
		if len(res.ServiceErrors) != 1 || res.ServiceErrors[0].Class != class {
			t.Errorf("HTTP %d: %+v", code, res.ServiceErrors)
		}
	}
}

func TestServiceTimeout(t *testing.T) {
	f := newFixture(t)
	f.hang = "/compute/"
	c := f.collector()
	c.ServiceTimeout = 100 * time.Millisecond
	res, err := c.Collect(context.Background(), source(), tokenCreds())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.ServiceErrors) != 1 || res.ServiceErrors[0].Service != "disks" || res.ServiceErrors[0].Class != inv.ClassTimeout {
		t.Fatalf("errors: %+v", res.ServiceErrors)
	}
}

func TestUnreachableEndpointIsClassed(t *testing.T) {
	f := newFixture(t)
	c := f.collector()
	c.Options.StorageBase = "http://127.0.0.1:1"
	res, err := c.Collect(context.Background(), source(), tokenCreds())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.ServiceErrors) != 1 || res.ServiceErrors[0].Class != inv.ClassUnreachable {
		t.Fatalf("errors: %+v", res.ServiceErrors)
	}
}

func TestIdentity(t *testing.T) {
	f := newFixture(t)
	c := f.collector()
	got, err := c.Identity(context.Background(), source(), tokenCreds())
	if err != nil || got != project {
		t.Fatalf("identity %q %v", got, err)
	}
	if !f.called("GET /v3/projects/" + project) {
		t.Errorf("identity was not proven by a read: %v", f.paths())
	}

	f.status["/v3/projects/"] = 403
	_, err = c.Identity(context.Background(), source(), tokenCreds())
	var ce *inv.ClassedError
	if !errors.As(err, &ce) || ce.Class != inv.ClassAccessDenied {
		t.Errorf("403: %v", err)
	}
	delete(f.status, "/v3/projects/")

	other := source()
	other.Scope.ProjectID = "kk-other-proj"
	_, err = c.Identity(context.Background(), other, tokenCreds())
	if err == nil {
		t.Error("an unknown project answered 404 and must not be an identity")
	}

	_, err = c.Identity(context.Background(), source(), inv.Credentials{})
	if !errors.As(err, &ce) || ce.Class != inv.ClassCredential {
		t.Errorf("no credential: %v", err)
	}
	bad := source()
	bad.Scope.ProjectID = "x/../y"
	_, err = c.Identity(context.Background(), bad, tokenCreds())
	if !errors.As(err, &ce) || ce.Class != inv.ClassInvalidSource {
		t.Errorf("bad project: %v", err)
	}
}

func TestFromEnvironmentReadsKeyRingsOnly(t *testing.T) {
	f := newFixture(t)
	src := inv.Source{ID: "env", Provider: inv.ProviderGCP, Name: "env",
		Scope: inv.SourceScope{FromEnvironment: true, KeyRings: []string{ringGlobal, ringEast}}}
	c := f.collector()

	got, err := c.Identity(context.Background(), src, tokenCreds())
	if err != nil || got != project {
		t.Fatalf("identity %q %v", got, err)
	}
	if n := len(f.paths()); n != 0 {
		t.Errorf("identity of the from-environment source made %d calls", n)
	}

	res, err := c.Collect(context.Background(), src, tokenCreds())
	if err != nil || res.Partial() {
		t.Fatalf("collect: %v %+v", err, res.ServiceErrors)
	}
	for _, a := range res.Assets {
		if a.Kind != inv.KindKey {
			t.Errorf("a non-key asset from the from-environment source: %+v", a)
		}
	}
	if len(res.Assets) != 4 {
		t.Errorf("assets: %d", len(res.Assets))
	}
	for _, p := range f.paths() {
		if !strings.Contains(p, "/cryptoKeys") {
			t.Errorf("call outside the key rings: %s", p)
		}
	}
	// A service account is not part of that source.
	if _, err := c.Identity(context.Background(), src, inv.Credentials{ServiceAccountJSON: "{}"}); err == nil {
		t.Error("service account JSON accepted for the from-environment source")
	}
	src.Scope.KeyRings = nil
	if _, err := c.Identity(context.Background(), src, tokenCreds()); err == nil {
		t.Error("from-environment source without a key ring has an identity")
	}
}

func TestEnvironmentSourceNeverReachesOtherServices(t *testing.T) {
	f := newFixture(t)
	src := inv.Source{ID: "env", Provider: inv.ProviderGCP, Name: "env",
		Scope: inv.SourceScope{FromEnvironment: true, KeyRings: []string{ringGlobal}, Services: []string{"kms", "storage", "sql"}}}
	collect(t, f, src, tokenCreds())
	if f.called("/storage/") || f.called("/instances") {
		t.Errorf("calls: %v", f.paths())
	}
}

func TestPagingStopsOnARepeatedToken(t *testing.T) {
	f := newFixture(t)
	calls := 0
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		reply(w, `{"items":[],"nextPageToken":"same"}`)
	})
	c := f.collector()
	src := source()
	src.Scope.Services = []string{"sql"}
	// Identity reads the project, which this handler answers with no projectId.
	res, err := c.Collect(context.Background(), src, tokenCreds())
	if err != nil || res.Partial() {
		t.Fatalf("%v %+v", err, res.ServiceErrors)
	}
	if calls > 4 {
		t.Errorf("%d calls for a listing that repeats its token", calls)
	}
}

func TestResultIsStorable(t *testing.T) {
	res := collect(t, newFixture(t), source(), tokenCreds())
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store := inv.NewStore(db, false)
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	first, err := store.Apply(context.Background(), inv.Refresh{SourceID: "s", Result: res, At: testNow})
	if err != nil {
		t.Fatal(err)
	}
	if first.Relations != len(res.Links) {
		t.Errorf("stats: %+v of %d links", first, len(res.Links))
	}
	second, err := store.Apply(context.Background(), inv.Refresh{SourceID: "s", Result: res, At: testNow.Add(time.Hour)})
	if err != nil || second.Added != 0 || second.Retired != 0 {
		t.Errorf("rerun: %+v %v", second, err)
	}
}
