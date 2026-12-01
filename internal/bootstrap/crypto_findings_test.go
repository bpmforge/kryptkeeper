// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoinventory"
)

// W41-07: accepted-risk exceptions on crypto assets, and the findings view.

func (e *exceptionEnv) cryptoStore(t *testing.T) *cryptoinventory.Store {
	t.Helper()
	s := cryptoinventory.NewStore(e.store.db, false)
	if err := s.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s
}

func cryptoFixture() cryptoinventory.Result {
	return cryptoinventory.Result{
		Assets: []cryptoinventory.Asset{
			{Kind: cryptoinventory.KindKey, NativeID: "arn:key/1", Name: "alias/app", Custody: cryptoinventory.CustodyCustomerManaged,
				Algorithm: "SYMMETRIC_DEFAULT", State: "Enabled", RotationEnabled: new(bool)},
			{Kind: cryptoinventory.KindResource, NativeID: "arn:s3:::logs", Name: "logs", Subtype: "s3-bucket", Encryption: cryptoinventory.EncryptionNone},
		},
	}
}

func cryptoExcBody(assetID, code string) []byte {
	b, _ := json.Marshal(exceptionRequest{
		TargetType: FindingExceptionTargetCryptoAsset, TargetID: assetID, FindingCode: code,
		JustificationCode: JustificationRiskAccepted, JustificationNote: "public bucket by design",
		ExpiresAt: time.Now().UTC().Add(30 * 24 * time.Hour).Format(time.RFC3339),
	})
	return b
}

func assetIDs(t *testing.T, s *cryptoinventory.Store) map[string]string {
	t.Helper()
	list, err := s.List(context.Background(), cryptoinventory.Filter{Scope: cryptoinventory.Scope{All: true}})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, a := range list {
		out[a.Name] = a.ID
	}
	return out
}

func TestCryptoAssetExceptionLifecycle(t *testing.T) {
	e := newExceptionEnv(t)
	cs := e.cryptoStore(t)
	if _, err := cs.Apply(context.Background(), cryptoinventory.Refresh{SourceID: "s1", Result: cryptoFixture(), At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	ids := assetIDs(t, cs)
	prop := mintAdminToken(t, e.auth, "proposer-one", "")
	appr := mintAdminToken(t, e.auth, "approver-one", "")

	id := e.propose(t, prop, cryptoExcBody(ids["logs"], "resource.unencrypted"))
	if e.activeCount(t) != 0 {
		t.Fatal("active before approval")
	}
	if rec := e.do(bearerReq(prop, http.MethodPost, "/api/v1/exceptions", cryptoExcBody(ids["logs"], "resource.unencrypted"))); rec.Code != http.StatusConflict {
		t.Fatalf("a second claim must conflict: %d", rec.Code)
	}
	if rec := e.do(bearerReq(appr, http.MethodPost, "/api/v1/pending-actions/"+id+"/approve", nil)); rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}
	active, _ := e.store.ListActive(context.Background(), time.Now())
	if len(active) != 1 || active[0].TargetType != FindingExceptionTargetCryptoAsset || active[0].TargetID != ids["logs"] {
		t.Fatalf("active = %+v", active)
	}
	rec := e.do(bearerReq(prop, http.MethodGet, "/api/v1/exceptions", nil))
	var list struct{ Data []exceptionView }
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Data) != 1 || list.Data[0].TargetLabel != "logs" {
		t.Fatalf("list: %s", rec.Body.String())
	}
	// The evidence pack builder does not name a crypto exception until W41-10
	// gives it a tenant-scoped section.
	if risks := buildAcceptedRisks(context.Background(), e.store, nil, nil, time.Now()); len(risks) != 0 {
		t.Fatalf("crypto exception leaked into the certificate evidence list: %+v", risks)
	}
}

func TestCryptoAssetExceptionRefusals(t *testing.T) {
	e := newExceptionEnv(t)
	cs := e.cryptoStore(t)
	if _, err := cs.Apply(context.Background(), cryptoinventory.Refresh{SourceID: "s1", Result: cryptoFixture(), At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	ids := assetIDs(t, cs)
	prop := mintAdminToken(t, e.auth, "proposer-one", "")
	appr := mintAdminToken(t, e.auth, "approver-one", "")
	post := func(body []byte) int { return e.do(bearerReq(prop, http.MethodPost, "/api/v1/exceptions", body)).Code }
	if c := post(cryptoExcBody("nope", "resource.unencrypted")); c != http.StatusNotFound {
		t.Fatalf("unknown asset: %d", c)
	}
	if c := post(cryptoExcBody("a*", "resource.unencrypted")); c != http.StatusBadRequest {
		t.Fatalf("wildcard: %d", c)
	}
	if c := post(cryptoExcBody(ids["logs"], "resource.*")); c != http.StatusBadRequest {
		t.Fatalf("wildcard code: %d", c)
	}
	// Fail closed: an asset deleted between proposal and approval aborts.
	pid := e.propose(t, prop, cryptoExcBody(ids["alias/app"], "key.rotation_disabled"))
	if err := cs.DeleteInventory(context.Background(), "", "s1"); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(bearerReq(appr, http.MethodPost, "/api/v1/pending-actions/"+pid+"/approve", nil)); rec.Code == http.StatusOK {
		t.Fatalf("approval of a vanished asset must fail: %d", rec.Code)
	}
	if e.activeCount(t) != 0 {
		t.Fatal("exception created for a vanished asset")
	}
}

func TestCryptoAssetExceptionTenantIsolation(t *testing.T) {
	e := newExceptionEnv(t)
	acme, acme2, globex := setupExceptionTenants(t, e)
	cs := e.cryptoStore(t)
	for _, tenant := range []string{"acme", "globex"} {
		if _, err := cs.Apply(context.Background(), cryptoinventory.Refresh{Tenant: tenant, SourceID: "s-" + tenant, Result: cryptoFixture(), At: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	acmeLogs, globexLogs := "", ""
	list, _ := cs.List(context.Background(), cryptoinventory.Filter{Scope: cryptoinventory.Scope{All: true}, Kind: cryptoinventory.KindResource})
	for _, a := range list {
		if a.Tenant == "acme" {
			acmeLogs = a.ID
		} else {
			globexLogs = a.ID
		}
	}
	// A tenant cannot except another tenant's asset, and the refusal does not
	// say whether it exists.
	foreign := e.do(tenantReq(acme, "acme", http.MethodPost, "/api/v1/exceptions", cryptoExcBody(globexLogs, "resource.unencrypted")))
	missing := e.do(tenantReq(acme, "acme", http.MethodPost, "/api/v1/exceptions", cryptoExcBody("no-such-asset", "resource.unencrypted")))
	if foreign.Code != http.StatusNotFound || missing.Code != http.StatusNotFound || foreign.Body.String() != missing.Body.String() {
		t.Fatalf("cross-tenant: %d %s vs %d %s", foreign.Code, foreign.Body.String(), missing.Code, missing.Body.String())
	}
	pid := e.propose(t, acme, cryptoExcBody(acmeLogs, "resource.unencrypted"))
	if rec := e.do(tenantReq(globex, "globex", http.MethodPost, "/api/v1/pending-actions/"+pid+"/approve", nil)); rec.Code != http.StatusNotFound {
		t.Fatalf("globex approving acme's proposal: %d", rec.Code)
	}
	if rec := e.do(tenantReq(acme2, "acme", http.MethodPost, "/api/v1/pending-actions/"+pid+"/approve", nil)); rec.Code != http.StatusOK {
		t.Fatalf("acme approve: %d %s", rec.Code, rec.Body.String())
	}
	tenants, _ := e.store.TenantsByID(context.Background())
	for _, stamp := range tenants {
		if stamp != "acme" {
			t.Fatalf("stamp = %v", tenants)
		}
	}
}

func TestCryptoFindingsViewCarriesExceptionsAndFirstSeen(t *testing.T) {
	e := newExceptionEnv(t)
	cs := e.cryptoStore(t)
	ctx := context.Background()
	ident := &sqlFindingIdentityStore{db: e.store.db}
	if err := ident.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	svc := &CryptoInventoryService{Store: cs, exceptions: e.store, identities: ident}
	first := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	if _, err := cs.Apply(ctx, cryptoinventory.Refresh{SourceID: "s1", Result: cryptoFixture(), At: first}); err != nil {
		t.Fatal(err)
	}
	src := cryptoinventory.Source{ID: "s1"}
	observed := time.Now()
	_ = observed
	// Observing with an older clock keeps first_seen across the later view.
	found, err := svc.evaluateAll(ctx, cryptoinventory.Scope{}, first)
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]FindingKey, 0, len(found))
	for _, f := range found {
		keys = append(keys, FindingKey{TargetType: cryptoinventory.TargetType, TargetID: f.AssetID, Code: f.Code})
	}
	if err := ident.Observe(ctx, keys, first); err != nil {
		t.Fatal(err)
	}
	svc.observeFindings(ctx, src) // a later observation must not move first_seen

	got, err := svc.Findings(ctx, cryptoinventory.Scope{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Code != "resource.unencrypted" || got[1].Code != "key.rotation_disabled" {
		t.Fatalf("findings (high before medium): %+v", got)
	}
	for _, f := range got {
		if f.FirstSeen != first.Format(time.RFC3339) || f.Suppressed {
			t.Errorf("%s: first_seen %q suppressed %v", f.Code, f.FirstSeen, f.Suppressed)
		}
	}
	if !got[0].Today || got[1].Today {
		t.Errorf("Today flags: %v %v", got[0].Today, got[1].Today)
	}

	exc := FindingException{ID: "exc-1", TargetType: FindingExceptionTargetCryptoAsset, TargetID: got[0].AssetID, FindingCode: got[0].Code,
		JustificationCode: JustificationRiskAccepted, CreatedBy: "u", CreatedAt: time.Now().Format(time.RFC3339),
		ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}
	if err := e.store.Create(ctx, exc); err != nil {
		t.Fatal(err)
	}
	got, _ = svc.Findings(ctx, cryptoinventory.Scope{}, time.Now())
	if !got[0].Suppressed || got[0].ExceptionID != "exc-1" || got[1].Suppressed {
		t.Fatalf("exception not applied to exactly its finding: %+v", got)
	}
	if other, _ := svc.Findings(ctx, cryptoinventory.Scope{Tenant: "globex"}, time.Now()); len(other) != 0 {
		t.Fatalf("another tenant sees findings: %+v", other)
	}
}
