// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"kryptkeeper/internal/cryptoinventory"
)

// W41-10: the stored crypto inventory in the CBOM, the reports and the blast radius.

func richEstate() cryptoinventory.Result {
	rot := true
	return cryptoinventory.Result{
		Assets: []cryptoinventory.Asset{
			{Kind: cryptoinventory.KindKey, NativeID: "arn:aws:kms:us-east-1:123456789012:key/app", Name: "alias/app", Subtype: "aws-kms-key",
				Custody: cryptoinventory.CustodyCustomerManaged, Algorithm: "SYMMETRIC_DEFAULT", Usage: "ENCRYPT_DECRYPT", State: "Enabled", StrengthBits: 256,
				RotationEnabled: &rot, PQCReadiness: "quantum_safe", Region: "us-east-1",
				Attributes: cryptoinventory.Attributes{"created_at": "2026-01-02T03:04:05Z"}},
			{Kind: cryptoinventory.KindKey, NativeID: "arn:aws:kms:us-east-1:123456789012:key/sign", Name: "alias/sign", Subtype: "aws-kms-key",
				Custody: cryptoinventory.CustodyCustomerManaged, Algorithm: "RSA_2048", Usage: "SIGN_VERIFY", State: "PendingDeletion", StrengthBits: 112, PQCReadiness: "vulnerable"},
			{Kind: cryptoinventory.KindKey, NativeID: "arn:aws:kms:us-east-1:210987654321:key/theirs", State: cryptoinventory.StateNotVisible},
			{Kind: cryptoinventory.KindResource, NativeID: "arn:aws:s3:::data", Name: "data", Subtype: "s3-bucket", Encryption: cryptoinventory.EncryptionKMS, Custody: cryptoinventory.CustodyCustomerManaged},
			{Kind: cryptoinventory.KindResource, NativeID: "arn:aws:s3:::logs", Name: "logs", Subtype: "s3-bucket", Encryption: cryptoinventory.EncryptionNone},
			{Kind: cryptoinventory.KindResource, NativeID: "arn:aws:rds:db", Name: "orders", Subtype: "rds-instance", Encryption: cryptoinventory.EncryptionKMS},
			{Kind: cryptoinventory.KindSecret, NativeID: "arn:aws:secretsmanager:secret:db", Name: "db", Subtype: "secretsmanager-secret", Encryption: cryptoinventory.EncryptionProviderDefault},
		},
		Links: []cryptoinventory.Link{
			{From: cryptoinventory.KeyEnd("arn:aws:kms:us-east-1:123456789012:key/app"), Relation: cryptoinventory.RelProtects, To: cryptoinventory.Endpoint{Kind: cryptoinventory.KindResource, NativeID: "arn:aws:s3:::data"}},
			{From: cryptoinventory.KeyEnd("arn:aws:kms:us-east-1:123456789012:key/sign"), Relation: cryptoinventory.RelProtects, To: cryptoinventory.Endpoint{Kind: cryptoinventory.KindResource, NativeID: "arn:aws:rds:db"}},
			{From: cryptoinventory.KeyEnd("arn:aws:kms:us-east-1:210987654321:key/theirs"), Relation: cryptoinventory.RelProtects, To: cryptoinventory.Endpoint{Kind: cryptoinventory.KindResource, NativeID: "arn:aws:rds:db"}},
			{From: cryptoinventory.KeyEnd("arn:aws:kms:us-east-1:123456789012:key/app"), Relation: cryptoinventory.RelWraps, To: cryptoinventory.KeyEnd("arn:aws:kms:us-east-1:123456789012:key/sign")},
		},
	}
}

func TestCBOMIncludesTheStoredCryptoInventory(t *testing.T) {
	e := newCryptoEnv(t)
	e.seed("", "s1", richEstate())
	e.seed("globex", "s2", richEstate())
	sch := compileCycloneDX16(t)
	certs, keys, discovery := newCBOMFixture(t)

	doc, err := buildCBOMFor(context.Background(), AuthPrincipal{SuperAdmin: true}, certs, keys, discovery, e.svc)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := writeCBOM(&buf, doc); err != nil {
		t.Fatal(err)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if err := sch.Validate(v); err != nil {
		t.Fatalf("not valid CycloneDX 1.6: %v\n%s", err, buf.String())
	}
	byRef := map[string]cbomComponent{}
	for _, c := range doc.Components {
		byRef[c.BOMRef] = c
	}
	var app cbomComponent
	for ref, c := range byRef {
		if strings.HasPrefix(ref, "crypto-asset:") && c.Name == "alias/app" {
			app = c
		}
	}
	m := app.CryptoProperties.RelatedCryptoMaterial
	if m == nil || m.Type != "secret-key" || m.State != "active" || m.Size != 256 || m.AlgorithmRef != "algorithm:SYMMETRIC_DEFAULT" || m.CreationDate != "2026-01-02T03:04:05Z" {
		t.Fatalf("symmetric key: %+v", m)
	}
	if alg := byRef["algorithm:SYMMETRIC_DEFAULT"]; alg.CryptoProperties == nil || alg.CryptoProperties.AlgorithmProperties.Primitive != "ae" {
		t.Fatalf("algorithm component: %+v", alg)
	}
	if alg := byRef["algorithm:RSA_2048"]; alg.CryptoProperties == nil || alg.CryptoProperties.AlgorithmProperties.Primitive != "signature" {
		t.Fatalf("rsa component: %+v", alg)
	}
	var sign, data, logs int
	for ref, c := range byRef {
		switch {
		case c.Name == "alias/sign":
			sign++
			if m := c.CryptoProperties.RelatedCryptoMaterial; m.Type != "private-key" || m.State != "deactivated" || m.Size != 2048 {
				t.Errorf("rsa key: %+v", m)
			}
		case strings.HasPrefix(ref, "resource:") && c.Name == "data":
			data++
			if c.Type != "data" || c.CryptoProperties != nil {
				t.Errorf("a resource must be plain data: %+v", c)
			}
		case strings.HasPrefix(ref, "resource:") && c.Name == "logs":
			logs++
		}
	}
	// One of each per tenant, and the hidden key is not a component.
	if sign != 2 || data != 2 || logs != 2 {
		t.Fatalf("components per tenant: sign %d data %d logs %d", sign, data, logs)
	}
	for _, c := range doc.Components {
		if strings.Contains(c.Name, "theirs") {
			t.Fatalf("a key the source cannot describe was emitted: %+v", c)
		}
	}
	// Dependencies: the bucket depends on its key, the signing key on the key that wraps it.
	deps := map[string][]string{}
	for _, d := range doc.Dependencies {
		deps[d.Ref] = d.DependsOn
	}
	if len(doc.Dependencies) != 6 { // per tenant: bucket, database and the wrapped signing key
		t.Fatalf("dependencies: %+v", doc.Dependencies)
	}
	for ref, c := range byRef {
		if c.Name == "data" && len(deps[ref]) != 1 {
			t.Errorf("bucket without its key: %v", deps[ref])
		}
	}
	if !strings.Contains(buf.String(), `"dependencies"`) {
		t.Error("the streamed form lacks dependencies")
	}
	var back cbomDocument
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil || len(back.Dependencies) != len(doc.Dependencies) || len(back.Components) != len(doc.Components) {
		t.Fatalf("round trip: %v", err)
	}
	for _, c := range back.Components {
		if bytes.Contains([]byte(c.Name), []byte("SECRET")) || strings.Contains(strings.ToLower(c.Name), "private key") {
			t.Fatal("key material in the CBOM")
		}
	}

	// A tenant gets its own inventory only; certificates, keys and the rest keep their rules.
	t.Setenv("MULTI_TENANCY", "on")
	scoped, err := buildCBOMFor(context.Background(), AuthPrincipal{ID: "u", Tenant: "globex", TenantScoped: true}, nil, nil, nil, e.svc)
	if err != nil {
		t.Fatal(err)
	}
	apps := 0
	for _, c := range scoped.Components {
		if c.Name == "alias/app" {
			apps++
		}
	}
	if apps != 1 {
		t.Fatalf("a tenant sees %d copies of its key, want 1", apps)
	}
	// With no inventory the document is the 1.2 one.
	plain, err := buildCBOMFor(context.Background(), AuthPrincipal{SuperAdmin: true}, certs, keys, discovery)
	if err != nil || len(plain.Dependencies) != 0 {
		t.Fatalf("plain: %v %+v", err, plain.Dependencies)
	}
}

func TestCryptoEstateCountsAndReports(t *testing.T) {
	e := newCryptoEnv(t)
	t.Setenv("MULTI_TENANCY", "on")
	keyInventoryCrypto = e.svc
	e.seed("acme", "s-acme", richEstate())
	e.seed("globex", "s-globex", cryptoinventory.Result{})
	now := time.Now()

	counts := estateCountsIfWired(context.Background(), cryptoinventory.Scope{Tenant: "acme"}, now)
	if counts == nil || counts.Keys != 2 || counts.Resources != 3 || counts.Unencrypted != 1 || counts.Secrets != 1 || counts.KeysByCustody["customer_managed"] != 2 {
		t.Fatalf("counts: %+v", counts)
	}
	// logs unencrypted (high) and the pending-deletion key that still protects a database (critical).
	if counts.OpenCritical != 1 || counts.OpenHigh != 1 {
		t.Fatalf("findings: %+v", counts)
	}
	if got := estateCountsIfWired(context.Background(), cryptoinventory.Scope{Tenant: "initech"}, now); got != nil {
		t.Fatalf("a tenant with no accounts gets no block: %+v", got)
	}
	keyInventoryCrypto = nil
	if estateCountsIfWired(context.Background(), cryptoinventory.Scope{All: true}, now) != nil {
		t.Fatal("no inventory wired, no block")
	}

	// Both PDFs render with and without the block.
	for _, c := range []*CryptoEstateCounts{nil, counts} {
		if b, err := renderExecutiveSummaryPDF(ExecutiveSummary{Org: "Example", CryptoEstate: c}, now); err != nil || len(b) == 0 {
			t.Fatalf("executive summary pdf: %v", err)
		}
		if b, err := renderComplianceEvidencePDF(ComplianceEvidenceReport{Framework: "soc2", CryptoEstate: c}, 0, now); err != nil || len(b) == 0 {
			t.Fatalf("evidence pdf: %v", err)
		}
	}
}

func TestCryptoAcceptedRisksAreScoped(t *testing.T) {
	e := newCryptoEnv(t)
	t.Setenv("MULTI_TENANCY", "on")
	e.seed("acme", "s-acme", richEstate())
	e.seed("globex", "s-globex", richEstate())
	ctx := context.Background()
	all, _ := e.svc.Store.List(ctx, cryptoinventory.Filter{Scope: cryptoinventory.Scope{All: true}, Kind: cryptoinventory.KindResource, Query: "logs"})
	for i, a := range all {
		exc := FindingException{ID: "exc-" + string(rune('a'+i)), TargetType: FindingExceptionTargetCryptoAsset, TargetID: a.ID, FindingCode: "resource.unencrypted",
			JustificationCode: JustificationRiskAccepted, CreatedBy: "u", CreatedAt: time.Now().Format(time.RFC3339), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}
		if err := e.svc.exceptions.Create(ctx, exc); err != nil {
			t.Fatal(err)
		}
	}
	acme := cryptoAcceptedRisks(ctx, e.svc, e.svc.exceptions, cryptoinventory.Scope{Tenant: "acme"}, time.Now())
	if len(acme) != 1 || acme[0].TargetLabel != "logs" || acme[0].TargetType != "crypto_asset" {
		t.Fatalf("acme: %+v", acme)
	}
	if hub := cryptoAcceptedRisks(ctx, e.svc, e.svc.exceptions, cryptoinventory.Scope{All: true}, time.Now()); len(hub) != 2 {
		t.Fatalf("hub: %+v", hub)
	}
	if none := cryptoAcceptedRisks(ctx, e.svc, e.svc.exceptions, cryptoinventory.Scope{Tenant: "initech"}, time.Now()); len(none) != 0 {
		t.Fatalf("initech: %+v", none)
	}
}

func TestBlastRadiusOfAKey(t *testing.T) {
	e := newCryptoEnv(t)
	t.Setenv("MULTI_TENANCY", "on")
	e.seed("acme", "s-acme", richEstate())
	e.seed("globex", "s-globex", richEstate())
	mux := http.NewServeMux()
	registerBlastRadiusHandler(mux, e.auth, &reportCertProvider{}, nil, e.audit, e.svc)
	do := func(tok, id string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/blast-radius?action=disable_key&target="+id, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	ids := func(tenant string) map[string]string {
		out := map[string]string{}
		list, _ := e.svc.Store.List(context.Background(), cryptoinventory.Filter{Scope: cryptoinventory.Scope{Tenant: tenant}})
		for _, a := range list {
			out[a.Name] = a.ID
		}
		return out
	}
	acme, globex := e.key("pki-admin", "acme"), e.key("pki-admin", "globex")
	a := ids("acme")

	rec := do(acme, a["alias/app"])
	if rec.Code != http.StatusOK {
		t.Fatalf("simulate: %d %s", rec.Code, rec.Body.String())
	}
	data := decode[struct {
		TotalAffected  int                           `json:"total_affected"`
		Severity       string                        `json:"severity"`
		AffectedByKind map[string][]string           `json:"affected_by_kind"`
		AffectedAssets map[string][]cryptoBlastAsset `json:"affected_assets"`
	}](t, rec)
	// The bucket directly; the signing key it wraps, and the database that key protects.
	if data.TotalAffected != 3 || len(data.AffectedByKind["resource"]) != 2 || len(data.AffectedByKind["key"]) != 1 || data.Severity != "low" {
		t.Fatalf("impact: %+v", data)
	}
	var names []string
	for _, r := range data.AffectedAssets["resource"] {
		names = append(names, r.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"data", "orders"}) {
		t.Fatalf("named resources: %v", names)
	}
	if leaf := decode[struct {
		TotalAffected int `json:"total_affected"`
	}](t, do(acme, a["alias/sign"])); leaf.TotalAffected != 1 {
		t.Fatalf("the signing key only protects the database: %+v", leaf)
	}

	// Another tenant's key is a 404, the same as no key.
	foreign, missing := do(globex, a["alias/app"]), do(globex, "no-such-key")
	if foreign.Code != http.StatusNotFound || foreign.Body.String() != missing.Body.String() {
		t.Fatalf("oracle: %d %s vs %s", foreign.Code, foreign.Body.String(), missing.Body.String())
	}
	// A resource is not a key.
	if rec := do(acme, a["logs"]); rec.Code != http.StatusNotFound {
		t.Fatalf("resource as key: %d", rec.Code)
	}
	// Without the inventory the action is unavailable, not empty.
	noSvc := http.NewServeMux()
	registerBlastRadiusHandler(noSvc, e.auth, &reportCertProvider{}, nil, e.audit)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/blast-radius?action=disable_key&target=x", nil)
	req.Header.Set("Authorization", "Bearer "+acme)
	recNo := httptest.NewRecorder()
	noSvc.ServeHTTP(recNo, req)
	if recNo.Code != http.StatusServiceUnavailable {
		t.Fatalf("no inventory: %d", recNo.Code)
	}
}

func TestPostureSnapshotCarriesTheCryptoEstate(t *testing.T) {
	e := newCryptoEnv(t)
	keyInventoryCrypto = e.svc
	t.Cleanup(func() { keyInventoryCrypto = nil })
	e.seed("", "s1", richEstate())
	report := computeCryptoPostureReport(nil, nil)
	report.CryptoEstate = estateCountsIfWired(context.Background(), cryptoinventory.Scope{All: true}, time.Now())
	snap := snapshotFromReport("psn-1", time.Now().Format(time.RFC3339), report)
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var back PostureSnapshot
	if err := json.Unmarshal(raw, &back); err != nil || back.Report.CryptoEstate == nil || back.Report.CryptoEstate.Resources != 3 {
		t.Fatalf("trend point: %v %+v", err, back.Report.CryptoEstate)
	}
}
