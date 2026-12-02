// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"kryptkeeper/internal/blastradius"
	"kryptkeeper/internal/cryptoinventory"
)

// W42-14: code usage in the CBOM, the executive summary and the blast radius,
// each proven with two tenants.

const (
	codeCertA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	codeCertB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func codeAsset(fp, subtype, alg, path string, line, bits int, attrs cryptoinventory.Attributes) cryptoinventory.Asset {
	a := cryptoinventory.Attributes{"path": path, "line": line, "severity": "high", "commit": "c0ffee1", "suppressed": false}
	for k, v := range attrs {
		a[k] = v
	}
	return cryptoinventory.Asset{Kind: cryptoinventory.KindCodeUsage, NativeID: fp, Name: path, Subtype: subtype, Algorithm: alg,
		StrengthBits: bits, PQCReadiness: "vulnerable", Attributes: a}
}

// seedRepo creates a repository source for a tenant and applies assets and links to it.
func (e *cryptoEnv) seedRepo(tenant, name string, assets []cryptoinventory.Asset, links []cryptoinventory.Link) string {
	e.t.Helper()
	src, err := e.svc.Store.CreateSource(context.Background(), cryptoinventory.Source{
		Tenant: tenant, Provider: cryptoinventory.ProviderRepository, Name: name,
		Scope: cryptoinventory.SourceScope{Repository: name},
	}, time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	e.seed(tenant, src.ID, cryptoinventory.Result{Assets: assets, Links: links})
	return src.ID
}

func sameKeyLink(fp, cert string) cryptoinventory.Link {
	return cryptoinventory.Link{
		From:     cryptoinventory.Endpoint{Kind: cryptoinventory.KindCodeUsage, NativeID: fp},
		Relation: cryptoinventory.RelationSameKeyAs,
		To:       cryptoinventory.Endpoint{CertificateID: cert},
	}
}

func seedTwoTenantsOfCode(e *cryptoEnv) (acmeRepo, globexRepo string) {
	acmeRepo = e.seedRepo("acme", "github.com/acme/shop", []cryptoinventory.Asset{
		codeAsset("fp1", "api_call", "RSA", "src/pay.go", 10, 2048, nil),
		codeAsset("fp2", "api_call", "RSA", "src/sign.go", 44, 2048, nil),
		codeAsset("fp3", "api_call", "AES", "src/aes.go", 7, 256, cryptoinventory.Attributes{"mode": "ecb", "severity": "medium"}),
		codeAsset("fp4", "private_key", "RSA", "deploy/server.key", 1, 2048, cryptoinventory.Attributes{
			"severity": "critical", "key_match": cryptoinventory.KeyMatched, "matched_certificate_ids": []string{codeCertA}}),
		codeAsset("fp5", "api_call", "RSA", "test/old.go", 3, 1024, cryptoinventory.Attributes{"suppressed": true}),
	}, []cryptoinventory.Link{sameKeyLink("fp4", codeCertA)})
	globexRepo = e.seedRepo("globex", "github.com/globex/vault", []cryptoinventory.Asset{
		codeAsset("gp1", "api_call", "RSA", "main.go", 5, 2048, nil),
		codeAsset("gp2", "private_key", "RSA", "id.key", 1, 2048, cryptoinventory.Attributes{
			"severity": "critical", "key_match": cryptoinventory.KeyMatched, "matched_certificate_ids": []string{codeCertB}}),
	}, []cryptoinventory.Link{sameKeyLink("gp2", codeCertB)})
	return acmeRepo, globexRepo
}

func TestCBOMIncludesCodeUsagePerRepository(t *testing.T) {
	e := newCryptoEnv(t)
	acmeRepo, globexRepo := seedTwoTenantsOfCode(e)
	sch := compileCycloneDX16(t)

	doc, err := buildCBOMFor(context.Background(), AuthPrincipal{SuperAdmin: true}, nil, nil, nil, e.svc)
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
		if _, dup := byRef[c.BOMRef]; dup {
			t.Fatalf("duplicate bom-ref %s", c.BOMRef)
		}
		byRef[c.BOMRef] = c
	}
	repo := byRef["repository:"+acmeRepo]
	if repo.Type != "application" || repo.Name != "github.com/acme/shop" || repo.Version != "c0ffee1" {
		t.Fatalf("repository component: %+v", repo)
	}
	// One algorithm component per repository, with every file and line that uses it.
	rsa := byRef["code:"+acmeRepo+"/algorithm:RSA:2048"]
	if rsa.Evidence == nil || len(rsa.Evidence.Occurrences) < 2 {
		t.Fatalf("RSA occurrences: %+v", rsa.Evidence)
	}
	locs := map[string]int{}
	for _, o := range rsa.Evidence.Occurrences {
		locs[o.Location] = o.Line
	}
	if locs["src/pay.go"] != 10 || locs["src/sign.go"] != 44 {
		t.Fatalf("occurrences: %+v", rsa.Evidence.Occurrences)
	}
	if other := byRef["code:"+globexRepo+"/algorithm:RSA:2048"]; other.BOMRef == "" {
		t.Fatal("the other tenant's repository has its own RSA component for a super admin")
	}
	// The committed key carries metadata and the matched certificate only.
	key := byRef["code:"+acmeRepo+"/key:deploy/server.key:1"]
	m := key.CryptoProperties.RelatedCryptoMaterial
	if m == nil || m.Type != "private-key" || m.Size != 2048 {
		t.Fatalf("key component: %+v", key)
	}
	var matches []string
	for _, p := range key.Properties {
		if p.Name == "kryptkeeper:matches-certificate" {
			matches = append(matches, p.Value)
		}
	}
	if !slices.Equal(matches, []string{"certificate:" + codeCertA}) {
		t.Fatalf("matched certificate property: %v", key.Properties)
	}
	deps := map[string][]string{}
	for _, d := range doc.Dependencies {
		deps[d.Ref] = d.DependsOn
	}
	if !slices.Contains(deps[repo.BOMRef], key.BOMRef) || !slices.Contains(deps[repo.BOMRef], rsa.BOMRef) {
		t.Fatalf("repository dependsOn: %v", deps[repo.BOMRef])
	}
	kb, _ := json.Marshal(key.CryptoProperties)
	if strings.Contains(buf.String(), "BEGIN") || strings.Contains(string(kb), `"value"`) {
		t.Fatalf("key material or a value field in the CBOM: %s", kb)
	}

	// A tenant sees its own repository only, never the other's components or ids.
	t.Setenv("MULTI_TENANCY", "on")
	scoped, err := buildCBOMFor(context.Background(), AuthPrincipal{ID: "u", Tenant: "globex", TenantScoped: true}, nil, nil, nil, e.svc)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := scopedJSON(scoped)
	for _, banned := range []string{acmeRepo, "acme/shop", "deploy/server.key", "src/pay.go", codeCertA} {
		if strings.Contains(out, banned) {
			t.Fatalf("globex's CBOM mentions acme's %q", banned)
		}
	}
	if !strings.Contains(out, "repository:"+globexRepo) || !strings.Contains(out, "certificate:"+codeCertB) {
		t.Fatalf("globex lost its own repository: %s", out)
	}
}

func scopedJSON(doc cbomDocument) (string, error) {
	var buf bytes.Buffer
	err := writeCBOM(&buf, doc)
	return buf.String(), err
}

func TestCodeSummaryCountsOneTenantsRepositories(t *testing.T) {
	e := newCryptoEnv(t)
	keyInventoryCrypto = e.svc
	t.Cleanup(func() { keyInventoryCrypto = nil })
	ctx := context.Background()

	if got := codeSummaryIfWired(ctx, cryptoinventory.Scope{All: true}); got != nil {
		t.Fatalf("a summary with no repositories must omit the block: %+v", got)
	}
	seedTwoTenantsOfCode(e)

	acme := codeSummaryIfWired(ctx, cryptoinventory.Scope{Tenant: "acme"})
	if acme == nil || acme.Repositories != 1 {
		t.Fatalf("acme: %+v", acme)
	}
	// fp5 is suppressed: not a finding, but still quantum-vulnerable use.
	if acme.FindingsBySeverity["high"] != 2 || acme.FindingsBySeverity["medium"] != 1 || acme.FindingsBySeverity["critical"] != 1 {
		t.Fatalf("severities: %v", acme.FindingsBySeverity)
	}
	if acme.QuantumVulnerable != 5 || acme.KeysMatched != 1 {
		t.Fatalf("acme counts: %+v", acme)
	}
	globex := codeSummaryIfWired(ctx, cryptoinventory.Scope{Tenant: "globex"})
	if globex == nil || globex.Repositories != 1 || globex.QuantumVulnerable != 2 || globex.FindingsBySeverity["high"] != 1 {
		t.Fatalf("globex: %+v", globex)
	}
	if none := codeSummaryIfWired(ctx, cryptoinventory.Scope{Tenant: "initech"}); none != nil {
		t.Fatalf("a tenant with no repository sees %+v", none)
	}
	if all := codeSummaryIfWired(ctx, cryptoinventory.Scope{All: true}); all == nil || all.Repositories != 2 || all.KeysMatched != 2 {
		t.Fatalf("all: %+v", all)
	}
}

func certsFor(fps ...string) func(context.Context) ([]CertificateItem, error) {
	return func(context.Context) ([]CertificateItem, error) {
		var out []CertificateItem
		for _, fp := range fps {
			out = append(out, CertificateItem{FingerprintSHA256: fp, CommonName: "www." + fp[:2] + ".example", SubjectAltNames: []string{"api." + fp[:2] + ".example"}})
		}
		return out, nil
	}
}

func keyIDOf(t *testing.T, byID map[string]cryptoinventory.Asset, name string) string {
	t.Helper()
	for id, a := range byID {
		if a.Kind == cryptoinventory.KindCodeUsage && a.NativeID == name {
			return id
		}
	}
	t.Fatalf("no asset %s", name)
	return ""
}

func TestBlastRadiusFollowsCommittedKeyToCertificateToEndpoints(t *testing.T) {
	e := newCryptoEnv(t)
	seedTwoTenantsOfCode(e)
	ctx := context.Background()

	g, byID, err := cryptoBlastGraph(ctx, e.svc, cryptoinventory.Scope{Tenant: "acme"}, certsFor(codeCertA))
	if err != nil {
		t.Fatal(err)
	}
	key := keyIDOf(t, byID, "fp4")
	if !g.HasNode(blastradius.KindKey, key) {
		t.Fatal("the committed key is not a node")
	}
	imp := g.SimulateDisableKey(key)
	if !slices.Contains(imp.AffectedByKind[blastradius.KindCert], codeCertA) {
		t.Fatalf("key -> certificate missing: %+v", imp.AffectedByKind)
	}
	if !slices.Contains(imp.AffectedByKind[blastradius.KindService], "www.aa.example") || !slices.Contains(imp.AffectedByKind[blastradius.KindService], "api.aa.example") {
		t.Fatalf("certificate -> endpoints missing: %+v", imp.AffectedByKind)
	}
	if imp.Severity != "low" {
		t.Errorf("severity %q", imp.Severity)
	}

	// acme's graph never holds globex's key or certificate.
	if g.HasNode(blastradius.KindKey, keyIDOf(t, byID, "fp4")) == false || g.HasNode(blastradius.KindCert, codeCertB) {
		t.Fatal("globex's certificate is in acme's graph")
	}
	for id, a := range byID {
		if a.Tenant == "globex" {
			t.Fatalf("globex asset %s listed for acme", id)
		}
	}
	// Even when a loader returned a certificate of another tenant (a wrong
	// relation, a loader bug), only certificates the relation names for this
	// tenant's keys appear; and a certificate the loader withholds never does.
	g2, byID2, err := cryptoBlastGraph(ctx, e.svc, cryptoinventory.Scope{Tenant: "acme"}, certsFor(codeCertB))
	if err != nil {
		t.Fatal(err)
	}
	if g2.HasNode(blastradius.KindCert, codeCertB) || g2.HasNode(blastradius.KindCert, codeCertA) {
		t.Fatalf("a certificate the caller's scope withheld became a node")
	}
	if imp := g2.SimulateDisableKey(keyIDOf(t, byID2, "fp4")); imp.TotalAffected != 0 {
		t.Fatalf("withheld certificate reached: %+v", imp)
	}

	// globex has its own path.
	gg, gByID, err := cryptoBlastGraph(ctx, e.svc, cryptoinventory.Scope{Tenant: "globex"}, certsFor(codeCertA, codeCertB))
	if err != nil {
		t.Fatal(err)
	}
	gi := gg.SimulateDisableKey(keyIDOf(t, gByID, "gp2"))
	if !slices.Equal(gi.AffectedByKind[blastradius.KindCert], []string{codeCertB}) || gg.HasNode(blastradius.KindCert, codeCertA) {
		t.Fatalf("globex: %+v", gi.AffectedByKind)
	}

	// A failing or missing certificate source fails the graph instead of
	// returning a key with no consequences.
	if _, _, err := cryptoBlastGraph(ctx, e.svc, cryptoinventory.Scope{Tenant: "acme"}, nil); err == nil {
		t.Fatal("no certificate loader must be an error")
	}
	boom := func(context.Context) ([]CertificateItem, error) { return nil, errors.New("down") }
	if _, _, err := cryptoBlastGraph(ctx, e.svc, cryptoinventory.Scope{Tenant: "acme"}, boom); err == nil {
		t.Fatal("a failing loader must be an error")
	}
}

func TestBlastRadiusOfACommittedKeyOverHTTP(t *testing.T) {
	e := newCryptoEnv(t)
	t.Setenv("MULTI_TENANCY", "on")
	tenants := NewTenantStoreFromEnv()
	if tenants == nil {
		t.Fatal("no tenant store")
	}
	prev := activeTenantStore
	activeTenantStore = tenants
	t.Cleanup(func() { activeTenantStore = prev })
	ctx := context.Background()
	for _, id := range []string{"acme", "globex"} {
		if _, err := tenants.CreateTenant(ctx, id, id); err != nil {
			t.Fatal(err)
		}
		if err := tenants.SetCATenant(ctx, "ca-"+id, id); err != nil {
			t.Fatal(err)
		}
	}
	// acme's second key wrongly names globex's certificate; it must still not reach it.
	e.seedRepo("acme", "github.com/acme/shop", []cryptoinventory.Asset{
		codeAsset("fp4", "private_key", "RSA", "a.key", 1, 2048, nil),
		codeAsset("fp6", "private_key", "RSA", "b.key", 1, 2048, nil),
	}, []cryptoinventory.Link{sameKeyLink("fp4", codeCertA), sameKeyLink("fp6", codeCertB)})
	e.seedRepo("globex", "github.com/globex/vault", []cryptoinventory.Asset{
		codeAsset("gp2", "private_key", "RSA", "id.key", 1, 2048, nil),
	}, []cryptoinventory.Link{sameKeyLink("gp2", codeCertB)})

	provider := &reportCertProvider{items: []CertificateItem{
		{FingerprintSHA256: codeCertA, CAID: "ca-acme", CommonName: "shop.acme.example"},
		{FingerprintSHA256: codeCertB, CAID: "ca-globex", CommonName: "vault.globex.example", SubjectAltNames: []string{"id.globex.example"}},
	}}
	mux := http.NewServeMux()
	registerBlastRadiusHandler(mux, e.auth, provider, nil, e.audit, e.svc)
	do := func(tok, id string) (int, struct {
		TotalAffected  int                 `json:"total_affected"`
		AffectedByKind map[string][]string `json:"affected_by_kind"`
	}) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/blast-radius?action=disable_key&target="+id, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			return rec.Code, struct {
				TotalAffected  int                 `json:"total_affected"`
				AffectedByKind map[string][]string `json:"affected_by_kind"`
			}{}
		}
		return rec.Code, decode[struct {
			TotalAffected  int                 `json:"total_affected"`
			AffectedByKind map[string][]string `json:"affected_by_kind"`
		}](t, rec)
	}
	idOf := func(tenant, native string) string {
		list, _ := e.svc.Store.List(ctx, cryptoinventory.Filter{Scope: cryptoinventory.Scope{Tenant: tenant}, Kind: cryptoinventory.KindCodeUsage})
		for _, a := range list {
			if a.NativeID == native {
				return a.ID
			}
		}
		t.Fatalf("no %s asset %s", tenant, native)
		return ""
	}
	acme, globex := e.key("pki-admin", "acme"), e.key("pki-admin", "globex")

	code, got := do(acme, idOf("acme", "fp4"))
	if code != http.StatusOK || !slices.Equal(got.AffectedByKind["cert"], []string{codeCertA}) || !slices.Equal(got.AffectedByKind["service"], []string{"shop.acme.example"}) {
		t.Fatalf("acme key -> cert -> endpoint: %d %+v", code, got)
	}
	code, got = do(acme, idOf("acme", "fp6"))
	if code != http.StatusOK || got.TotalAffected != 0 {
		t.Fatalf("acme's key reached globex's certificate: %d %+v", code, got)
	}
	code, got = do(globex, idOf("globex", "gp2"))
	if code != http.StatusOK || !slices.Equal(got.AffectedByKind["cert"], []string{codeCertB}) || len(got.AffectedByKind["service"]) != 2 {
		t.Fatalf("globex: %d %+v", code, got)
	}
	// Another tenant's key is a 404, as an unknown one.
	if code, _ := do(globex, idOf("acme", "fp4")); code != http.StatusNotFound {
		t.Fatalf("foreign key: %d", code)
	}
	// Without a certificate source the answer is unavailable, never an empty impact.
	noCerts := http.NewServeMux()
	registerBlastRadiusHandler(noCerts, e.auth, nil, nil, e.audit, e.svc)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/blast-radius?action=disable_key&target="+idOf("acme", "fp4"), nil)
	req.Header.Set("Authorization", "Bearer "+acme)
	rec := httptest.NewRecorder()
	noCerts.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("no certificate source: %d", rec.Code)
	}
}
