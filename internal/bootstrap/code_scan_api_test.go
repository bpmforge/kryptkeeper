// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/golang"
	"kryptkeeper/internal/codescan/keymaterial"
	"kryptkeeper/internal/codescan/upload"
	"kryptkeeper/internal/cryptoinventory"
	kkdb "kryptkeeper/internal/db"
	"kryptkeeper/internal/spki"
)

func TestNormalizeRepositoryURL(t *testing.T) {
	good := map[string]string{
		"https://github.com/Owner/name.git":        "github.com/Owner/name",
		"HTTPS://GitHub.com/o/n/":                  "github.com/o/n",
		"https://user:pw@gitlab.com:8443/g/sub/p":  "gitlab.com/g/sub/p",
		"git@github.com:o/n.git":                   "github.com/o/n",
		"ssh://git@git.example.com:2222/o/n.git":   "git.example.com/o/n",
		"github.com/o/n":                           "github.com/o/n",
		"http://git.internal.example/team/service": "git.internal.example/team/service",
	}
	for in, want := range good {
		got, err := normalizeRepositoryURL(in)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "https://github.com/onlyowner", "https://github.com/", "https://github.com/o/n?x=1", "https://github.com/o/n#f",
		"https://github.com/o/../n", "https://github.com/o/n name", "https://bad_host/o/n", "https://github.com//n",
		"https://github.com/o/" + strings.Repeat("a", 600),
	} {
		if got, err := normalizeRepositoryURL(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestCheckCodeScannerKey(t *testing.T) {
	up := []string{ScopeCodeScanUpload}
	for _, c := range []struct {
		role   string
		scopes []string
		ok     bool
	}{
		{RoleCodeScanner, up, true},
		{"service-account", []string{"read:certs"}, true},
		{"viewer", nil, true},
		{RoleCodeScanner, nil, false},
		{RoleCodeScanner, []string{ScopeCodeScanUpload, "*"}, false},
		{RoleCodeScanner, []string{ScopeCodeScanUpload, ScopeCodeScanUpload}, false},
		{RoleCodeScanner, []string{"ops:write"}, false},
		{"service-account", up, false},
		{"", up, false},
		{"pki-admin", up, false},
		{"viewer", []string{"audit:read", ScopeCodeScanUpload}, false},
	} {
		if err := checkCodeScannerKey(c.role, c.scopes); (err == nil) != c.ok {
			t.Errorf("role %q scopes %v: err %v, want ok=%v", c.role, c.scopes, err, c.ok)
		}
	}
}

// The upload scope is held only by the code-scanner role, and that role only
// ever by the upload scope, even for a record that bypassed the mint check.
func TestCodeScannerPermissions(t *testing.T) {
	perms, admin := principalPermissions(AuthPrincipal{Role: RoleCodeScanner, Scopes: []string{"*", "ops:write", ScopeCodeScanUpload}}, nil)
	if admin || len(perms) != 1 || !perms[permCodeScanUpload] {
		t.Fatalf("code-scanner holds %v admin=%v", perms, admin)
	}
	if perms, _ := principalPermissions(AuthPrincipal{Role: RoleCodeScanner, Scopes: []string{"*"}}, nil); len(perms) != 0 {
		t.Fatalf("code-scanner without the scope holds %v", perms)
	}
	for _, role := range []string{"viewer", "service-account", "pki-operator", "auditor", RoleMCPAgent, "unknown-role"} {
		if perms, _ := principalPermissions(AuthPrincipal{Role: role, Scopes: []string{ScopeCodeScanUpload, "*"}}, nil); perms[permCodeScanUpload] {
			t.Errorf("%s gained code_scan.upload from the scope", role)
		}
	}
	if perms, _ := principalPermissions(AuthPrincipal{Role: "pki-operator", Scopes: []string{"*"}}, nil); perms[permCodeScanUpload] {
		t.Error(`the "*" scope grants code_scan.upload`)
	}
	if ok, _ := writeDecision(AuthPrincipal{Role: "pki-operator"}, nil, "/api/v1/code/scans"); ok {
		t.Error("an operator may upload")
	}
	if ok, _ := writeDecision(AuthPrincipal{Role: "pki-admin"}, nil, "/api/v1/code/scans"); !ok {
		t.Error("an admin may not upload")
	}
	if roleGrantableByMap(RoleCodeScanner) {
		t.Error("the role map may grant code-scanner")
	}
}

// The proof that the scope opens nothing else: a minted code-scanner key is
// refused (401 or 403) on every operation of docs/openapi.yaml except the
// upload itself, driven through the real mux behind the write gate.
func TestCodeScannerKeyOpensNoOtherRoute(t *testing.T) {
	t.Setenv("AUTH_MODE", "bootstrap")
	t.Setenv("APP_BOOTSTRAP_TOKEN", "root-token")
	t.Setenv("APP_API_KEY_PEPPER", "test-pepper-32-chars-minimum!!!!")
	t.Setenv("APP_API_KEY_AUTH_ENABLED", "true")
	t.Setenv("MULTI_TENANCY", "off")
	t.Setenv("APP_CREDENTIAL_STORE_PASSPHRASE", "matrix-credential-passphrase-32ch!")
	t.Setenv("KRYPTKEEPER_DATA_DIR", t.TempDir())
	gate, _, adminTok, _, auth := newMatrixHarness(t)
	_, scannerTok, err := auth.CreateAPIKey("scanner", "ci-scanner", RoleCodeScanner, []string{ScopeCodeScanUpload}, "", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	param := regexp.MustCompile(`\{[^}]+\}`)
	checked, uploadChecked := 0, false
	var offenders []string
	for _, op := range nfr013OpenAPIRoutes(t) {
		path := "/api/v1" + param.ReplaceAllString(op.path, "scan-x")
		if p, ok := auditMatrixPaths[op.method+" "+op.path]; ok {
			path = p
		}
		req := httptest.NewRequest(op.method, path, strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer "+scannerTok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		gate.ServeHTTP(rec, req)
		if op.method == http.MethodPost && op.path == "/code/scans" {
			uploadChecked = true
			if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden {
				t.Errorf("the upload route refused its own key: %d", rec.Code)
			}
			continue
		}
		if codeScannerPublicRoutes[op.method+" "+op.path] {
			continue
		}
		checked++
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
			offenders = append(offenders, fmt.Sprintf("%s %s: %d", op.method, op.path, rec.Code))
		}
	}
	if !uploadChecked {
		t.Error("POST /code/scans is not in docs/openapi.yaml")
	}
	if checked < 150 {
		t.Errorf("only %d routes checked; the collector is broken", checked)
	}
	// Outside /api/v1 the key is refused too, whatever the route would do.
	for _, path := range []string{"/scim/v2/Users", "/scim/v2/Groups", "/metrics", "/api/v2/anything", "/"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+scannerTok)
		rec := httptest.NewRecorder()
		gate.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			offenders = append(offenders, fmt.Sprintf("outside /api/v1 GET %s: %d", path, rec.Code))
		}
	}
	// authenticatePrincipal also accepts an API key from the kk_token cookie, so
	// the same key sent that way must be refused too (same-origin GETs carry no
	// Origin header and pass the cross-site cookie check).
	for _, op := range nfr013OpenAPIRoutes(t) {
		if op.method != http.MethodGet || codeScannerPublicRoutes[op.method+" "+op.path] {
			continue
		}
		path := "/api/v1" + param.ReplaceAllString(op.path, "scan-x")
		if p, ok := auditMatrixPaths[op.method+" "+op.path]; ok {
			path = p
		}
		req := httptest.NewRequest(op.method, path, nil)
		req.AddCookie(&http.Cookie{Name: "kk_token", Value: scannerTok})
		rec := httptest.NewRecorder()
		gate.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
			offenders = append(offenders, fmt.Sprintf("cookie %s %s: %d", op.method, op.path, rec.Code))
		}
	}
	for _, o := range offenders {
		t.Error("code-scanner key not refused: " + o)
	}
	// The same probe with an admin key must pass the upload gate (it answers 503
	// here, no crypto inventory in the matrix mux), so the table above is not
	// refusing everything for an unrelated reason.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/code/scans", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+adminTok)
	rec := httptest.NewRecorder()
	gate.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("admin upload probe: %d", rec.Code)
	}
	t.Logf("code-scanner key refused on %d of %d operations; the upload was the only route it reaches", checked, checked+1)
}

// codeScannerPublicRoutes answer without authentication by design, so no key
// is refused on them.
var codeScannerPublicRoutes = map[string]bool{}

// --- end to end ---

type codeScanEnv struct {
	t     *testing.T
	gate  http.Handler
	srv   *httptest.Server
	svc   *CryptoInventoryService
	audit *matrixAudit
	admin string
}

func newCodeScanEnv(t *testing.T) *codeScanEnv {
	t.Helper()
	t.Setenv("AUTH_MODE", "bootstrap")
	t.Setenv("APP_BOOTSTRAP_TOKEN", "root-token")
	t.Setenv("APP_API_KEY_PEPPER", "test-pepper-32-chars-minimum!!!!")
	t.Setenv("APP_API_KEY_AUTH_ENABLED", "true")
	t.Setenv("MULTI_TENANCY", "on")
	t.Setenv("KRYPTKEEPER_DATA_DIR", t.TempDir())
	t.Setenv(codeGitHostsEnv, "")
	clearCryptoEnv(t)
	store, err := newCryptoInventoryStoreFromEnv()
	if err != nil || store == nil {
		t.Fatalf("crypto store: %v", err)
	}
	// Certificates and CAs live beside the inventory in the one hub database.
	db, _ := store.Handle()
	if err := kkdb.RunMigrations(db, "sqlite"); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	tenants := NewTenantStoreFromEnv()
	if tenants == nil {
		t.Fatal("no tenant store")
	}
	prevTenants := activeTenantStore
	activeTenantStore = tenants // another test's store would not know these tenants
	t.Cleanup(func() { activeTenantStore = prevTenants })
	for _, id := range []string{"acme", "globex"} {
		if _, err := tenants.CreateTenant(context.Background(), id, id); err != nil {
			t.Fatal(err)
		}
	}
	e := &codeScanEnv{t: t, svc: &CryptoInventoryService{Store: store}, audit: &matrixAudit{}, admin: "root-token"}
	auth := NewAuthenticatorFromEnv()
	roles, _ := newCustomRoleStore(t)
	mux := http.NewServeMux()
	registerAuthHandlers(mux, auth, e.audit)
	registerCryptoHandlers(mux, auth, roles, e.svc, e.audit)
	registerCodeScanHandlers(mux, auth, roles, e.svc, e.audit, codeScanOptions{})
	e.gate = withWriteAuthorization(mux, auth, roles, e.audit)
	e.srv = httptest.NewServer(e.gate)
	t.Cleanup(e.srv.Close)
	return e
}

func (e *codeScanEnv) do(token, method, path string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if s, ok := body.(string); ok {
		buf.WriteString(s)
	} else if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.gate.ServeHTTP(rec, req)
	return rec
}

// mint goes through POST /api/v1/api-keys, the path the console uses.
func (e *codeScanEnv) mint(tenant, role string, scopes []string) (string, *httptest.ResponseRecorder) {
	rec := e.do(e.admin, http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name": role + "-" + tenant, "principal_id": "svc-" + role + "-" + tenant, "role": role, "scopes": scopes, "tenant": tenant,
	})
	var out struct{ Data struct{ Token string } }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out.Data.Token, rec
}

func (e *codeScanEnv) data(rec *httptest.ResponseRecorder, v any) {
	e.t.Helper()
	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		e.t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		e.t.Fatal(err)
	}
	if err := json.Unmarshal(out.Data, v); err != nil {
		e.t.Fatal(err)
	}
}

// scanTree writes a tree with a generated EC private key and some Go code and
// scans it. It returns the result and the key's public key hash.
func scanTree(t *testing.T) (*codescan.Result, string) {
	t.Helper()
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"deploy/server.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		"main.go":           []byte("package main\n\nimport (\n\t\"crypto/md5\"\n\t\"fmt\"\n)\n\nfunc main() { fmt.Println(md5.Sum([]byte(\"x\"))) }\n"),
	}
	for p, b := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := codescan.Run(context.Background(), codescan.Options{
		Root: dir, Detectors: []codescan.Detector{golang.New(), keymaterial.New()}, ScannerVersion: "1.4.0-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	hash, err := spki.FromPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return res, hash
}

// insertTenantCertificate makes an active certificate of the tenant whose key
// has the given hash.
func (e *codeScanEnv) insertTenantCertificate(hash, tenant string) {
	e.t.Helper()
	db, _ := e.svc.Store.Handle()
	caID := "11111111-1111-1111-1111-111111111111"
	if _, err := db.Exec(`INSERT INTO certificate_authorities (id, name, display_name, type, key_storage_type, status)
		VALUES (?, 'ca-acme', 'CA acme', 'root', 'software', 'active')`, caID); err != nil {
		e.t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO ca_tenants (ca_id, tenant_id) VALUES (?, ?)`, caID, tenant); err != nil {
		e.t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := db.Exec(`INSERT INTO certificates (fingerprint_sha256, serial_number, subject_dn, issuer_dn, ca_id,
		valid_from, valid_until, public_key_algorithm, signature_algorithm, spki_sha256)
		VALUES ('fp-live-cert', '01', 'CN=live', 'CN=ca', ?, ?, ?, 'ECDSA', 'ecdsa-with-SHA256', ?)`,
		caID, now.Add(-time.Hour).Format(time.RFC3339), now.Add(24*time.Hour).Format(time.RFC3339), hash); err != nil {
		e.t.Fatal(err)
	}
}

func (e *codeScanEnv) upload(token string, res *codescan.Result, repo upload.RepoInfo) (*upload.Response, error) {
	return upload.Upload(context.Background(), res, upload.Options{HubURL: e.srv.URL, APIKey: token, Repo: repo})
}

func TestCodeScanEndToEnd(t *testing.T) {
	e := newCodeScanEnv(t)
	res, hash := scanTree(t)
	e.insertTenantCertificate(hash, "acme")

	// Minting: the single-purpose rule is enforced on the real path.
	for name, c := range map[string]struct {
		role   string
		scopes []string
	}{
		"scope on another role":     {"service-account", []string{ScopeCodeScanUpload}},
		"scope with another scope":  {RoleCodeScanner, []string{ScopeCodeScanUpload, "*"}},
		"scanner without the scope": {RoleCodeScanner, []string{"ops:write"}},
		"admin with the scope":      {"pki-admin", []string{ScopeCodeScanUpload}},
	} {
		if tok, rec := e.mint("acme", c.role, c.scopes); rec.Code != http.StatusBadRequest || tok != "" {
			t.Errorf("%s: mint answered %d, token %q", name, rec.Code, tok)
		}
	}
	acmeKey, rec := e.mint("acme", RoleCodeScanner, []string{ScopeCodeScanUpload})
	if rec.Code != http.StatusCreated || acmeKey == "" {
		t.Fatalf("mint code-scanner: %d %s", rec.Code, rec.Body.String())
	}
	globexKey, _ := e.mint("globex", RoleCodeScanner, []string{ScopeCodeScanUpload})
	acmeReader, _ := e.mint("acme", "viewer", nil)
	globexReader, _ := e.mint("globex", "viewer", nil)
	if acmeReader == "" || globexReader == "" || globexKey == "" {
		t.Fatal("mint failed")
	}

	repo := upload.RepoInfo{URL: "https://user:tok@github.com/Acme/Svc.git", Commit: "abcdef1234567", Ref: "refs/heads/main", DefaultBranch: true}
	resp, err := e.upload(acmeKey, res, repo)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Outcome != codeinventoryApplied || resp.KeyMatches < 1 || resp.FindingsTotal != len(res.Findings) {
		t.Fatalf("upload response %+v", resp)
	}

	var repos []codeRepositoryView
	e.data(e.do(acmeReader, http.MethodGet, "/api/v1/code/repositories", nil), &repos)
	if len(repos) != 1 || repos[0].Repository != "github.com/Acme/Svc" || repos[0].WebBase != "https://github.com/Acme/Svc" {
		t.Fatalf("repositories %+v", repos)
	}
	r := repos[0]
	if r.LastScan == nil || r.LastScan.Commit != "abcdef1234567" || r.LastScan.Outcome != "applied" || r.Counts["critical"] < 1 {
		t.Fatalf("repository view %+v", r)
	}
	if r.ProfileDiffers {
		t.Error("profile differs although the scan ran under the tenant's profile")
	}

	// The committed key is critical and linked to the live certificate.
	assetsPath := "/api/v1/crypto/assets?kind=code_usage&source=" + r.ID
	type assetsOut struct {
		Assets []struct {
			ID          string `json:"id"`
			Subtype     string `json:"subtype"`
			TopSeverity string `json:"top_severity"`
			LastSeenAt  string `json:"last_seen_at"`
		} `json:"assets"`
	}
	var before assetsOut
	e.data(e.do(acmeReader, http.MethodGet, assetsPath, nil), &before)
	keyAsset := ""
	for _, a := range before.Assets {
		if a.Subtype == "private_key" {
			keyAsset = a.ID
			if a.TopSeverity != "critical" {
				t.Errorf("committed key severity %q", a.TopSeverity)
			}
		}
	}
	if keyAsset == "" {
		t.Fatalf("no private_key asset in %+v", before)
	}
	var detail cryptoAssetDetail
	e.data(e.do(acmeReader, http.MethodGet, "/api/v1/crypto/assets/"+keyAsset, nil), &detail)
	linked := false
	for _, rel := range detail.Relations {
		linked = linked || rel.Relation == cryptoinventory.RelationSameKeyAs
	}
	if !linked {
		t.Errorf("no same_key_as relation: %+v", detail.Relations)
	}

	// A feature-branch upload with an extra finding is a record, not an inventory change.
	feature := *res
	feature.Findings = append(append([]codescan.Finding(nil), res.Findings...), codescan.Finding{
		RuleID: "KK0001", Code: "code.broken_hash", Severity: "high", Confidence: "high", Path: "extra.go", Line: 3,
		Language: "go", Algorithm: "MD5", Fingerprint: "feature-only-fingerprint", BaselineState: "new",
	})
	fr, err := e.upload(acmeKey, &feature, upload.RepoInfo{URL: repo.URL, Commit: "fedcba7654321", Ref: "refs/heads/feature"})
	if err != nil {
		t.Fatal(err)
	}
	if fr.Outcome != "recorded" || fr.FindingsNew < 1 {
		t.Fatalf("feature upload %+v", fr)
	}
	var after assetsOut
	e.data(e.do(acmeReader, http.MethodGet, assetsPath, nil), &after)
	if fmt.Sprint(before) != fmt.Sprint(after) {
		t.Errorf("a feature-branch upload changed the inventory:\n%v\n%v", before, after)
	}
	var scans []codeScanView
	e.data(e.do(acmeReader, http.MethodGet, "/api/v1/code/repositories/"+r.ID+"/scans", nil), &scans)
	if len(scans) != 2 || scans[0].Outcome != "recorded" || len(scans[0].NewFingerprints) == 0 {
		t.Fatalf("scans %+v", scans)
	}
	var one codeRepositoryView
	e.data(e.do(acmeReader, http.MethodGet, "/api/v1/code/repositories/"+r.ID, nil), &one)
	if one.ID != r.ID || one.WebBase == "" || one.LastScan == nil || one.LastScan.Ref != "refs/heads/feature" {
		t.Fatalf("repository detail %+v", one)
	}

	// Another tenant sees nothing, whatever the id.
	var others []codeRepositoryView
	e.data(e.do(globexReader, http.MethodGet, "/api/v1/code/repositories", nil), &others)
	if len(others) != 0 {
		t.Errorf("globex lists %d repositories", len(others))
	}
	for _, p := range []string{"/api/v1/code/repositories/" + r.ID, "/api/v1/code/repositories/" + r.ID + "/scans"} {
		if rec := e.do(globexReader, http.MethodGet, p, nil); rec.Code != http.StatusNotFound {
			t.Errorf("globex GET %s: %d", p, rec.Code)
		}
	}
	var none assetsOut
	e.data(e.do(globexReader, http.MethodGet, assetsPath, nil), &none)
	if len(none.Assets) != 0 {
		t.Errorf("globex reads %d code assets", len(none.Assets))
	}
	// Globex's own upload of the same URL is its own repository, with no key match.
	gr, err := e.upload(globexKey, res, repo)
	if err != nil || gr.KeyMatches != 0 {
		t.Fatalf("globex upload %+v %v", gr, err)
	}
	e.data(e.do(acmeReader, http.MethodGet, "/api/v1/code/repositories", nil), &repos)
	if len(repos) != 1 {
		t.Errorf("acme lists %d repositories after globex uploaded", len(repos))
	}

	// A scanner key reads nothing; a viewer cannot upload.
	for _, p := range []string{"/api/v1/code/repositories", "/api/v1/code/repositories/" + r.ID, assetsPath} {
		if rec := e.do(acmeKey, http.MethodGet, p, nil); rec.Code != http.StatusForbidden {
			t.Errorf("scanner key GET %s: %d", p, rec.Code)
		}
	}
	if rec := e.do(acmeReader, http.MethodPost, "/api/v1/code/scans", "{}"); rec.Code != http.StatusForbidden {
		t.Errorf("viewer upload: %d", rec.Code)
	}
	if rec := e.do("kk_nope_nope", http.MethodGet, "/api/v1/code/repositories", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("bad token read: %d", rec.Code)
	}

	// Audit: the upload row carries the facts and never the body.
	found := false
	for _, a := range e.audit.since(0) {
		if a.Action == "code_scan.upload" && a.Outcome == AuditOutcomeSuccess && a.ResourceType == "code_repository" && a.ResourceID == r.ID {
			found = found || strings.Contains(a.ChangeSummary, "github.com/Acme/Svc") && strings.Contains(a.ChangeSummary, "abcdef1234567")
			if strings.Contains(a.ChangeSummary, "deploy/server.key") || strings.Contains(a.ChangeSummary, "PRIVATE KEY") {
				t.Errorf("audit detail carries scan content: %s", a.ChangeSummary)
			}
		}
	}
	if !found {
		t.Error("no code_scan.upload success audit row for the repository")
	}
}

const codeinventoryApplied = "applied"

func TestCodeScanUploadValidation(t *testing.T) {
	e := newCodeScanEnv(t)
	key, rec := e.mint("acme", RoleCodeScanner, []string{ScopeCodeScanUpload})
	if rec.Code != http.StatusCreated {
		t.Fatal(rec.Body.String())
	}
	valid := func() map[string]any {
		return map[string]any{
			"schema_version": 1, "scanner_version": "1.4.0", "ruleset_version": "r1", "profile": "nist-2030",
			"findings":   []any{},
			"repository": map[string]any{"url": "https://github.com/o/n", "commit": "abc1234", "ref": "refs/heads/main", "default_branch": true},
		}
	}
	mutate := func(f func(m map[string]any)) map[string]any { m := valid(); f(m); return m }
	post := func(body any) *httptest.ResponseRecorder {
		return e.do(key, http.MethodPost, "/api/v1/code/scans", body)
	}
	if rec := post(valid()); rec.Code != http.StatusCreated {
		t.Fatalf("valid upload: %d %s", rec.Code, rec.Body.String())
	}
	finding := func(fp, code string) map[string]any {
		return map[string]any{"rule_id": "KK0001", "code": code, "severity": "high", "path": "a.go", "line": 1, "fingerprint": fp, "baseline_state": "new"}
	}
	many := make([]any, 20001)
	for i := range many {
		many[i] = finding(fmt.Sprint("fp", i), "code.broken_hash")
	}
	for name, body := range map[string]any{
		"unknown top-level field":  mutate(func(m map[string]any) { m["snippet"] = "x" }),
		"unknown repository field": mutate(func(m map[string]any) { m["repository"].(map[string]any)["tenant"] = "globex" }),
		"unknown finding field": mutate(func(m map[string]any) {
			m["findings"] = []any{mapWith(finding("f", "code.broken_hash"), "source", "md5.Sum(x)")}
		}),
		"wrong schema":      mutate(func(m map[string]any) { m["schema_version"] = 2 }),
		"short commit":      mutate(func(m map[string]any) { m["repository"].(map[string]any)["commit"] = "abc12" }),
		"non-hex commit":    mutate(func(m map[string]any) { m["repository"].(map[string]any)["commit"] = "zzzzzzzz" }),
		"empty ref":         mutate(func(m map[string]any) { m["repository"].(map[string]any)["ref"] = "" }),
		"long ref":          mutate(func(m map[string]any) { m["repository"].(map[string]any)["ref"] = strings.Repeat("r", 256) }),
		"control ref":       mutate(func(m map[string]any) { m["repository"].(map[string]any)["ref"] = "a\nb" }),
		"one-part url":      mutate(func(m map[string]any) { m["repository"].(map[string]any)["url"] = "https://github.com/o" }),
		"url with query":    mutate(func(m map[string]any) { m["repository"].(map[string]any)["url"] = "https://github.com/o/n?token=1" }),
		"long version":      mutate(func(m map[string]any) { m["scanner_version"] = strings.Repeat("v", 65) }),
		"too many findings": mutate(func(m map[string]any) { m["findings"] = many }),
		"invented code":     mutate(func(m map[string]any) { m["findings"] = []any{finding("f", "code.made_up")} }),
		"not json":          "{",
	} {
		if rec := post(body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	big := fmt.Sprintf(`{"schema_version":1,"pad":"%s"}`, strings.Repeat("a", codeScanBodyMax+1))
	if rec := post(big); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversize body: %d", rec.Code)
	}
	if rec := e.do(e.admin, http.MethodGet, "/api/v1/code/scans", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET upload route: %d", rec.Code)
	}
	if rec := e.do(key, http.MethodGet, "/api/v1/code/scans", nil); rec.Code != http.StatusForbidden {
		t.Errorf("scanner GET upload route: %d", rec.Code)
	}
}

func mapWith(m map[string]any, k string, v any) map[string]any { m[k] = v; return m }

func TestCodeScanUploadRateLimited(t *testing.T) {
	e := newCodeScanEnv(t)
	key, _ := e.mint("acme", RoleCodeScanner, []string{ScopeCodeScanUpload})
	last := 0
	for i := 0; i < codeScanRateLimit+1; i++ {
		last = e.do(key, http.MethodPost, "/api/v1/code/scans", "{}").Code
		if i < codeScanRateLimit && last != http.StatusBadRequest {
			t.Fatalf("request %d answered %d before the limit", i, last)
		}
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("request over the limit answered %d", last)
	}
}

func TestCodeScanWebBase(t *testing.T) {
	t.Setenv(codeGitHostsEnv, "")
	for in, want := range map[string]string{
		"github.com/o/n": "https://github.com/o/n", "gitlab.com/g/s/p": "https://gitlab.com/g/s/p", "git.corp.example/o/n": "https://git.corp.example/o/n",
	} {
		if got := webBase(in); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
	t.Setenv(codeGitHostsEnv, "Git.corp.example, other.example")
	for in, want := range map[string]string{
		"github.com/o/n": "https://github.com/o/n", "git.corp.example/o/n": "https://git.corp.example/o/n", "evil.example/o/n": "",
	} {
		if got := webBase(in); got != want {
			t.Errorf("%s: %q want %q", in, got, want)
		}
	}
}
