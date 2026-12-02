// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package upload

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"kryptkeeper/internal/codescan"
)

const testKey = "kk_testkid_not-a-real-secret"

func sampleResult() *codescan.Result {
	return &codescan.Result{
		SchemaVersion: 1, ScannerVersion: "1.4.0", RulesetVersion: "r1", PolicyVersion: "p1", Profile: "nist-2030",
		Findings: []codescan.Finding{{
			RuleID: "KK0301", Code: "code.private_key_committed", Severity: "high", Confidence: "high",
			Path: "deploy/key.pem", Line: 1, Column: 4, Language: "pem", Function: "secretFunc", Algorithm: "RSA", KeyBits: 2048,
			Message: "SNIPPET-MUST-NOT-LEAVE", Fingerprint: "fp1", SPKISHA256: strings.Repeat("a", 64), BaselineState: "new",
			Suppression: &codescan.Suppression{Kind: "inSource", Reason: "test fixture"},
			Fix:         &codescan.Fix{Description: "FIX-DESC", Insert: "FIX-INSERT"},
		}},
		Usages:  []codescan.Usage{{Kind: "api_call", Path: "USAGE-PATH-MUST-NOT-LEAVE"}},
		Summary: codescan.Summary{FilesScanned: 9, Partial: true},
	}
}

func hub(t *testing.T, got *[]byte, auth *string) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*got, _ = io.ReadAll(r.Body)
		*auth = r.Header.Get("Authorization")
		if r.URL.Path != "/api/v1/code/scans" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"data":{"scan_id":"s1","outcome":"applied","findings_total":1,"findings_new":1,"key_matches":2}}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func caFile(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(p, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUploadSendsOnlyAllowlistedFields(t *testing.T) {
	var got []byte
	var auth string
	srv := hub(t, &got, &auth)
	resp, err := Upload(context.Background(), sampleResult(), Options{
		HubURL: srv.URL, APIKey: testKey, CAFile: caFile(t, srv),
		Repo: RepoInfo{URL: "https://user:tok3n@github.com/o/n.git?x=1#f", Commit: "abc1234", Ref: "refs/heads/main", DefaultBranch: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.ScanID != "s1" || resp.KeyMatches != 2 || resp.Outcome != "applied" {
		t.Fatalf("response %+v", resp)
	}
	if auth != "Bearer "+testKey {
		t.Fatalf("authorization header %q", auth)
	}
	for _, leak := range []string{"SNIPPET-MUST-NOT-LEAVE", "USAGE-PATH", "FIX-", "secretFunc", "tok3n", "user:", "column"} {
		if strings.Contains(string(got), leak) {
			t.Errorf("body leaks %q: %s", leak, got)
		}
	}
	var doc map[string]any
	if err := json.Unmarshal(got, &doc); err != nil {
		t.Fatal(err)
	}
	top := []string{"schema_version", "scanner_version", "ruleset_version", "policy_version", "profile", "findings", "summary", "repository"}
	for k := range doc {
		if !slices.Contains(top, k) {
			t.Errorf("unexpected top-level field %q", k)
		}
	}
	fieldOK := []string{"rule_id", "code", "severity", "confidence", "path", "line", "language", "algorithm", "mode", "curve",
		"key_bits", "fingerprint", "spki_sha256", "baseline_state", "suppression"}
	for k := range doc["findings"].([]any)[0].(map[string]any) {
		if !slices.Contains(fieldOK, k) {
			t.Errorf("unexpected finding field %q", k)
		}
	}
	repo := doc["repository"].(map[string]any)
	if repo["url"] != "https://github.com/o/n.git" || repo["default_branch"] != true {
		t.Errorf("repository %v", repo)
	}
	if doc["summary"].(map[string]any)["partial"] != true {
		t.Errorf("partial flag lost: %v", doc["summary"])
	}
}

func TestUploadRefusesPlainHTTPToARemoteHost(t *testing.T) {
	_, err := Upload(context.Background(), sampleResult(), Options{HubURL: "http://hub.example.com", APIKey: testKey})
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("want an https refusal, got %v", err)
	}
	if strings.Contains(err.Error(), testKey) {
		t.Fatal("error carries the key")
	}
}

func TestUploadAllowsLoopbackHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"data":{"scan_id":"s2"}}`))
	}))
	defer srv.Close()
	resp, err := Upload(context.Background(), sampleResult(), Options{HubURL: srv.URL, APIKey: testKey})
	if err != nil || resp.ScanID != "s2" {
		t.Fatalf("resp %v err %v", resp, err)
	}
}

func TestUploadRefusesAnUntrustedCertificate(t *testing.T) {
	var got []byte
	var auth string
	srv := hub(t, &got, &auth)
	_, err := Upload(context.Background(), sampleResult(), Options{HubURL: srv.URL, APIKey: testKey})
	if err == nil {
		t.Fatal("upload to a server whose certificate is not trusted succeeded")
	}
	if strings.Contains(err.Error(), testKey) {
		t.Fatal("error carries the key")
	}
	if auth != "" {
		t.Fatal("the key reached a server that failed verification")
	}
}

func TestUploadSurfacesRefusalWithoutTheKey(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"bad_request","message":"repository.commit must be hex"}`))
	}))
	defer srv.Close()
	_, err := Upload(context.Background(), sampleResult(), Options{HubURL: srv.URL, APIKey: testKey, CAFile: caFile(t, srv)})
	if err == nil || !strings.Contains(err.Error(), "repository.commit") || strings.Contains(err.Error(), testKey) {
		t.Fatalf("err %v", err)
	}
}

func TestUploadRefusesMissingSettings(t *testing.T) {
	if _, err := Upload(context.Background(), sampleResult(), Options{HubURL: "https://h.example"}); err == nil {
		t.Fatal("no key accepted")
	}
	if _, err := Upload(context.Background(), sampleResult(), Options{APIKey: testKey}); err == nil {
		t.Fatal("no url accepted")
	}
	if _, err := Upload(context.Background(), nil, Options{APIKey: testKey, HubURL: "https://h.example"}); err == nil {
		t.Fatal("nil result accepted")
	}
	if _, err := Upload(context.Background(), sampleResult(), Options{APIKey: testKey, HubURL: "https://h.example", CAFile: "/nonexistent"}); err == nil {
		t.Fatal("missing CA file accepted")
	}
}

func TestOptionsFromEnv(t *testing.T) {
	env := map[string]string{EnvURL: " https://h.example ", EnvAPIKey: testKey + "\n"}
	o := OptionsFromEnv(func(k string) string { return env[k] })
	if o.HubURL != "https://h.example" || o.APIKey != testKey {
		t.Fatalf("%+v", o)
	}
}

func TestRepoInfoFromEnv(t *testing.T) {
	get := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	gh := map[string]string{"GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "o/n", "GITHUB_SHA": "abc1234", "GITHUB_REF": "refs/heads/main"}
	if got := RepoInfoFromEnv(get(gh), "main"); got != (RepoInfo{URL: "https://github.com/o/n", Commit: "abc1234", Ref: "refs/heads/main", DefaultBranch: true}) {
		t.Errorf("github default: %+v", got)
	}
	if got := RepoInfoFromEnv(get(gh), ""); got.DefaultBranch {
		t.Error("empty default-branch flag must give false")
	}
	if got := RepoInfoFromEnv(get(gh), "trunk"); got.DefaultBranch {
		t.Error("other branch is not default")
	}
	gl := map[string]string{"CI_PROJECT_URL": "https://gitlab.com/g/p", "CI_COMMIT_SHA": "def5678", "CI_COMMIT_REF_NAME": "dev", "CI_DEFAULT_BRANCH": "main"}
	if got := RepoInfoFromEnv(get(gl), ""); got != (RepoInfo{URL: "https://gitlab.com/g/p", Commit: "def5678", Ref: "dev"}) {
		t.Errorf("gitlab: %+v", got)
	}
	gl["CI_COMMIT_REF_NAME"] = "main"
	if !RepoInfoFromEnv(get(gl), "").DefaultBranch {
		t.Error("gitlab default branch")
	}
	if got := RepoInfoFromEnv(get(nil), "main"); got != (RepoInfo{}) {
		t.Errorf("no CI: %+v", got)
	}
}

func TestStripUserinfo(t *testing.T) {
	for in, want := range map[string]string{
		"https://u:p@h.example/o/n.git": "https://h.example/o/n.git",
		"ssh://git@h.example/o/n":       "ssh://h.example/o/n",
		"git@h.example:o/n.git":         "h.example:o/n.git",
		"https://h.example/o/n?t=1#x":   "https://h.example/o/n",
		"https://h.example/%zz":         "",
	} {
		if got := StripUserinfo(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}
