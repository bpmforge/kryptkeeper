// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"kryptkeeper/internal/codescan/upload"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const md5Src = `package main

import (
	"kryptkeeper/internal/codescan/upload"
	"crypto/md5"
	"fmt"
)

func main() { fmt.Println(md5.Sum([]byte("x"))) }
`

const cleanSrc = "package main\n\nfunc main() {}\n"

func tree(t *testing.T, src string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func fixedEnv(getenv map[string]string) (env, *bytes.Buffer, *bytes.Buffer) {
	var out, errw bytes.Buffer
	return env{
		stdout: &out, stderr: &errw,
		getenv: func(k string) string { return getenv[k] },
		now:    func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) },
	}, &out, &errw
}

func scan(t *testing.T, vars map[string]string, args ...string) (int, string, string) {
	t.Helper()
	e, out, errw := fixedEnv(vars)
	code := run(context.Background(), args, "9.9.9", e)
	return code, out.String(), errw.String()
}

func TestExitCodes(t *testing.T) {
	bad, ok := tree(t, md5Src), tree(t, cleanSrc)
	if code, out, errw := scan(t, nil, "code", bad, "--fail-on", "medium"); code != 1 || !strings.Contains(out, "kryptkeeper-scan 9.9.9") {
		t.Fatalf("findings: code=%d out=%q err=%q", code, out, errw)
	}
	if code, _, errw := scan(t, nil, "code", ok); code != 0 {
		t.Fatalf("clean: code=%d err=%q", code, errw)
	}
	if code, _, _ := scan(t, nil, "code", bad, "--fail-on", "none"); code != 0 {
		t.Fatalf("fail-on none: code=%d", code)
	}
	if code, _, _ := scan(t, nil, "code", filepath.Join(bad, "missing")); code != 2 {
		t.Fatalf("missing root: code=%d", code)
	}
}

func TestFlagsAfterPathAndBeforePath(t *testing.T) {
	dir := tree(t, md5Src)
	out := t.TempDir()
	if code, _, e := scan(t, nil, "code", dir, "--format", "json", "--output-dir", out, "--fail-on", "medium"); code != 1 {
		t.Fatalf("path first: %d %s", code, e)
	}
	if code, _, e := scan(t, nil, "code", "--format", "json", "--output-dir", out, "--fail-on", "medium", dir); code != 1 {
		t.Fatalf("path last: %d %s", code, e)
	}
}

func TestUsageErrors(t *testing.T) {
	dir := tree(t, cleanSrc)
	cases := map[string][]string{
		"no subcommand":  {},
		"wrong command":  {"decode", dir},
		"unknown flag":   {"code", dir, "--nope"},
		"bad format":     {"code", dir, "--format", "pdf"},
		"bad fail-on":    {"code", dir, "--fail-on", "severe"},
		"bad profile":    {"code", dir, "--profile", "nope"},
		"two paths":      {"code", dir, dir},
		"upload no hub":  {"code", dir, "--upload"},
		"hub no upload":  {"code", dir, "--hub", "https://h"},
		"upload no key":  {"code", dir, "--upload", "--hub", "https://h"},
		"config missing": {"code", dir, "--config", filepath.Join(dir, "nope.yaml")},
		"changed-since":  {"code", dir, "--changed-since", "main"},
		"changed-since=": {"code", dir, "--changed-since=HEAD~1"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			if code, _, errw := scan(t, nil, args...); code != 2 || errw == "" {
				t.Fatalf("code=%d err=%q", code, errw)
			}
		})
	}
	_, _, errw := scan(t, nil, "code", dir, "--changed-since", "main")
	if !strings.Contains(errw, "--changed-since is not available in 1.4; see docs/ROADMAP.md") {
		t.Fatalf("message: %q", errw)
	}
}

func TestHelpExitsZero(t *testing.T) {
	if code, out, _ := scan(t, nil, "code", "--help"); code != 0 || !strings.Contains(out, "usage:") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestFormatsWritten(t *testing.T) {
	dir, out := tree(t, md5Src), filepath.Join(t.TempDir(), "reports")
	code, stdout, e := scan(t, nil, "code", dir, "--format", "sarif,cbom,json,text", "--output-dir", out, "--fail-on", "medium")
	if code != 1 || stdout != "" {
		t.Fatalf("code=%d stdout=%q err=%q", code, stdout, e)
	}
	for _, name := range []string{"kryptkeeper-scan.sarif", "kryptkeeper-scan.cdx.json", "kryptkeeper-scan.json", "kryptkeeper-scan.txt"} {
		fi, err := os.Stat(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o644 || fi.Size() == 0 {
			t.Fatalf("%s: mode %v size %d", name, fi.Mode(), fi.Size())
		}
		var v map[string]any
		if strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".sarif") {
			b, _ := os.ReadFile(filepath.Join(out, name))
			if err := json.Unmarshal(b, &v); err != nil {
				t.Fatalf("%s is not JSON: %v", name, err)
			}
		}
	}
	if es, _ := os.ReadDir(out); len(es) != 4 {
		t.Fatalf("temp files left behind: %v", es)
	}
}

func TestTextToStdoutByDefault(t *testing.T) {
	if _, out, _ := scan(t, nil, "code", tree(t, md5Src)); !strings.Contains(out, "kryptkeeper-scan") {
		t.Fatalf("stdout %q", out)
	}
}

func TestConfigFileFlag(t *testing.T) {
	dir := tree(t, md5Src)
	cfg := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(cfg, []byte("fail_on: none\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, e := scan(t, nil, "code", dir, "--config", cfg); code != 0 {
		t.Fatalf("code=%d %s", code, e)
	}
}

func TestBaselineSuppressesExit(t *testing.T) {
	dir := tree(t, md5Src)
	if code, _, e := scan(t, nil, "code", dir, "--update-baseline"); code != 0 {
		t.Fatalf("update: code=%d %s", code, e)
	}
	if code, _, e := scan(t, nil, "code", dir); code != 0 {
		t.Fatalf("baselined: code=%d %s", code, e)
	}
}

func TestUploadFailureNeverPrintsKey(t *testing.T) {
	const key = "kk_testkid_not-a-real-secret"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":{"message":"bad key `+key+`"}}`, http.StatusUnauthorized)
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errw := scan(t, map[string]string{EnvAPIKey: key}, "code", tree(t, cleanSrc),
		"--upload", "--hub", srv.URL, "--ca-file", ca, "--repo-url", "https://example.invalid/r", "--commit", "abc", "--ref", "refs/heads/main", "--default-branch", "main")
	if code != 2 {
		t.Fatalf("code=%d err=%q", code, errw)
	}
	if strings.Contains(out+errw, key) {
		t.Fatalf("API key leaked: %q %q", out, errw)
	}
	if !strings.Contains(errw, "refused") {
		t.Fatalf("error not reported: %q", errw)
	}
}

func TestUploadSuccessKeepsFindingExit(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"data":{"scan_id":"s1","outcome":"applied","findings_total":1,"findings_new":1}}`))
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	_ = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
	code, _, errw := scan(t, map[string]string{EnvAPIKey: "k"}, "code", tree(t, md5Src), "--upload", "--hub", srv.URL, "--ca-file", ca, "--fail-on", "medium")
	if code != 1 || !strings.Contains(errw, "uploaded: scan s1") {
		t.Fatalf("code=%d err=%q", code, errw)
	}
}

// The hub address may come from the environment, as the CI wrappers pass it.
func TestUploadHubFromEnv(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"data":{"scan_id":"s2","outcome":"applied","findings_total":0,"findings_new":0}}`))
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	_ = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
	code, _, errw := scan(t, map[string]string{EnvAPIKey: "k", upload.EnvURL: srv.URL}, "code", tree(t, cleanSrc), "--upload", "--ca-file", ca)
	if code != 0 || !strings.Contains(errw, "uploaded: scan s2") {
		t.Fatalf("code=%d err=%q", code, errw)
	}
}

func TestMainMatchesRun(t *testing.T) {
	dir := tree(t, md5Src)
	var o1, e1 bytes.Buffer
	args := []string{"code", dir, "--fail-on", "medium"}
	code := Main(context.Background(), args, &o1, &e1, "9.9.9")
	c2, o2, _ := scan(t, nil, args...)
	if code != 1 || c2 != 1 || o1.String() != o2 {
		t.Fatalf("Main and run differ: %d/%d\n%s\n%s", code, c2, o1.String(), o2)
	}
}

// The syntax detector is in the default list: a Java MD5 digest is found.
func TestSyntaxDetectorWired(t *testing.T) {
	dir := t.TempDir()
	src := "import java.security.MessageDigest;\nclass A { byte[] h(byte[] b) throws Exception { return MessageDigest.getInstance(\"MD5\").digest(b); } }\n"
	if err := os.WriteFile(filepath.Join(dir, "A.java"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errw := scan(t, nil, "code", dir, "--format", "text", "--fail-on", "medium")
	if code != 1 || !strings.Contains(out, "KK0201") {
		t.Fatalf("exit %d, want 1 with KK0201\nstdout: %s\nstderr: %s", code, out, errw)
	}
}
