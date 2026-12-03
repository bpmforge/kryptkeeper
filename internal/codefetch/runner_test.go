// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codefetch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/cli"
)

const childMarker = "__kk_child"

const okJSON = `{"schema_version":1,"scanner_version":"t","ruleset_version":"r","policy_version":"","profile":"nist-2030","findings":[],"usages":[],"summary":{}}`

// TestMain turns the test binary into the scanner child: the runner starts it
// with an empty environment, so the mode comes from argv.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == childMarker {
		os.Exit(childMain(os.Args[2], os.Args[3:]))
	}
	os.Exit(m.Run())
}

func flagValue(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func childMain(mode string, args []string) int {
	out := flagValue(args, "--output-dir")
	write := func(s string) { _ = os.WriteFile(filepath.Join(out, resultFile), []byte(s), 0o600) }
	switch mode {
	case "env":
		_ = os.WriteFile(args[0], []byte(strings.Join(os.Environ(), "\n")), 0o600)
		write(okJSON)
	case "ok":
		write(okJSON)
	case "findings":
		write(okJSON)
		return codescan.ExitFindings
	case "partial":
		write(strings.Replace(okJSON, `"summary":{}`, `"summary":{"partial":true}`, 1))
	case "garbage":
		write(`{"schema_version":1,"surprise":true}`)
	case "huge":
		write(okJSON + strings.Repeat(" ", 4096))
	case "sleep":
		time.Sleep(time.Minute)
	case "selfkill":
		p, _ := os.FindProcess(os.Getpid())
		_ = p.Kill()
	case "fail":
		os.Stderr.WriteString("boom\n")
		return codescan.ExitError
	case "real":
		return cli.Main(context.Background(), append([]string{"code"}, args...), os.Stdout, os.Stderr, "test")
	}
	return 0
}

func newRunner(t *testing.T, mode string, extra ...string) (*Runner, *bytes.Buffer) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	return &Runner{
		Binary:   exe,
		WorkRoot: filepath.Join(t.TempDir(), "work"),
		Limits:   RunLimits{Timeout: 30 * time.Second, MaxResultBytes: 2048},
		ScanArgs: append([]string{childMarker, mode}, extra...),
		Log:      slog.New(slog.NewTextHandler(&logs, nil)),
	}, &logs
}

func archiveOf(t *testing.T, files ...ent) []byte { return build(t, files...) }

func assertWorkEmpty(t *testing.T, r *Runner) {
	t.Helper()
	ents, err := os.ReadDir(r.WorkRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		t.Errorf("leftover under work root: %s", e.Name())
	}
}

func TestScanSuccessAndCleanup(t *testing.T) {
	r, _ := newRunner(t, "ok")
	res, st, err := r.Scan(context.Background(), "j1", bytes.NewReader(archiveOf(t, reg("a/x.go", "package x"))), Limits{})
	if err != nil || res == nil || res.SchemaVersion != 1 || st.Files != 1 {
		t.Fatalf("res=%v st=%+v err=%v", res, st, err)
	}
	assertWorkEmpty(t, r)
}

func TestScanExitOneIsFindingsNotFailure(t *testing.T) {
	r, _ := newRunner(t, "findings")
	if _, _, err := r.Scan(context.Background(), "j", bytes.NewReader(archiveOf(t, reg("a", "x"))), Limits{}); err != nil {
		t.Fatal(err)
	}
}

func TestScanPartialSurfacesInResult(t *testing.T) {
	r, _ := newRunner(t, "partial")
	res, _, err := r.Scan(context.Background(), "j", bytes.NewReader(archiveOf(t, reg("a", "x"))), Limits{})
	if err != nil || !res.Summary.Partial {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestScanFailureClassesAndCleanup(t *testing.T) {
	arch := archiveOf(t, reg("a", "x"))
	for _, tc := range []struct{ mode, class string }{
		{"garbage", ClassBadResult},
		{"huge", ClassBadResult},
		{"fail", ClassScanFailed},
		{"selfkill", ClassScanFailed},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			r, logs := newRunner(t, tc.mode)
			_, _, err := r.Scan(context.Background(), "j", bytes.NewReader(arch), Limits{})
			if got := ErrorClass(err); got != tc.class {
				t.Fatalf("class %q (%v), want %q", got, err, tc.class)
			}
			assertWorkEmpty(t, r)
			if tc.mode == "fail" && !strings.Contains(logs.String(), "boom") {
				t.Error("stderr tail not logged")
			}
		})
	}
}

func TestScanTimeoutKillsChild(t *testing.T) {
	r, _ := newRunner(t, "sleep")
	r.Limits.Timeout = 500 * time.Millisecond
	start := time.Now()
	_, _, err := r.Scan(context.Background(), "j", bytes.NewReader(archiveOf(t, reg("a", "x"))), Limits{})
	if ErrorClass(err) != ClassTimeout {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 15*time.Second {
		t.Error("timeout did not stop the child promptly")
	}
	assertWorkEmpty(t, r)
}

func TestScanCallerCancelIsNotTimeout(t *testing.T) {
	r, _ := newRunner(t, "sleep")
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(300 * time.Millisecond); cancel() }()
	_, _, err := r.Scan(ctx, "j", bytes.NewReader(archiveOf(t, reg("a", "x"))), Limits{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	assertWorkEmpty(t, r)
}

func TestScanUnpackFailureClasses(t *testing.T) {
	r, _ := newRunner(t, "ok")
	_, _, err := r.Scan(context.Background(), "j", bytes.NewReader([]byte("not gzip")), Limits{})
	if ErrorClass(err) != ClassUnpack {
		t.Fatalf("err = %v", err)
	}
	_, _, err = r.Scan(context.Background(), "j", bytes.NewReader(archiveOf(t, reg("a", "x"), reg("b", "y"))), Limits{MaxEntries: 1})
	if ErrorClass(err) != ClassTooLarge {
		t.Fatalf("err = %v", err)
	}
	assertWorkEmpty(t, r)
}

func TestScanRejectsBadJobID(t *testing.T) {
	r, _ := newRunner(t, "ok")
	for _, id := range []string{"", "../x", "a/b", strings.Repeat("a", 65)} {
		if _, _, err := r.Scan(context.Background(), id, bytes.NewReader(nil), Limits{}); err == nil {
			t.Errorf("id %q accepted", id)
		}
	}
}

func TestChildSeesNoParentEnvironment(t *testing.T) {
	t.Setenv("KK_TEST_SECRET", "marker")
	t.Setenv("DATABASE_URL", "postgres://fake:fake@localhost/db")
	envFile := filepath.Join(t.TempDir(), "env.txt")
	r, _ := newRunner(t, "env", envFile)
	r.Limits.CPUs, r.Limits.MemoryBytes = 2, 1<<30
	if _, _, err := r.Scan(context.Background(), "j", bytes.NewReader(archiveOf(t, reg("a", "x"))), Limits{}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	for _, bad := range []string{"KK_TEST_SECRET", "DATABASE_URL", "marker", "PATH=", "HOME="} {
		if strings.Contains(got, bad) {
			t.Errorf("child environment holds %q", bad)
		}
	}
	for _, want := range []string{"GOMEMLIMIT=1073741824", "GOMAXPROCS=2"} {
		if !strings.Contains(got, want) {
			t.Errorf("child environment lacks %q: %q", want, got)
		}
	}
}

func TestResultCapIsOneByteStrict(t *testing.T) {
	exact := len(okJSON)
	r, _ := newRunner(t, "ok")
	r.Limits.MaxResultBytes = int64(exact)
	if _, _, err := r.Scan(context.Background(), "j", bytes.NewReader(archiveOf(t, reg("a", "x"))), Limits{}); err != nil {
		t.Fatalf("exact size refused: %v", err)
	}
	r.Limits.MaxResultBytes = int64(exact) - 1
	if _, _, err := r.Scan(context.Background(), "j", bytes.NewReader(archiveOf(t, reg("a", "x"))), Limits{}); ErrorClass(err) != ClassBadResult {
		t.Fatalf("one byte over accepted: %v", err)
	}
}

// A real scan of a fixture holding a marker: nothing the job produces may
// carry source text (the hub's DB, audit and API only ever see this result).
func TestLeakMarkerNeverReachesResultOrLog(t *testing.T) {
	const marker = "LEAK-MARKER-7f3a"
	src := "package x\n\nimport \"crypto/rsa\"\nimport \"crypto/rand\"\n\n// " + marker + "\nvar secret = \"" + marker + "\"\n\nfunc k() { _, _ = rsa.GenerateKey(rand.Reader, 1024) }\n"
	r, logs := newRunner(t, "real")
	res, _, err := r.Scan(context.Background(), "leak", bytes.NewReader(archiveOf(t,
		reg("repo-abc/x.go", src), reg("repo-abc/notes.txt", marker))), Limits{})
	if err != nil {
		t.Fatalf("scan: %v (%s)", err, logs.String())
	}
	if len(res.Findings) == 0 {
		t.Error("fixture produced no finding; the leak check proves nothing")
	}
	b, _ := json.Marshal(res)
	for name, s := range map[string]string{"result": string(b), "log": logs.String()} {
		if strings.Contains(s, marker) {
			t.Errorf("%s carries the marker", name)
		}
	}
	for _, f := range res.Findings {
		if filepath.IsAbs(f.Path) || strings.Contains(f.Path, r.WorkRoot) {
			t.Errorf("host path in finding: %s", f.Path)
		}
	}
	assertWorkEmpty(t, r)
}

func TestSweepRemovesOnlyJobLeftovers(t *testing.T) {
	r, _ := newRunner(t, "ok")
	if err := os.MkdirAll(filepath.Join(r.WorkRoot, "job-old", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(r.WorkRoot, "job-old.out"), 0o700)
	_ = os.MkdirAll(filepath.Join(r.WorkRoot, "keep"), 0o700)
	_ = os.WriteFile(filepath.Join(r.WorkRoot, "job-file"), []byte("x"), 0o600)
	if err := r.Sweep(); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(r.WorkRoot)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "job-file,keep" {
		t.Fatalf("remaining %v", names)
	}
	if err := (&Runner{WorkRoot: filepath.Join(t.TempDir(), "none")}).Sweep(); err != nil {
		t.Fatalf("missing root: %v", err)
	}
}

func TestRingBufferKeepsTail(t *testing.T) {
	b := &ringBuffer{max: 4}
	_, _ = b.Write([]byte("abc"))
	_, _ = b.Write([]byte("defg"))
	if b.String() != "defg" {
		t.Fatalf("%q", b.String())
	}
}
