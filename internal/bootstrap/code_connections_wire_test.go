// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"kryptkeeper/internal/codeinventory"
	"kryptkeeper/internal/codescan/cli"
	"kryptkeeper/internal/cryptoinventory"
	kkdb "kryptkeeper/internal/db"
)

const (
	codeScanChildMarker = "__kk_scan_child"
	wireHeadSHA         = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" // branch.json's commit
)

// codeScanChildMain is the real scanner, run by the re-exec of the test
// binary the way the hub runs its own binary.
func codeScanChildMain(args []string) int {
	return cli.Main(context.Background(), append([]string{"code"}, args...), os.Stdout, os.Stderr, "test")
}

func wireFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "gitprovider", "testdata", "gitea", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wireArchive(t *testing.T) []byte {
	t.Helper()
	var buf strings.Builder
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	src := "package main\n\nimport \"crypto/md5\"\n\nfunc sum(b []byte) [16]byte { return md5.Sum(b) }\n"
	for _, e := range []struct{ name, body string }{{"api-bbbbbbb/main.go", src}} {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(e.body))}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(e.body))
	}
	_ = tw.Close()
	_ = zw.Close()
	return []byte(buf.String())
}

type fakeGitea struct {
	mu       sync.Mutex
	methods  map[string]int
	archives int
	tokens   map[string]bool
}

func (g *fakeGitea) handler(t *testing.T) http.Handler {
	archive := wireArchive(t)
	repos, branch := wireFixture(t, "repos_p1.json"), wireFixture(t, "branch.json")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.methods[r.Method]++
		g.tokens[r.Header.Get("Authorization")] = true
		g.mu.Unlock()
		switch {
		case r.URL.Path == "/api/v1/orgs/acme/repos":
			_, _ = w.Write(repos)
		case r.URL.Path == "/api/v1/repos/acme/api/branches/main":
			_, _ = w.Write(branch)
		case r.URL.Path == "/api/v1/repos/acme/api/archive/"+wireHeadSHA+".tar.gz":
			g.mu.Lock()
			g.archives++
			g.mu.Unlock()
			_, _ = w.Write(archive)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	})
}

func TestScheduledScanEndToEnd(t *testing.T) {
	t.Setenv("KRYPTKEEPER_CODE_SCAN_SCHEDULED_ENABLED", "true")
	ctx := context.Background()

	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)
	if err := kkdb.RunMigrations(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	inv := cryptoinventory.NewStore(db, false)
	creds := newMemCreds()
	if _, err := creds.Create(ctx, "gitconn-test", "git", CredentialTypeAPIToken, "acme", []byte(canary)); err != nil {
		t.Fatal(err)
	}
	gitea := &fakeGitea{methods: map[string]int{}, tokens: map[string]bool{}}
	srv := httptest.NewTLSServer(gitea.handler(t))
	t.Cleanup(srv.Close)

	conns := codeinventory.NewConnectionStore(db, false)
	if err := conns.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	conn, err := conns.Create(ctx, "acme", codeinventory.ConnectionInput{
		Name: "gitea", Provider: codeinventory.ProviderGitea, BaseURL: srv.URL, CredentialRef: "gitconn-test",
		Owners: []string{"acme"}, Enabled: true,
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	svc, err := NewCodeScanService(&CryptoInventoryService{Store: inv, creds: creds}, CodeScanOptions{
		ScannerVersion: "test", DataDir: dataDir, Binary: exe, ScanArgs: []string{codeScanChildMarker}, HTTPClient: srv.Client(), NoJitter: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	sched := svc.Scheduler()
	if sched == nil || svc.enqueuer() == nil {
		t.Fatal("scheduler not built with the flag on")
	}

	if n, err := sched.Tick(ctx); err != nil || n != 1 {
		t.Fatalf("tick queued %d: %v", n, err)
	}
	sched.Drain(ctx)

	jobs := codeinventory.NewJobStore(db, false)
	list, err := jobs.List(ctx, "acme", codeinventory.JobFilter{ConnectionID: conn.ID})
	if err != nil || len(list) != 1 {
		t.Fatalf("jobs: %+v %v", list, err)
	}
	if j := list[0]; j.Status != codeinventory.JobOK || j.Findings < 1 || j.Commit != wireHeadSHA {
		t.Fatalf("first job: %+v", j)
	}

	store := codeinventory.NewStore(db, false, inv)
	repos, err := store.Repositories(ctx, cryptoinventory.Scope{Tenant: "acme"})
	if err != nil || len(repos) != 1 {
		t.Fatalf("repositories: %+v %v", repos, err)
	}
	mode, err := (&codeHandlers{svc: &CryptoInventoryService{Store: inv}}).newScanModes().of(ctx, store, repos[0])
	if err != nil || mode.Mode != "scheduled" || mode.ConnectionID != conn.ID || mode.LastUpload != "" {
		t.Fatalf("scan mode: %+v %v", mode, err)
	}
	scans, _ := store.Scans(ctx, cryptoinventory.Scope{Tenant: "acme"}, repos[0].SourceID, 10)
	if len(scans) != 1 || scans[0].APIKeyID != ScheduledScanKeyID || !scans[0].DefaultBranch {
		t.Fatalf("scans: %+v", scans)
	}

	// Second run on the same commit: unchanged, and no second download.
	if _, err := svc.enqueuer().EnqueueNow(ctx, "acme", conn.ID, ""); err != nil {
		t.Fatal(err)
	}
	sched.Drain(ctx)
	list, _ = jobs.List(ctx, "acme", codeinventory.JobFilter{ConnectionID: conn.ID})
	if len(list) != 2 || list[0].Status != codeinventory.JobUnchanged {
		t.Fatalf("second run: %+v", list)
	}
	gitea.mu.Lock()
	defer gitea.mu.Unlock()
	if gitea.archives != 1 {
		t.Fatalf("archive downloaded %d times", gitea.archives)
	}
	if len(gitea.methods) != 1 || gitea.methods[http.MethodGet] == 0 {
		t.Fatalf("methods: %v", gitea.methods)
	}
	if !gitea.tokens["token "+canary] && !gitea.tokens["Bearer "+canary] {
		t.Fatalf("the provider never saw the resolved token: %v", gitea.tokens)
	}
	entries, _ := os.ReadDir(filepath.Join(dataDir, codeScanWorkDir))
	if len(entries) != 0 {
		t.Fatalf("job directories left behind: %d", len(entries))
	}
}

func TestCodeScanServiceOffBuildsNothing(t *testing.T) {
	t.Setenv("KRYPTKEEPER_CODE_SCAN_SCHEDULED_ENABLED", "false")
	svc, err := NewCodeScanService(&CryptoInventoryService{}, CodeScanOptions{})
	if err != nil || svc.Scheduler() != nil || svc.enqueuer() != nil {
		t.Fatalf("svc=%+v err=%v", svc, err)
	}
	svc.Start()
	svc.Stop()
	var nilSvc *CodeScanService
	nilSvc.Start()
	nilSvc.Stop()
	if nilSvc.enqueuer() != nil {
		t.Fatal("nil service must not enqueue")
	}
}

func TestCodeTokenResolverIsTenantScoped(t *testing.T) {
	ctx := context.Background()
	creds := newMemCreds()
	_, _ = creds.Create(ctx, "gitconn-a", "a", CredentialTypeAPIToken, "acme", []byte("  tok-a \n"))
	resolve := codeTokenResolver(creds)
	conn := codeinventory.Connection{Tenant: "acme"}
	conn.CredentialRef = "gitconn-a"
	if tok, err := resolve(ctx, conn); err != nil || tok != "tok-a" {
		t.Fatalf("tok=%q err=%v", tok, err)
	}
	conn.Tenant = "other"
	if _, err := resolve(ctx, conn); err == nil {
		t.Fatal("another tenant's credential resolved")
	}
	conn.Tenant, conn.CredentialRef = "acme", "gitconn-missing"
	if _, err := resolve(ctx, conn); err == nil || strings.Contains(err.Error(), "missing") {
		t.Fatalf("err=%v", err)
	}
}
