// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

// W46-14: the write credential is never the read credential, never read
// from, never printed, and the code paths that reach it are a closed list.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/cryptoinventory"
)

// secTrackCreds records every reference resolved.
type secTrackCreds struct {
	*fakeActionCreds
	resolved []string
}

func (s *secTrackCreds) Resolve(ctx context.Context, id string) ([]byte, error) {
	s.resolved = append(s.resolved, id)
	return s.fakeActionCreds.Resolve(ctx, id)
}

// TestSecurityWriteCredentialNeverReadsAndReadNeverWrites: the read path
// resolves the read credential only and the write path the write credential
// only, with no fallback in either direction when one of the two is missing.
func TestSecurityWriteCredentialNeverReadsAndReadNeverWrites(t *testing.T) {
	e := newActionEnv(t)
	ctx := context.Background()
	tr := &secTrackCreds{fakeActionCreds: e.creds}
	ac := &ActionCredentials{Sources: cryptoinventory.NewStore(e.db, false), Creds: tr, Write: &ActionWriteCredentials{Settings: e.store, Creds: tr}}
	e.turnOn(t)

	// Both set: each path touches its own reference and nothing else.
	_, _, _ = ac.Read(ctx, "acme", "src-a")
	if !slices.Equal(secUnique(tr.resolved), []string(nil)) && !slices.Equal(secUnique(tr.resolved), []string{"read-a"}) {
		t.Errorf("the read path resolved %v", tr.resolved)
	}
	tr.resolved = nil
	_, _, _ = ac.WriteCreds(ctx, "acme", "src-a")
	if !slices.Equal(secUnique(tr.resolved), []string{"write-a"}) {
		t.Errorf("the write path resolved %v", tr.resolved)
	}

	// No read credential, a write credential: the read path gets nothing and
	// must not fall back to the write credential.
	tr.resolved = nil
	if _, err := e.db.Exec(`UPDATE crypto_sources SET credential_ref = '' WHERE id = 'src-a'`); err != nil {
		t.Fatal(err)
	}
	if _, creds, err := ac.Read(ctx, "acme", "src-a"); err != nil || creds != (cryptoinventory.Credentials{}) || len(tr.resolved) != 0 {
		t.Errorf("read without a read credential: %v %v resolved %v", err, creds != (cryptoinventory.Credentials{}), tr.resolved)
	}
	// A read credential, no write credential: the write path is refused and
	// must not fall back to the read credential.
	if _, err := e.db.Exec(`UPDATE crypto_sources SET credential_ref = 'read-a', act_credential_ref = '' WHERE id = 'src-a'`); err != nil {
		t.Fatal(err)
	}
	tr.resolved = nil
	if _, _, err := ac.WriteCreds(ctx, "acme", "src-a"); !errors.Is(err, ErrActionWriteCredential) {
		t.Errorf("write without a write credential: %v", err)
	}
	for _, c := range []context.Context{ctx, cryptoact.WithRollback(ctx)} {
		if _, err := ac.Write.ResolveWriteCredential(c, "acme", "src-a"); err == nil {
			t.Error("resolved a write credential that is not set")
		}
	}
	if len(tr.resolved) != 0 {
		t.Errorf("a refused write path resolved %v", tr.resolved)
	}
}

func secUnique(in []string) []string {
	var out []string
	for _, s := range in {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// TestSecurityWriteCredentialSameAsReadEverywhere: every route to the write
// slot refuses the read credential: attach, a row edited behind the API (also
// for a rollback), the test of write access, and a source that shares its
// read credential id with another tenant's.
func TestSecurityWriteCredentialSameAsReadEverywhere(t *testing.T) {
	e := newActionEnv(t)
	ctx := context.Background()
	if err := e.wc.Attach(ctx, "acme", "src-a", "read-a"); !errors.Is(err, ErrWriteCredentialSameAsRead) {
		t.Fatalf("attach: %v", err)
	}
	e.turnOn(t)
	if _, err := e.db.Exec(`UPDATE crypto_sources SET act_credential_ref = 'read-a' WHERE id = 'src-a'`); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]context.Context{"forward": ctx, "rollback": cryptoact.WithRollback(ctx)} {
		if _, err := e.wc.ResolveWriteCredential(c, "acme", "src-a"); !errors.Is(err, ErrWriteCredentialSameAsRead) {
			t.Errorf("%s resolve: %v", name, err)
		}
	}
	probed := 0
	res, err := e.wc.TestWriteAccess(ctx, probeFunc(func(context.Context, string, WriteCredential) (AttachedPolicy, error) {
		probed++
		return AttachedPolicy{Known: true}, nil
	}), "acme", "src-a")
	if !errors.Is(err, ErrWriteCredentialSameAsRead) || probed != 0 {
		t.Errorf("test write access with the read credential: %v %+v probed %d", err, res, probed)
	}
	// Whitespace and case do not make a different reference of the same one.
	_, _ = e.db.Exec(`UPDATE crypto_sources SET act_credential_ref = '' WHERE id = 'src-a'`)
	if err := e.wc.Attach(ctx, "acme", "src-a", " read-a "); err == nil {
		t.Error("attach with padded read reference accepted")
	}
	// A source switch cannot be turned on without a write credential.
	if err := e.store.SetSourceEnabled(ctx, "acme", "src-a", true); !errors.Is(err, ErrActionNeedsCredential) {
		t.Errorf("switch on without a credential: %v", err)
	}
	// Enabling a tenant needs the approval id.
	if err := e.store.SetTenantEnabled(ctx, "acme", true, "alice", ""); !errors.Is(err, ErrActionApprovalRequired) {
		t.Errorf("tenant on without approval: %v", err)
	}
}

// TestSecurityWriteCredentialNeverPrints: the held value formats as a fixed
// token in every verb and encoder, including a structured logger, a nested
// struct, a map and an error wrapping it.
func TestSecurityWriteCredentialNeverPrints(t *testing.T) {
	e := newActionEnv(t)
	e.turnOn(t)
	cred, err := e.wc.ResolveWriteCredential(context.Background(), "acme", "src-a")
	if err != nil {
		t.Fatal(err)
	}
	type holder struct {
		C WriteCredential
		P *WriteCredential
		M map[string]WriteCredential
	}
	h := holder{cred, &cred, map[string]WriteCredential{"k": cred}}
	var buf bytes.Buffer
	lg := slog.New(slog.NewJSONHandler(&buf, nil))
	lg.Info("x", "cred", cred, "holder", h)
	lg.Info("y", slog.Any("cred", &cred))
	jb, _ := json.Marshal(h)
	out := []string{buf.String(), string(jb), fmt.Sprintf("%v %+v %#v %s %q %x %d %T %v", cred, cred, cred, cred, cred, cred, cred, cred, h),
		fmt.Sprintf("%+v %#v", h, h), fmt.Errorf("wrapped: %w", fmt.Errorf("%v", cred)).Error()}
	for _, o := range out {
		if strings.Contains(o, actionLeakMarker) || strings.Contains(o, fmt.Sprintf("%x", actionLeakMarker)) {
			t.Errorf("credential printed: %s", o)
		}
	}
	cred.Zero()
	if strings.Contains(string(cred.Bytes()), actionLeakMarker) {
		t.Error("Zero left the value in memory")
	}
}

// secRepoRoot is the module root from internal/bootstrap.
func secRepoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repo root: %v", err)
	}
	return root
}

// secCallers lists the non-test Go files (relative, slash-separated) that
// contain pattern outside a comment.
func secCallers(t *testing.T, pattern string) []string {
	t.Helper()
	root := secRepoRoot(t)
	var out []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "testdata", "tests", "ui", "web":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(b), "\n") {
			l := strings.TrimSpace(line)
			if strings.Contains(l, pattern) && !strings.HasPrefix(l, "//") {
				rel, _ := filepath.Rel(root, path)
				out = append(out, filepath.ToSlash(rel))
				return nil
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

// TestSecurityCallerLists pins who may reach the sharp edges, in the manner of
// TestEveryDispatchCallerIsGuarded: a new caller fails here until a reviewer
// adds it with its reason.
func TestSecurityCallerLists(t *testing.T) {
	for _, c := range []struct {
		pattern string
		want    []string
		why     string
	}{
		{"cryptoact.WithRollback(", nil, "only the worker (inside package cryptoact) marks a context as rollback; nothing outside it may"},
		{"WithRollback(ctx)", []string{"internal/cryptoact/worker.go"}, "the worker marks the undo steps of a started run"},
		{"withApprovedPlanHash(", []string{"internal/bootstrap/action_queue.go", "internal/bootstrap/handlers_pending_actions.go"}, "only the approve handler puts a hash into an executor's context"},
		{"ResolveWriteCredential(", []string{"internal/bootstrap/action_runs_api_wire.go", "internal/bootstrap/action_write_credential.go"}, "the write credential resolves through ActionCredentials.WriteCreds only"},
		{".WriteCreds(", []string{"cmd/kryptkeeper/acting_clients.go", "cmd/kryptkeeper/acting_clients_cloud.go"}, "only the provider client factories take a write credential"},
		{"resolveForRollback(", []string{"internal/bootstrap/action_write_credential.go"}, "the rollback resolver is private to the credential file"},
		{"actaws.NewSDKWriter(", []string{"cmd/kryptkeeper/acting_clients.go"}, "AWS write clients are built by the factory only"},
		{"actazure.NewWriter(", []string{"cmd/kryptkeeper/acting_clients_cloud.go"}, "Azure write clients are built by the factory only"},
		{"actgcp.NewWriter(", []string{"cmd/kryptkeeper/acting_clients_cloud.go"}, "Google write clients are built by the factory only"},
		{"ActingQueue{", []string{"cmd/kryptkeeper/acting_queue.go"}, "the queue is built once, with its gate, in the wiring"},
		// W47: the host and credential types.
		{"HostGate{", []string{"cmd/kryptkeeper/acting_queue.go"}, "the gate of the step-down and rotation types is built once, in the wiring"},
		{"NewOutboundSealerFromEnv(", []string{"cmd/kryptkeeper/acting_credrotate.go", "internal/bootstrap/outbound_sealer.go"}, "a sealer opens any stored credential envelope; only the rotation wiring may hold one"},
		{"ReversibleB{", []string{"cmd/kryptkeeper/acting_credrotate.go", "cmd/kryptkeeper/acting_stepdown.go"}, "only the step-down apply and the rotation define an undo that a done class B run may use"},
		{"RecordStepdownOutcome(", []string{"internal/bootstrap/renewal_executor.go", "internal/bootstrap/stepdown_report.go"}, "only the one SSH install path feeds the observation window"},
		{"SetStepdownOutcomeRecorder(", []string{"cmd/kryptkeeper/acting_stepdown.go", "internal/bootstrap/stepdown_report.go"}, "only the step-down wiring installs the observation window's input"},
		{".PurgeDue(", nil, "a bare version sweep drops an AppRole secret id's previous version without destroying its accessor; the scheduled sweep is Rotator.Finalize"},
	} {
		got := secCallers(t, c.pattern)
		if !slices.Equal(got, c.want) {
			t.Errorf("callers of %s: %v, want %v (%s)", c.pattern, got, c.want, c.why)
		}
	}
	// The executor table is filled by ServerOptions only.
	if got := secCallers(t, "WithActionExecutor(ActionKeyEnableRotation"); len(got) != 0 {
		t.Errorf("an acting executor is registered outside ServerOptions: %v", got)
	}
}
