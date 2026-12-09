// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"kryptkeeper/internal/privexec"
	"kryptkeeper/internal/stepdown"
)

// The executor accepts only lines in the exact form the calculator renders;
// this pins the two together.
func TestStepdownExecutorParsesCalculatorOutput(t *testing.T) {
	files := []AccessFileRow{{ID: "f1", Path: "/etc/nginx/tls.key", Kind: "key", Mode: "600", Owner: "root", ServiceName: "nginx", ServiceUID: intPtr(33), Tenant: "t", TargetID: "t1"}}
	g := graphFor(t, []OutboundCredentialMeta{sshCred("c1")},
		[]AccessTargetRow{{ID: "t1", Name: "Web Server 01", Host: "h", Tenant: "t", InstallMode: "ssh", InstallServerType: "nginx", CredentialRef: "c1", LastPrivilegeClass: "root"}}, files, nil)
	plan := ComputePrivilegePlan(g, nil, fixedNow)
	l, err := stepdown.ParseHost(toStepdownHost(plan.Hosts[0]))
	if err != nil {
		t.Fatalf("executor refuses the calculator's own plan: %v", err)
	}
	if l.Account != "kk-web-server-01" || len(l.ACLs) != 1 || l.ACLs[0].UID != 33 || l.ConfigTest != "nginx" || len(l.Items) != 1 {
		t.Fatalf("%+v", l)
	}
	// An agent-managed host with a readable file needs no step-down.
	g2 := graphFor(t, []OutboundCredentialMeta{sshCred("c1")},
		[]AccessTargetRow{{ID: "t1", Name: "w", Host: "h", Tenant: "t", InstallMode: "agent", CredentialRef: "c1", LastPrivilegeClass: "root"}},
		[]AccessFileRow{{ID: "f1", Path: "/etc/ssl/a.pem", Kind: "pem", Mode: "644", Tenant: "t", TargetID: "t1"}}, nil)
	p2 := ComputePrivilegePlan(g2, nil, fixedNow)
	if _, err := stepdown.ParseHost(toStepdownHost(p2.Hosts[0])); err == nil {
		t.Fatal("a host whose proposed class is none must not be stepped down by this executor")
	}
}

func TestBuildStepdownReport(t *testing.T) {
	g := AccessGraph{Tenant: "t", Accounts: []AccessAccount{
		{CredentialID: "p1", Name: "admin-key", Hosts: []AccessHost{{TargetID: "t1", TargetName: "web1", PrivilegeClass: "root"}, {TargetID: "t2", TargetName: "web2", PrivilegeClass: "sudo_all"}}},
		{CredentialID: "p2", Name: "bootstrap", BootstrapState: BootstrapStateActive, Hosts: []AccessHost{{TargetID: "t9", PrivilegeClass: "root"}}},
		{CredentialID: "p3", Name: "old", BootstrapState: BootstrapStateRetired},
		{CredentialID: "p4", Name: "old-confirmed", BootstrapState: BootstrapStateRetired, SourceDisabledConfirmedAt: "2026-12-01T00:00:00Z"},
		{CredentialID: "n1", Name: "narrow", Hosts: []AccessHost{{TargetID: "t3", TargetName: "web3", PrivilegeClass: "helper"}}},
	}}
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	st := []stepdown.HostState{{TargetID: "t3", Account: "kk-web3", State: stepdown.StateObserving, PreviousRef: "p0", NarrowRef: "n1", SwitchedAt: now, WindowEnds: now.Add(time.Hour)}}
	r := BuildStepdownReport(g, st, true, now)
	if len(r.Standing) != 1 || r.Standing[0].CredentialID != "p1" || r.Standing[0].TopClass != "root" {
		t.Fatalf("standing: %+v (a bootstrap credential inside its window is not standing)", r.Standing)
	}
	if len(r.Awaiting) != 1 || r.Awaiting[0].CredentialID != "p3" {
		t.Fatalf("awaiting: %+v", r.Awaiting)
	}
	states := map[string]string{}
	for _, h := range r.Hosts {
		states[h.TargetID] = h.State
	}
	if states["t3"] != stepdown.StateObserving || states["t1"] != stepdownNotStarted || states["t2"] != stepdownNotStarted || len(states) != 3 {
		t.Fatalf("hosts: %+v", r.Hosts)
	}
	if r.Summary.StandingSuperAdmin != 1 || r.Summary.Observing != 1 || r.Summary.SteppedDown != 1 || r.Summary.AwaitingDisable != 1 {
		t.Fatalf("summary: %+v", r.Summary)
	}
	if r2 := BuildStepdownReport(g, nil, false, now); r2.ObservationData || len(r2.Standing) != 1 {
		t.Fatalf("without observation data: %+v", r2)
	}
	raw, _ := json.Marshal(r)
	if strings.Contains(strings.ToLower(string(raw)), "envelope") || strings.Contains(strings.ToLower(string(raw)), "secret") {
		t.Fatal("report holds secret-shaped fields")
	}
}

// A host whose window passed with no use is still observing, never verified.
func TestStepdownReportCountsAwaitingFirstUseAsObserving(t *testing.T) {
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	r := BuildStepdownReport(AccessGraph{Tenant: "t"}, []stepdown.HostState{
		{TargetID: "t1", State: stepdown.StateObserving, AwaitingFirstUse: true, SwitchedAt: now.AddDate(0, -3, 0), WindowEnds: now.AddDate(0, -2, 0)},
		{TargetID: "t2", State: stepdown.StateVerified},
	}, true, now)
	if r.Summary.Observing != 1 || r.Summary.Verified != 1 || r.Summary.SteppedDown != 2 {
		t.Fatalf("summary: %+v", r.Summary)
	}
	if !r.Hosts[0].AwaitingFirstUse || r.Hosts[1].AwaitingFirstUse {
		t.Fatalf("hosts: %+v", r.Hosts)
	}
}

func TestStepdownObservationWindowFollowsTheSetting(t *testing.T) {
	t.Setenv(actionObservationDef.EnvVar, "")
	cfg := fakeActionConfig{m: map[string]string{}}
	window := ActionObservationWindow(cfg)
	if got := window(context.Background()); got != 7*24*time.Hour {
		t.Fatalf("default: %v", got)
	}
	cfg.m[configKeyActionObservation] = "30"
	if got := window(context.Background()); got != 30*24*time.Hour {
		t.Fatalf("configured: %v", got)
	}
}

func TestStepdownReportAPI(t *testing.T) {
	e := newAccessEnv(t, nil)
	SetStepdownStates(func(context.Context, string) ([]stepdown.HostState, error) {
		return []stepdown.HostState{{TargetID: "ta", Account: "kk-a", State: stepdown.StateVerified}}, nil
	})
	t.Cleanup(func() { SetStepdownStates(nil) })
	for _, c := range []struct {
		role string
		want int
	}{{"viewer", 403}, {"report-only", 403}, {"access-reader", 200}, {"pki-admin", 200}} {
		if rec := e.do(e.mint("acme", c.role), http.MethodGet, "/api/v1/access/stepdown"); rec.Code != c.want {
			t.Errorf("%s = %d, want %d: %s", c.role, rec.Code, c.want, rec.Body.String())
		}
	}
	if rec := e.do("", http.MethodGet, "/api/v1/access/stepdown"); rec.Code != 401 {
		t.Errorf("anonymous = %d", rec.Code)
	}
	rec := e.do(e.mint("acme", "access-reader"), http.MethodGet, "/api/v1/access/stepdown")
	rep := decodeData[StepdownReport](t, rec)
	if !rep.ObservationData || rep.Summary.Verified != 1 || len(rep.Hosts) < 1 {
		t.Fatalf("%+v", rep)
	}
	if rec := e.do(e.mint("acme", "access-writer"), http.MethodPost, "/api/v1/access/stepdown"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST = %d", rec.Code)
	}
	SetStepdownStates(nil)
	rep = decodeData[StepdownReport](t, e.do(e.mint("acme", "access-reader"), http.MethodGet, "/api/v1/access/stepdown"))
	if rep.ObservationData {
		t.Fatal("observation reported available without a source")
	}
}

// The report and the retire adapter never contact the source host to disable
// an account: the report file has no dial and the backends file has no
// account-changing program.
func TestStepdownReportSourceScan(t *testing.T) {
	fset := token.NewFileSet()
	rep, err := parser.ParseFile(fset, "stepdown_report.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, imp := range rep.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		for _, bad := range []string{"ssh", "agentinstall", "privexec", "net"} {
			if p == bad || strings.HasSuffix(p, "/"+bad) {
				t.Errorf("stepdown_report.go imports %s", p)
			}
		}
	}
	ast.Inspect(rep, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && (id.Name == "liveSSHDial" || id.Name == "sshDialFunc") {
			t.Errorf("stepdown_report.go uses %s", id.Name)
		}
		return true
	})
	be, err := parser.ParseFile(fset, "stepdown_report_backends.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	ast.Inspect(be, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			v, _ := strconv.Unquote(lit.Value)
			for _, bad := range []string{"usermod", "passwd", "chage", "userdel", "useradd", "deluser", "nologin", "ConfirmSourceDisabled"} {
				if v == bad {
					t.Errorf("backends use %q", v)
				}
			}
		}
		if id, ok := n.(*ast.Ident); ok && id.Name == "ConfirmSourceDisabled" {
			t.Error("backends call ConfirmSourceDisabled: only the administrator confirms the source account is disabled")
		}
		return true
	})
}

// ---- adapters over real stores ----

func stepdownStoresForTest(t *testing.T) (*stepdownStores, *sqliteManagedTargetStore, *sqliteOutboundCredentialStore, *PrivilegePlanStore) {
	t.Helper()
	targets, creds := winrmTestStores(t)
	plans := NewPrivilegePlanStore(targets.db, false)
	if err := plans.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	return &stepdownStores{plans: plans, targets: targets, creds: creds}, targets, creds, plans
}

func privilegedPayload(t *testing.T) []byte {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	hostPub, _, _ := ed25519.GenerateKey(rand.Reader)
	hk, _ := ssh.NewPublicKey(hostPub)
	blk, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"private_key_pem": string(pem.EncodeToMemory(blk)), "host_public_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hk))),
		"user": "admin", "sudo_mode": "nopasswd"})
	return b
}

func TestStepdownCredentialAdapters(t *testing.T) {
	ctx := context.Background()
	s, targets, creds, _ := stepdownStoresForTest(t)
	if _, err := creds.Create(ctx, "p1", "admin", CredentialTypeSSHKey, DefaultTenant, privilegedPayload(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := targets.Create(ctx, ManagedTarget{ID: "t1", Name: "web1", Host: "h1", DiscoveryMode: "network", InstallMode: "ssh", RenewalMethod: "manual", CredentialRef: "p1", Tenant: DefaultTenant}); err != nil {
		t.Fatal(err)
	}
	m, err := s.Meta(ctx, DefaultTenant, "p1")
	if err != nil || !m.Local {
		t.Fatalf("%+v %v", m, err)
	}
	if _, err := s.Meta(ctx, "other", "p1"); err == nil {
		t.Fatal("tenant isolation: another tenant read the credential")
	}
	if err := s.CreateNarrow(ctx, DefaultTenant, "kk-sd-1", "narrow", "p1", "kk-web1"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateNarrow(ctx, DefaultTenant, "kk-sd-1", "narrow", "p1", "kk-web1"); err != nil {
		t.Fatalf("idempotent create: %v", err)
	}
	pub, err := s.NarrowPublicKey(ctx, DefaultTenant, "kk-sd-1")
	if err != nil || !strings.HasPrefix(pub, "ssh-ed25519 ") {
		t.Fatalf("%q %v", pub, err)
	}
	// The stored narrow credential is the documented shape, helper mode, same host key.
	raw, _ := creds.Resolve(ctx, "kk-sd-1")
	var np sshCredentialPayload
	if err := json.Unmarshal(raw, &np); err != nil {
		t.Fatal(err)
	}
	if np.User != "kk-web1" || np.SudoMode != "helper" || np.HelperSHA256 != privexec.HelperSHA256() || np.HostPublicKey == "" || np.validatePrivilege() != nil {
		t.Fatalf("narrow payload: user=%s mode=%s", np.User, np.SudoMode)
	}
	if _, _, err := np.parse(); err != nil {
		t.Fatal(err)
	}

	// Moving the reference.
	if err := s.SetCredentialRef(ctx, DefaultTenant, "t1", "kk-sd-1"); err != nil {
		t.Fatal(err)
	}
	if users, _ := s.CredentialUsers(ctx, DefaultTenant, "p1"); len(users) != 0 {
		t.Fatalf("users of p1: %v", users)
	}
	if err := s.SetCredentialRef(ctx, "other", "t1", "p1"); err == nil {
		t.Fatal("another tenant moved the reference")
	}
	tg, err := s.Get(ctx, DefaultTenant, "t1")
	if err != nil || tg.CredentialRef != "kk-sd-1" || tg.InstallMode != "ssh" {
		t.Fatalf("%+v %v", tg, err)
	}

	// Retire: the D-357 mechanism. The row stays, retired; the stored copy is gone;
	// nothing confirmed the source account disabled.
	changed, err := s.Retire(ctx, DefaultTenant, "p1", time.Now())
	if err != nil || !changed {
		t.Fatalf("%v %v", changed, err)
	}
	pm, _ := creds.Get(ctx, "p1")
	if pm.BootstrapState != BootstrapStateRetired || pm.SourceDisabledConfirmedAt != "" {
		t.Fatalf("%+v", pm)
	}
	if _, err := creds.Resolve(ctx, "p1"); err == nil {
		t.Fatal("a retired credential still resolves")
	}
	if again, err := s.Retire(ctx, DefaultTenant, "p1", time.Now()); err != nil || again {
		t.Fatalf("second retire: %v %v", again, err)
	}
	// The open account finding is what keeps the administrator's confirmation in view.
	g := AccessGraph{Tenant: DefaultTenant, Accounts: []AccessAccount{{CredentialID: "p1", Name: "admin", BootstrapState: pm.BootstrapState, SourceDisabledConfirmedAt: pm.SourceDisabledConfirmedAt}}}
	found := EvaluateAccountFindings(g, PrivilegePlan{}, AccountPolicy{SecretMaxAgeDays: 90, UnusedDays: 90}, time.Now())
	open := false
	for _, f := range found {
		open = open || f.Code == AccountBootstrapNotDisabled
	}
	if !open {
		t.Fatal("account.bootstrap_not_disabled closed without the administrator's confirmation")
	}
	if err := s.Delete(ctx, DefaultTenant, "kk-sd-1"); err != nil {
		t.Fatal(err)
	}
}

func TestStepdownPlanAdapter(t *testing.T) {
	ctx := context.Background()
	s, _, _, plans := stepdownStoresForTest(t)
	mk := func(account string) PrivilegePlan {
		return PrivilegePlan{PlanVersion: 1, Tenant: DefaultTenant, GeneratedAt: "2026-12-04T00:00:00Z", Hosts: []PlanHost{
			{TargetID: "t1", TargetName: "web1", Platform: "linux", CurrentCredentialID: "p1", ProposedAccount: account, ProposedClass: "helper",
				Items: []AccessItem{{Path: "/etc/ssl/a.pem"}}, Commands: []PlanCommand{{Purpose: "x", Text: "sudo useradd -m " + account}}}}}
	}
	older, err := plans.Create(ctx, DefaultTenant, "u", mk("kk-old"))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	newer, err := plans.Create(ctx, DefaultTenant, "u", mk("kk-new"))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := s.Latest(ctx, DefaultTenant, "t1")
	if err != nil || snap.SHA256 != newer.SHA256 || !snap.Newest || snap.Host.ProposedAccount != "kk-new" || len(snap.Host.ItemPaths) != 1 {
		t.Fatalf("%+v %v", snap, err)
	}
	old, err := s.BySHA(ctx, DefaultTenant, older.SHA256, "t1")
	if err != nil || old.Newest || old.Host.ProposedAccount != "kk-old" {
		t.Fatalf("%+v %v", old, err)
	}
	if _, err := s.BySHA(ctx, DefaultTenant, strings.Repeat("0", 64), "t1"); err == nil {
		t.Fatal("unknown hash accepted")
	}
	if _, err := s.BySHA(ctx, DefaultTenant, newer.SHA256, "t-missing"); err == nil {
		t.Fatal("host not in plan accepted")
	}
	// A snapshot edited behind the store fails its integrity check.
	if _, err := plans.db.ExecContext(ctx, `UPDATE privilege_plans SET snapshot_json = replace(snapshot_json, 'kk-new', 'kk-evil') WHERE id = ?`, newer.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BySHA(ctx, DefaultTenant, newer.SHA256, "t1"); err == nil || !strings.Contains(err.Error(), "integrity") {
		t.Fatalf("tampered snapshot: %v", err)
	}
}

// Both step-down types are acting types: class B approval only, and never
// approvable by break-glass.
func TestStepdownTypesAreActingAndNotBreakGlassApprovable(t *testing.T) {
	for _, ty := range []string{"access.stepdown.apply", "access.credential.retire"} {
		if !isActingActionType(ty) {
			t.Fatalf("%s is not treated as an acting type", ty)
		}
		if breakGlassActingRefusal(ty) == "" {
			t.Fatalf("break-glass may approve %s", ty)
		}
	}
}

// While a step-down is unverified the sweep keeps a standing privileged copy
// however long that takes. One with a bootstrap expiry is still destroyed on
// its own clock (D-357), which the operator guide says; this pins both.
func TestStepdownPrivilegedCopyAndTheBootstrapSweep(t *testing.T) {
	ctx := context.Background()
	s, targets, creds, _ := stepdownStoresForTest(t)
	for _, id := range []string{"standing", "temp"} {
		if _, err := creds.Create(ctx, id, id, CredentialTypeSSHKey, DefaultTenant, privilegedPayload(t)); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	if err := creds.SetBootstrap(ctx, "temp", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Both are switched away from: no target references either.
	sweep := &BootstrapExpiry{Creds: creds, Targets: targets, Now: func() time.Time { return now.AddDate(1, 0, 0) }}
	if n, err := sweep.RunOnce(ctx); err != nil || n != 1 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	if _, err := s.creds.Resolve(ctx, "standing"); err != nil {
		t.Fatalf("a standing privileged copy was purged: %v", err)
	}
	if m, err := s.Meta(ctx, DefaultTenant, "temp"); err != nil || m.BootstrapState != BootstrapStateExpired {
		t.Fatalf("bootstrap copy: %+v %v", m, err)
	}
}
