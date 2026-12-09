// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/cryptoact"
)

var schedNow = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

type schedFakes struct {
	mu          sync.Mutex
	creds       []Credential
	enabled     map[string]bool
	open        map[string][]string
	active      map[string]bool
	planErr     map[string]error
	limit       map[string]int
	proposed    []string
	finals      []string
	failPropose bool
}

func (f *schedFakes) Credentials(context.Context) ([]Credential, error) { return f.creds, nil }
func (f *schedFakes) Enabled(_ context.Context, tenant string) (bool, error) {
	return f.enabled[tenant], nil
}
func (f *schedFakes) OpenRotations(_ context.Context, tenant string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.open[tenant]...), nil
}
func (f *schedFakes) Propose(_ context.Context, tenant string, plan cryptoact.Plan, why string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failPropose {
		return "", errors.New("queue down")
	}
	id := fmt.Sprintf("p-%d", len(f.proposed)+1)
	f.proposed = append(f.proposed, tenant+"/"+plan.Resource.ID+"|"+why)
	f.open[tenant] = append(f.open[tenant], plan.Resource.ID)
	return id, nil
}
func (f *schedFakes) Active(_ context.Context, tenant, ref string) (bool, error) {
	return f.active[tenant+"/"+ref], nil
}
func (f *schedFakes) Plan(_ context.Context, req cryptoact.PlanRequest) (cryptoact.Plan, error) {
	if err := f.planErr[req.ResourceID]; err != nil {
		return cryptoact.Plan{}, err
	}
	return cryptoact.Plan{ActionType: ActionType, Class: cryptoact.ClassB, Resource: cryptoact.Resource{SourceID: req.ResourceID, Kind: ResourceKind, ID: req.ResourceID}}, nil
}
func (f *schedFakes) GetPolicy(_ context.Context, tenant, ref string) (credversions.Policy, error) {
	d := credversions.DefaultMaxAgeDays
	if v, ok := f.limit[ref]; ok {
		d = v
	}
	return credversions.Policy{Tenant: tenant, Ref: ref, MaxAgeDays: d}, nil
}

func newSched(f *schedFakes) *Scheduler {
	f.enabled, f.open, f.active, f.planErr, f.limit = map[string]bool{"a": true, "b": true}, map[string][]string{}, map[string]bool{}, map[string]error{}, map[string]int{}
	return &Scheduler{Inventory: f, Gate: f, Queue: f, Runs: f, Planner: f, Policies: f, Now: func() time.Time { return schedNow },
		Finalize: func(_ context.Context, tenant, ref string) (bool, error) {
			f.finals = append(f.finals, tenant+"/"+ref)
			return false, nil
		}}
}

func ago(days int, extra time.Duration) time.Time {
	return schedNow.Add(-time.Duration(days)*24*time.Hour - extra)
}

func cred(tenant, ref string, changed time.Time) Credential {
	return Credential{Tenant: tenant, Ref: ref, SecretChangedAt: changed, Local: true}
}

func skipOf(rep Report, ref string) Skip {
	for _, d := range rep.Decisions {
		if d.Ref == ref {
			return d.Skip
		}
	}
	return "-"
}

func TestSchedulerClockEdges(t *testing.T) {
	f := &schedFakes{}
	s := newSched(f)
	f.creds = []Credential{
		cred("a", "exactly-90-days", ago(90, 0)),
		cred("a", "90-days-23h", ago(90, 23*time.Hour)),
		cred("a", "91-days", ago(91, 0)),
		cred("a", "89-days", ago(89, 0)),
		cred("a", "future", schedNow.Add(48*time.Hour)),
		cred("a", "custom-30-due", ago(31, 0)),
		cred("a", "custom-30-ok", ago(30, 0)),
	}
	f.limit["custom-30-due"], f.limit["custom-30-ok"] = 30, 30
	rep, err := s.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range f.proposed {
		got = append(got, strings.SplitN(strings.SplitN(p, "|", 2)[0], "/", 2)[1])
	}
	want := map[string]bool{"91-days": true, "custom-30-due": true}
	if len(got) != len(want) {
		t.Fatalf("proposed %v, want %v", got, want)
	}
	for _, g := range got {
		if !want[g] {
			t.Errorf("proposed %s", g)
		}
	}
	// Like the account finding, a credential is due when its age in whole days passes the limit.
	if rep.NotDue != 5 {
		t.Errorf("not due %d, want 5", rep.NotDue)
	}
}

func TestSchedulerCapsOpenProposalsPerTenantAtTen(t *testing.T) {
	f := &schedFakes{}
	s := newSched(f)
	for i := 0; i < 14; i++ {
		f.creds = append(f.creds, cred("a", fmt.Sprintf("a-%02d", i), ago(200-i, 0)))
	}
	f.creds = append(f.creds, cred("b", "b-1", ago(200, 0)))
	f.open["a"] = []string{"x-1", "x-2", "x-3"} // three are open already
	rep, _ := s.RunOnce(context.Background())
	aCount := 0
	for _, p := range f.proposed {
		if strings.HasPrefix(p, "a/") {
			aCount++
		}
	}
	if aCount != 7 {
		t.Fatalf("proposed %d in tenant a, want 7 (10 open in all)", aCount)
	}
	if len(f.open["a"]) != 10 {
		t.Fatalf("%d open", len(f.open["a"]))
	}
	capped := 0
	for _, d := range rep.Decisions {
		if d.Skip == SkipCapReached {
			capped++
		}
	}
	if capped != 7 {
		t.Errorf("%d credentials show cap_reached, want 7", capped)
	}
	if skipOf(rep, "b-1") != "" || len(f.open["b"]) != 1 {
		t.Error("another tenant's proposals share the cap")
	}
	// The oldest secrets go first.
	if !strings.HasPrefix(f.proposed[0], "a/a-00|") {
		t.Errorf("first proposal %q, want the oldest", f.proposed[0])
	}
	// A second pass proposes nothing in a: the cap holds, and the same credentials are not proposed twice.
	n := len(f.proposed)
	s.RunOnce(context.Background())
	if len(f.proposed) != n {
		t.Fatalf("a second pass proposed %d more", len(f.proposed)-n)
	}
}

func TestSchedulerHonoursAnOverrideOnlyDownwards(t *testing.T) {
	f := &schedFakes{}
	s := newSched(f)
	s.MaxOpen = 50
	for i := 0; i < 12; i++ {
		f.creds = append(f.creds, cred("a", fmt.Sprintf("c%02d", i), ago(300, 0)))
	}
	s.RunOnce(context.Background())
	if len(f.proposed) != 10 {
		t.Fatalf("%d proposed with MaxOpen 50, want the cap of 10", len(f.proposed))
	}
	f2 := &schedFakes{}
	s2 := newSched(f2)
	s2.MaxOpen = 2
	f2.creds = f.creds
	s2.RunOnce(context.Background())
	if len(f2.proposed) != 2 {
		t.Fatalf("%d proposed with MaxOpen 2", len(f2.proposed))
	}
}

func TestSchedulerSkipReasons(t *testing.T) {
	f := &schedFakes{}
	s := newSched(f)
	old := ago(400, 0)
	f.creds = []Credential{
		cred("a", "open", old), cred("a", "running", old), cred("a", "blocked", old), cred("a", "shared", old),
		cred("a", "notarget", old), cred("a", "previous-busy", old), cred("a", "unrotatable", old), cred("a", "plan-broke", old),
		{Tenant: "a", Ref: "external", SecretChangedAt: old, Local: false},
		{Tenant: "a", Ref: "no-date", Local: true},
		cred("a", "fine", old),
	}
	f.open["a"] = []string{"open"}
	f.active["a/running"] = true
	f.planErr["blocked"] = fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, ErrTargetBlocked)
	f.planErr["shared"] = fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, ErrSharedCredential)
	f.planErr["notarget"] = ErrNoTarget
	f.planErr["previous-busy"] = fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, credversions.ErrPreviousBusy)
	f.planErr["unrotatable"] = ErrNotRotatable
	f.planErr["plan-broke"] = errors.New("login failed for svc@10.0.0.5")
	rep, _ := s.RunOnce(context.Background())
	for ref, want := range map[string]Skip{
		"open": SkipOpenProposal, "running": SkipActiveRun, "blocked": SkipTargetBlocked, "shared": SkipSharedCred,
		"notarget": SkipNoTarget, "previous-busy": SkipPreviousBusy, "unrotatable": SkipNotRotatable, "plan-broke": SkipPlanFailed,
		"external": SkipNotLocal, "no-date": SkipAgeUnknown, "fine": "",
	} {
		if got := skipOf(rep, ref); got != want {
			t.Errorf("%s: skip %q, want %q", ref, got, want)
		}
	}
	if len(f.proposed) != 1 || !strings.HasPrefix(f.proposed[0], "a/fine|") {
		t.Errorf("proposed %v", f.proposed)
	}
	// The report names a reason code, never the planner's own words.
	for _, d := range rep.Decisions {
		if strings.Contains(string(d.Skip), "10.0.0.5") {
			t.Error("a skip reason carries remote detail")
		}
	}
	if s.Last().At != rep.At || len(s.Last().Decisions) != len(rep.Decisions) {
		t.Error("Last is not the latest report")
	}
}

func TestSchedulerIsOffUntilTheTenantEnablesActions(t *testing.T) {
	f := &schedFakes{}
	s := newSched(f)
	f.enabled["a"] = false
	f.creds = []Credential{cred("a", "old-one", ago(500, 0)), cred("b", "old-two", ago(500, 0))}
	rep, _ := s.RunOnce(context.Background())
	if len(f.proposed) != 1 || !strings.HasPrefix(f.proposed[0], "b/") {
		t.Fatalf("proposed %v, want only tenant b's", f.proposed)
	}
	found := false
	for _, d := range rep.Decisions {
		found = found || (d.Tenant == "a" && d.Skip == SkipActionsDisabled)
	}
	if !found {
		t.Error("the skip of tenant a is not shown")
	}
	// A tenant that never set the switch is off: the default of the fake is off too.
	f2 := &schedFakes{}
	s2 := newSched(f2)
	f2.enabled = map[string]bool{}
	f2.creds = f.creds
	s2.RunOnce(context.Background())
	if len(f2.proposed) != 0 {
		t.Fatal("proposed with no tenant having enabled actions")
	}
	// The kill switch overrides a tenant that enabled actions.
	f3 := &schedFakes{}
	s3 := newSched(f3)
	s3.Killed = func() bool { return true }
	f3.creds = f.creds
	rep3, _ := s3.RunOnce(context.Background())
	if len(f3.proposed) != 0 || len(rep3.Decisions) != 1 || rep3.Decisions[0].Skip != SkipKillSwitch {
		t.Fatalf("kill switch: %v %+v", f3.proposed, rep3.Decisions)
	}
}

func TestSchedulerFinalizesEvenWhenActionsAreOff(t *testing.T) {
	f := &schedFakes{}
	s := newSched(f)
	f.enabled["a"] = false
	f.creds = []Credential{cred("a", "x", ago(1, 0)), {Tenant: "a", Ref: "ext", Local: false}}
	s.RunOnce(context.Background())
	if len(f.finals) != 1 || f.finals[0] != "a/x" {
		t.Fatalf("finalize calls %v", f.finals)
	}
}

func TestSchedulerEveryProposalIsOneCredentialAndOneApproval(t *testing.T) {
	f := &schedFakes{}
	s := newSched(f)
	f.creds = []Credential{cred("a", "one", ago(500, 0)), cred("a", "two", ago(500, 0)), {Tenant: "a", Ref: "three", SecretChangedAt: ago(500, 0), Local: true, Approx: true}}
	s.RunOnce(context.Background())
	if len(f.proposed) != 3 {
		t.Fatalf("proposed %d", len(f.proposed))
	}
	seen := map[string]bool{}
	for _, p := range f.proposed {
		ref := strings.SplitN(strings.SplitN(p, "|", 2)[0], "/", 2)[1]
		if seen[ref] {
			t.Errorf("%s proposed twice", ref)
		}
		seen[ref] = true
		if strings.Contains(p, "three|") && !strings.Contains(p, "approximately") {
			t.Error("an estimated age is not marked as estimated in the rationale")
		}
	}
	f.failPropose = true
	f.open = map[string][]string{}
	rep, _ := s.RunOnce(context.Background())
	if skipOf(rep, "one") != SkipProposeFailed {
		t.Errorf("a queue failure shows %q", skipOf(rep, "one"))
	}
}

func TestSchedulerStaysWithinTheEngineAndCredversionsTypes(t *testing.T) {
	// The real Action and the real credversions policy satisfy the ports.
	var _ Planner = (*Action)(nil)
	var _ Policies = (*credversions.Store)(nil)
}
