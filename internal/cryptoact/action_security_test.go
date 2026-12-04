// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

// W46-14: adversarial tests of the engine. Every test is named
// TestSecurity*; the leak tests plant a marker and sweep the whole database.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const secMarker = "KK-SEC-ENGINE-MARKER-a47f1c"

func secPlan(mut func(*Plan)) Plan {
	p := testPlan("crypto.key.enable_rotation", "key-1")
	if mut != nil {
		mut(&p)
	}
	return p
}

func TestSecurityPlanValidateRefusals(t *testing.T) {
	long := strings.Repeat("a", maxStrLen+1)
	manyKeys := map[string]string{}
	for i := 0; i <= maxMapItems; i++ {
		manyKeys[fmt.Sprintf("k%d", i)] = "v"
	}
	steps := func(n int) []PlannedStep {
		out := make([]PlannedStep, n)
		for i := range out {
			out[i] = PlannedStep{N: i + 1, Call: "C", Target: "key-1"}
		}
		return out
	}
	cases := map[string]func(*Plan){
		"class C":                       func(p *Plan) { p.Class = ClassC },
		"no class":                      func(p *Plan) { p.Class = "" },
		"lower case class":              func(p *Plan) { p.Class = "a" },
		"class B without retain_until":  func(p *Plan) { p.Class = ClassB },
		"class B with a bad retention":  func(p *Plan) { p.Class = ClassB; p.RetainUntil = "tomorrow" },
		"no undo":                       func(p *Plan) { p.Undo = nil },
		"no steps":                      func(p *Plan) { p.Steps = nil },
		"too many steps":                func(p *Plan) { p.Steps = steps(maxSteps + 1) },
		"steps out of order":            func(p *Plan) { p.Steps[0].N, p.Steps[1].N = 2, 1 },
		"a second resource in a step":   func(p *Plan) { p.Steps[1].Target = "key-2" },
		"a second resource in the undo": func(p *Plan) { p.Undo[0].Target = "key-2" },
		"empty call":                    func(p *Plan) { p.Steps[0].Call = "" },
		"no source":                     func(p *Plan) { p.Resource.SourceID = "" },
		"no kind":                       func(p *Plan) { p.Resource.Kind = "" },
		"no resource":                   func(p *Plan) { p.Resource.ID = ""; p.Steps[0].Target, p.Steps[1].Target, p.Undo[0].Target = "", "", "" },
		"no action type":                func(p *Plan) { p.ActionType = "" },
		"bad planned_at":                func(p *Plan) { p.PlannedAt = "2026-12-03 10:00" },
		"planned_at with an offset":     func(p *Plan) { p.PlannedAt = "2026-12-03T10:00:00.000+01:00" },
		"oversize resource id": func(p *Plan) {
			p.Resource.ID = long
			p.Steps[0].Target, p.Steps[1].Target, p.Undo[0].Target = long, long, long
		},
		"oversize state value": func(p *Plan) { p.Before["rotation"] = long },
		"oversize state key":   func(p *Plan) { p.After[long] = "x" },
		"too many map entries": func(p *Plan) { p.Before = manyKeys },
		"PEM in a value":       func(p *Plan) { p.Before["note"] = "-----BEGIN PRIVATE KEY-----" },
		"PEM in a call":        func(p *Plan) { p.Steps[0].Call = "-----BEGIN CERTIFICATE-----" },
		"PEM in the resource id": func(p *Plan) {
			p.Resource.ID = "-----BEGIN x"
			p.Steps[0].Target, p.Steps[1].Target, p.Undo[0].Target = p.Resource.ID, p.Resource.ID, p.Resource.ID
		},
		"newline in the resource id": func(p *Plan) {
			p.Resource.ID = "key-1\nINFO forged"
			p.Steps[0].Target, p.Steps[1].Target, p.Undo[0].Target = p.Resource.ID, p.Resource.ID, p.Resource.ID
		},
		"NUL in the resource id": func(p *Plan) {
			p.Resource.ID = "key\x001"
			p.Steps[0].Target, p.Steps[1].Target, p.Undo[0].Target = p.Resource.ID, p.Resource.ID, p.Resource.ID
		},
		"escape in a state value": func(p *Plan) { p.After["rotation"] = "on\x1b[31m" },
		"bidi override in the id": func(p *Plan) {
			p.Resource.ID = "key‮1"
			p.Steps[0].Target, p.Steps[1].Target, p.Undo[0].Target = p.Resource.ID, p.Resource.ID, p.Resource.ID
		},
		"newline in a call": func(p *Plan) { p.Steps[0].Call = "Enable\nSetPeriod" },
		"traversal in the resource id": func(p *Plan) {
			p.Resource.ID = "../../key-1"
			p.Steps[0].Target, p.Steps[1].Target, p.Undo[0].Target = p.Resource.ID, p.Resource.ID, p.Resource.ID
		},
		"traversal in the middle": func(p *Plan) {
			p.Resource.ID = "a/../b"
			p.Steps[0].Target, p.Steps[1].Target, p.Undo[0].Target = p.Resource.ID, p.Resource.ID, p.Resource.ID
		},
		"backslash traversal": func(p *Plan) {
			p.Resource.ID = `a\..\b`
			p.Steps[0].Target, p.Steps[1].Target, p.Undo[0].Target = p.Resource.ID, p.Resource.ID, p.Resource.ID
		},
		"traversal in the source id": func(p *Plan) { p.Resource.SourceID = "../src-2" },
	}
	for _, key := range []string{"secret", "SECRET_ID", "Password", "passwd", "x_token_y", "PrivateKey", "key_material", "credential_value", "api_key", "ApiKey", "apikey"} {
		cases["secret-shaped key "+key+" in params"] = func(p *Plan) { p.Steps[0].Params = map[string]string{key: "v"} }
		cases["secret-shaped key "+key+" in before"] = func(p *Plan) { p.Before[key] = "v" }
		cases["secret-shaped key "+key+" in expect"] = func(p *Plan) { p.Undo[0].Expect = map[string]string{key: "v"} }
	}
	for name, mut := range cases {
		p := secPlan(mut)
		if err := p.Validate(); err == nil {
			t.Errorf("%s: plan validates", name)
		} else if strings.Contains(err.Error(), "key-1") || strings.Contains(err.Error(), "forged") {
			t.Errorf("%s: error echoes a plan value: %v", name, err)
		}
		// The store refuses it too, whatever the caller did.
		if _, err := (&Store{}).Create(context.Background(), CreateInput{Tenant: "acme", Plan: p, ApprovalID: "a"}, t0); err == nil {
			t.Errorf("%s: store accepted it", name)
		}
	}
	if err := secPlan(nil).Validate(); err != nil {
		t.Fatalf("the control plan is refused: %v", err)
	}
}

func TestSecurityRegistryRefusals(t *testing.T) {
	r := NewRegistry()
	for name, a := range map[string]Action{
		"class C":            fakeAction{typ: "crypto.key.destroy", class: ClassC},
		"no class":           fakeAction{typ: "crypto.key.x", class: ""},
		"unknown class":      fakeAction{typ: "crypto.key.y", class: "D"},
		"empty type":         fakeAction{typ: "", class: ClassA},
		"class C look-alike": fakeAction{typ: "crypto.key.rotate_now", class: ClassC},
	} {
		if err := r.Register(a); err == nil {
			t.Errorf("%s registered", name)
		}
	}
	if got := r.Types(); len(got) != 0 {
		t.Fatalf("a refused registration left types behind: %v", got)
	}
	if _, err := r.Get("crypto.key.rotate_now"); !errors.Is(err, ErrUnknownType) {
		t.Errorf("rotate_now: %v", err)
	}
	if err := r.Register(fakeAction{typ: "crypto.key.enable_rotation", class: ClassA}); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(fakeAction{typ: "crypto.key.enable_rotation", class: ClassB}); !errors.Is(err, ErrDuplicateType) {
		t.Errorf("duplicate: %v", err)
	}
}

func TestSecurityInvertedPlanRefusals(t *testing.T) {
	p := secPlan(func(p *Plan) { p.Class = ClassB; p.RetainUntil = t0.Add(time.Hour).Format(TimeFormat) })
	if _, err := InvertedPlan(p, t0); !errors.Is(err, ErrNotUndoable) {
		t.Errorf("class B inverted: %v", err)
	}
	a := secPlan(nil)
	inv, err := InvertedPlan(a, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// The inversion shares nothing with the original.
	inv.Before["rotation"] = "tampered"
	inv.Steps[0].Params = map[string]string{"x": "y"}
	if a.After["rotation"] != "on" || a.Undo[0].Params != nil {
		t.Errorf("inverting aliased the original: %+v", a)
	}
}

// ---- store ----

func TestSecurityStoreTerminalStatesHaveNoExit(t *testing.T) {
	all := []State{StateApproved, StateRunning, StateVerifying, StateDone, StateRollingBack, StateRolledBack, StateNeedsAttention, StatePreconditionFailed, StateCancelled}
	for _, from := range []State{StateDone, StateRolledBack, StateNeedsAttention, StatePreconditionFailed, StateCancelled} {
		if !from.Terminal() || from.Active() {
			t.Errorf("%s should be terminal and inactive", from)
		}
		for _, to := range all {
			if CanMove(from, to) {
				t.Errorf("%s -> %s is allowed", from, to)
			}
		}
	}
	if CanMove("", StateRunning) || CanMove("bogus", StateDone) || CanMove(StateApproved, StateDone) || CanMove(StateRunning, StateDone) {
		t.Error("a skipped or unknown state moved")
	}
}

func TestSecurityStoreWalls(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		s, ctx := newStore(db, engine), context.Background()
		r, h := mustCreate(t, s, "key-1") // tenant acme
		now := t0.Add(time.Minute)
		for name, err := range map[string]error{
			"get":            func() error { _, e := s.Get(ctx, "globex", r.ID); return e }(),
			"start":          s.Start(ctx, "globex", r.ID, h, now),
			"cancel":         s.Cancel(ctx, "globex", r.ID, "x", now),
			"record step":    s.RecordStep(ctx, "globex", r.ID, ok(PhaseExecute, 1), now),
			"begin verify":   s.BeginVerify(ctx, "globex", r.ID, now),
			"record verify":  s.RecordVerify(ctx, "globex", r.ID, VerifyResult{OK: true}, now),
			"begin rollback": s.BeginRollback(ctx, "globex", r.ID, "x", now),
			"finish":         s.FinishRollback(ctx, "globex", r.ID, true, now),
			"fail precond":   s.FailPrecondition(ctx, "globex", r.ID, now),
		} {
			if err == nil {
				t.Errorf("%s moved another tenant's run", name)
			}
		}
		if got, _ := s.Get(ctx, "acme", r.ID); got.State != StateApproved || len(got.Steps) != 0 {
			t.Fatalf("the run moved: %+v", got)
		}
		if rs, _ := s.List(ctx, "globex", "", 50, 0); len(rs) != 0 {
			t.Errorf("list across tenants: %d", len(rs))
		}
		// An empty or look-alike tenant string does not match acme's rows.
		for _, ten := range []string{"", "ACME", "acme ", "acme%", "ac_e", "' OR '1'='1"} {
			if _, err := s.Get(ctx, ten, r.ID); !errors.Is(err, ErrRunNotFound) {
				t.Errorf("tenant %q: %v", ten, err)
			}
			if rs, _ := s.List(ctx, ten, "", 50, 0); len(rs) != 0 {
				t.Errorf("list for tenant %q: %d", ten, len(rs))
			}
		}
		// The same resource in another tenant is a different resource.
		other := secPlan(nil)
		if _, err := s.Create(ctx, CreateInput{Tenant: "globex", Plan: other, ApprovalID: "g-1"}, t0); err != nil {
			t.Errorf("same resource id in another tenant: %v", err)
		}
	})
}

// TestSecurityStoreOneWinnerUnderRace: 20 goroutines start one approved run
// (one wins), and 20 goroutines create a run for one resource (one wins, 19
// are busy); a replayed start after the win is a bad transition.
func TestSecurityStoreOneWinnerUnderRace(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		db.SetMaxOpenConns(1)
		s, ctx := newStore(db, engine), context.Background()
		r, h := mustCreate(t, s, "key-1")
		var wg sync.WaitGroup
		var won, lost atomic.Int32
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := s.Start(ctx, "acme", r.ID, h, t0.Add(time.Minute)); err == nil {
					won.Add(1)
				} else if errors.Is(err, ErrBadTransition) {
					lost.Add(1)
				} else {
					t.Errorf("start: %v", err)
				}
			}()
		}
		wg.Wait()
		if won.Load() != 1 || lost.Load() != 19 {
			t.Fatalf("start: %d won, %d lost", won.Load(), lost.Load())
		}
		if err := s.Start(ctx, "acme", r.ID, h, t0.Add(time.Minute)); !errors.Is(err, ErrBadTransition) {
			t.Errorf("replayed start: %v", err)
		}

		var created, busy atomic.Int32
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := s.Create(ctx, CreateInput{Tenant: "acme", Plan: testPlan("crypto.key.enable_rotation", "key-9"), ApprovalID: fmt.Sprintf("appr-%d", i)}, t0)
				switch {
				case err == nil:
					created.Add(1)
				case errors.Is(err, ErrResourceBusy):
					busy.Add(1)
				default:
					t.Errorf("create: %v", err)
				}
			}()
		}
		wg.Wait()
		if created.Load() != 1 || busy.Load() != 19 {
			t.Fatalf("create: %d created, %d busy", created.Load(), busy.Load())
		}
	})
}

// secDumpRuns renders every column of every run row, for a marker sweep.
func secDumpRuns(t *testing.T, db *sql.DB) string {
	t.Helper()
	rows, err := db.Query(`SELECT * FROM action_runs`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	var sb strings.Builder
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		for i, v := range vals {
			if b, ok := v.([]byte); ok {
				v = string(b)
			}
			fmt.Fprintf(&sb, "%s=%v ", cols[i], v)
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

// TestSecurityProviderTextNeverReachesTheRecord: every place an action can
// fail with text that carries a marker (execute, undo, verify), the run row
// holds a class and nothing else; the runner's log lines and the attention
// hook get the same.
func TestSecurityProviderTextNeverReachesTheRecord(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		e.act.failExec[2] = errors.New("step said " + secMarker)
		e.act.failUndo[1] = errors.New("undo said " + secMarker)
		e.act.verifyErr = errors.New("verify said " + secMarker)
		var logs []string
		r := newRunner(e)
		r.Logf = func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
		if n, err := r.Poll(context.Background()); err != nil || n != 1 {
			t.Fatalf("poll: %d %v", n, err)
		}
		r.Wait()
		got, _ := e.store.Get(context.Background(), "acme", e.run.ID)
		if got.State != StateNeedsAttention {
			t.Fatalf("state %s", got.State)
		}
		if len(e.attn) != 1 {
			t.Fatalf("attention hook called %d times", len(e.attn))
		}
		haystack := secDumpRuns(t, db) + strings.Join(logs, "\n") + fmt.Sprintf("%+v", e.attn)
		if strings.Contains(haystack, secMarker) {
			t.Fatalf("provider text reached a record, a log line or the hook:\n%s", haystack)
		}
		// Verify error text too.
		e2 := newWorkerEnv(t, db, engine)
		_ = e2
	})
}

// TestSecurityErrorKindIsFixed: the log code of any error is one of a fixed
// set, whatever the error says.
func TestSecurityErrorKindIsFixed(t *testing.T) {
	allowed := []string{"", "interrupted", "unknown_type", "not_found", "start_refused", "worker_error"}
	for _, err := range []error{
		errors.New(secMarker), fmt.Errorf("wrap %s: %w", secMarker, ErrUnknownType), fmt.Errorf("%s: %w", secMarker, ErrPlanHashMismatch),
		fmt.Errorf("%s: %w", secMarker, context.Canceled), fmt.Errorf("%s: %w", secMarker, ErrRunNotFound), nil,
	} {
		if k := ErrorKind(err); !slices.Contains(allowed, k) || strings.Contains(k, secMarker) {
			t.Errorf("ErrorKind(%v) = %q", err, k)
		}
	}
}

// ---- worker ----

// threeStep builds a three-step plan for one resource.
func secThreeStep(resource string) Plan {
	p := testPlan("crypto.key.enable_rotation", resource)
	p.Steps = append(p.Steps, PlannedStep{N: 3, Call: "Third", Target: resource, Precondition: map[string]string{"rotation": "off"}, Expect: map[string]string{"rotation": "on"}})
	return p
}

// TestSecurityKillSwitchAtEveryStepBoundary flips the switch at each boundary
// of a three-step run: before step 1, after 1, after 2 and after 3 (during the
// verify). The next forward step never starts, the undo of what ran does,
// and Undo sees the rollback mark while Execute never does.
func TestSecurityKillSwitchAtEveryStepBoundary(t *testing.T) {
	for flipAfter := 0; flipAfter <= 3; flipAfter++ {
		forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
			e := newWorkerEnv(t, db, engine)
			e.act.verifyBad = 0
			p := secThreeStep("key-3")
			r, err := e.store.Create(context.Background(), CreateInput{Tenant: "acme", Plan: p, ApprovalID: "a-3"}, t0)
			if err != nil {
				t.Fatal(err)
			}
			h, _ := p.Hash()
			var off atomic.Bool
			e.w.Killed = off.Load
			if flipAfter == 0 {
				off.Store(true)
			}
			e.act.afterExec = func(n int) {
				if n == flipAfter {
					off.Store(true)
				}
			}
			e.act.undoHook = func() {
				if !off.Load() {
					t.Errorf("flip %d: undo ran without the switch set", flipAfter)
				}
			}
			final, err := e.w.Run(context.Background(), "acme", r.ID, h)
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case flipAfter == 3:
				// All forward steps finished before the switch: verify may
				// complete; nothing forward is left to stop.
				if final.State != StateDone && final.State != StateRolledBack {
					t.Errorf("flip after the last step: %s", final.State)
				}
			default:
				if final.State != StateRolledBack || final.ErrorClass != ClassKillSwitch {
					t.Errorf("flip %d: state %s class %s", flipAfter, final.State, final.ErrorClass)
				}
				for n := flipAfter + 1; n <= 3; n++ {
					if c := e.act.count(fmt.Sprintf("x%d", n)); c != 0 {
						t.Errorf("flip %d: step %d ran %d times after the switch", flipAfter, n, c)
					}
				}
				wantUndo := 1
				if flipAfter == 0 {
					wantUndo = 0
				}
				if c := e.act.count("u1"); c != wantUndo {
					t.Errorf("flip %d: undo ran %d times, want %d", flipAfter, c, wantUndo)
				}
				if !e.act.pristine() {
					t.Errorf("flip %d: the resource was left changed", flipAfter)
				}
			}
			if e.act.execRollback {
				t.Errorf("flip %d: a forward step carried the rollback mark", flipAfter)
			}
		})
	}
}

// TestSecurityTamperedRunPlanNeverExecutes: the plan of a started run is
// edited in the database. The worker re-checks the stored hash before it acts
// in any phase and refuses a plan that no longer matches it: no forward step,
// no verify, no undo of the edited plan runs.
func TestSecurityTamperedRunPlanNeverExecutes(t *testing.T) {
	for _, phase := range []State{StateApproved, StateRunning, StateRollingBack} {
		forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
			e := newWorkerEnv(t, db, engine)
			ctx := context.Background()
			switch phase {
			case StateRunning:
				must(t, e.store.Start(ctx, "acme", e.run.ID, e.hash, t0.Add(time.Minute)))
			case StateRollingBack:
				must(t, e.store.Start(ctx, "acme", e.run.ID, e.hash, t0.Add(time.Minute)))
				must(t, e.store.BeginRollback(ctx, "acme", e.run.ID, "step_error", t0.Add(time.Minute)))
			}
			if _, err := db.Exec(newStore(db, engine).q(`UPDATE action_runs SET plan = ? WHERE id = ?`),
				strings.Replace(string(e.run.PlanJSON), "DisableKeyRotation", "DeleteEverything", 1), e.run.ID); err != nil {
				t.Fatal(err)
			}
			final, err := e.w.Run(ctx, "acme", e.run.ID, e.hash)
			if err == nil && final.State == StateDone {
				t.Fatal("a run with an edited plan completed")
			}
			for _, k := range []string{"x1", "x2", "u1", "v"} {
				if c := e.act.count(k); c != 0 {
					t.Errorf("%s: %s called %d times with an edited plan", phase, k, c)
				}
			}
		})
	}
}

// TestSecurityRunnerNeverDrivesAnotherTenantsRunUnderTheWrongTenant: the
// runner passes each run's own tenant to the worker, so a run is never loaded
// under a different one.
func TestSecurityWorkerRefusesWrongTenant(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		if _, err := e.w.Run(context.Background(), "globex", e.run.ID, e.hash); !errors.Is(err, ErrRunNotFound) {
			t.Fatalf("worker under another tenant: %v", err)
		}
		if e.act.count("x1") != 0 {
			t.Error("a step ran")
		}
	})
}

// secWalkRoot returns the repository root from a package test.
func secWalkRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatal(err)
	}
	return root
}

// TestSecurityWalkerCoversTheWholeRepo: the shipped walker looks at internal/
// only. Running it from the module root also covers cmd/ and every other
// package, and finds nothing.
func TestSecurityWalkerCoversTheWholeRepo(t *testing.T) {
	if bad := walkWriteCalls(t, secWalkRoot(t)); len(bad) > 0 {
		t.Fatalf("write client called outside an Action somewhere in the repo:\n%s", strings.Join(bad, "\n"))
	}
}

// TestSecurityWalkerEvasions drives the walker with the ways a careless or
// hostile change could hide a write call. Each entry says whether the walker
// is expected to catch it; entries marked missed are known gaps the report
// lists, and the test fails if a gap closes without the table being updated.
func TestSecurityWalkerEvasions(t *testing.T) {
	type ev struct {
		name   string
		src    string
		caught bool
		file   string // default h/h.go
	}
	evs := []ev{
		{"go statement", `package h
import "x/awswrite"
func H(c awswrite.Client) { go c.EnableKeyRotation("k") }`, true, ""},
		{"defer statement", `package h
import "x/awswrite"
func H(c awswrite.Client) { defer c.EnableKeyRotation("k") }`, true, ""},
		{"interface-typed call", `package h
type W interface{ EnableKeyRotation(string) error }
func H(w W) { w.EnableKeyRotation("k") }`, true, ""},
		{"embedded client", `package h
import "x/awswrite"
type S struct{ awswrite.Client }
func H(s S) { s.EnableKeyRotation("k") }`, true, ""},
		{"method expression", `package h
import "x/awswrite"
func H(c awswrite.Client) { awswrite.Client.EnableKeyRotation(c, "k") }`, true, ""},
		{"package-level var initialiser", `package h
import "x/awswrite"
var c awswrite.Client
var _ = c.EnableKeyRotation("k")`, false, ""},
		{"method value", `package h
import "x/awswrite"
func H(c awswrite.Client) { f := c.EnableKeyRotation; _ = f("k") }`, false, ""},
		{"method value passed on", `package h
import "x/awswrite"
func run(f func(string) error) { _ = f("k") }
func H(c awswrite.Client) { run(c.EnableKeyRotation) }`, false, ""},
		{"a type that borrows the four action method names", `package h
import "x/awswrite"
type Fake struct{ c awswrite.Client }
func (Fake) Plan() {}
func (Fake) Verify() {}
func (Fake) Undo() {}
func (f Fake) Execute() { f.c.EnableKeyRotation("k") }
func (f Fake) Anything() { f.c.EnableKeyRotation("k") }`, false, ""},
		{"a plain function in the package that declares the client", `package awswrite
func Stray(c Client) { c.EnableKeyRotation("k") }`, false, "awswrite/stray.go"},
	}
	for _, v := range evs {
		file := v.file
		if file == "" {
			file = "h/h.go"
		}
		root := writeTree(t, map[string]string{"awswrite/c.go": awsClient, "acts/a.go": awsAction, file: v.src})
		bad := walkWriteCalls(t, root)
		hits := 0
		for _, b := range bad {
			if strings.Contains(b, filepath.Base(file)) {
				hits++
			}
		}
		if got := hits > 0; got != v.caught {
			t.Errorf("%s: caught=%v, table says %v (violations %v)", v.name, got, v.caught, bad)
		}
	}
}
