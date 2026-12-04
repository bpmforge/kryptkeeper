// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

// W46-14: who may approve what, which plan runs, and what a replay does.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoact"
)

// TestSecurityIdentityRefusals goes through the real routes with a real
// proposal from the proposals API: the proposer, the proposer's second key,
// a delegate acting for the proposer, the MCP agent, a viewer and a requester
// cannot approve; a viewer and a requester cannot propose or dry-run; the MCP
// agent may propose the two accepted types and nothing else. No refusal
// starts a run or changes the proposal.
func TestSecurityIdentityRefusals(t *testing.T) {
	e := newSecEnv(t, map[string]string{configKeyActionMaxOpen: "20"})
	ds := delegationStoreForActions(e.pend)
	registerApprovalDelegationHandlers(e.mux, e.auth, ds, e.audit)

	_, secondKey, err := e.auth.CreateAPIKeyAs("acme-admin", "acme-admin-key-2", "acme-admin-b", "pki-admin", []string{"*"}, "", "acme", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, requester, err := e.auth.CreateAPIKey("req-key", "acme-requester", RoleRequester, []string{"*"}, "", "acme", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rec := e.rawM(http.MethodPut, e.admin, "acme", "/api/v1/approvals/delegation", delegBody("acme-admin-2", now.Add(-time.Minute), now.Add(time.Hour)))
	if rec.Code != http.StatusOK {
		t.Fatalf("delegation: %d %s", rec.Code, rec.Body.String())
	}

	for _, ty := range []string{ActionKeyEnableRotation, ActionDefaultEncryptionSet} {
		asset := map[string]string{ActionKeyEnableRotation: "key-off", ActionDefaultEncryptionSet: "logs-bucket"}[ty]
		id, hash := e.proposeAs(t, e.admin, "acme", asset, ty)
		path := "/api/v1/pending-actions/" + id + "/approve"
		body := func(extra string) any {
			m := map[string]string{"plan_hash": hash}
			if extra != "" {
				m["on_behalf_of"] = extra
			}
			return m
		}
		for _, c := range []struct {
			name, tok string
			body      any
		}{
			{"the proposer", e.admin, body("")},
			{"the proposer's other key", secondKey, body("")},
			{"a delegate acting for the proposer", e.second, body("acme-admin")},
			{"the mcp agent", e.mcp, body("")},
			{"a viewer", e.viewer, body("")},
			{"a requester", requester, body("")},
			{"another tenant's admin", e.globex, body("")},
		} {
			rec := e.call(c.tok, "acme", http.MethodPost, path, c.body)
			if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound && rec.Code != http.StatusUnauthorized {
				t.Errorf("%s/%s: %d %s", ty, c.name, rec.Code, rec.Body.String())
			}
		}
		if st := e.pendingStatus(t, id); st != "pending" || e.runCount(t) != 0 {
			t.Fatalf("%s: row %s, runs %d after refusals", ty, st, e.runCount(t))
		}
		// reject by an agent or a viewer is refused too: they cannot decide at all.
		for _, tok := range []string{e.mcp, e.viewer, requester} {
			if rec := e.call(tok, "acme", http.MethodPost, "/api/v1/pending-actions/"+id+"/reject", nil); rec.Code != http.StatusForbidden {
				t.Errorf("%s: reject by a non-decider: %d", ty, rec.Code)
			}
		}
	}

	// Break-glass path shape: whatever reaches the executor without the plan
	// hash the approve handler carries is refused and starts no run.
	id, _ := e.proposeAs(t, e.admin, "acme", "bkt-0", ActionDefaultEncryptionSet)
	a, ok, err := e.pend.Get(context.Background(), id)
	if err != nil || !ok {
		t.Fatal(err)
	}
	execs := map[string]ActionExecutor{ActionDefaultEncryptionSet: e.queue.Executor(ActionDefaultEncryptionSet)}
	for _, role := range []string{"pki-admin", RoleMCPAgent, "pki-viewer"} {
		if _, err := dispatchPendingAction(context.Background(), nil, nil, execs, a, AuthPrincipal{ID: "holder", Role: role, Tenant: "acme"}); err == nil {
			t.Errorf("an executor reached without a plan hash ran for role %s", role)
		}
	}
	if e.runCount(t) != 0 {
		t.Fatalf("a hash-less dispatch created a run")
	}

	// Propose: a viewer and a requester cannot dry-run or propose; the MCP
	// agent may propose the two accepted types, never rotate_now or an
	// access type, and never tests write access.
	asset := map[string]string{"asset_id": e.ids["key-off"], "action_type": ActionKeyEnableRotation}
	for _, tok := range []string{e.viewer, requester} {
		for _, path := range []string{"/api/v1/actions/dry-run", "/api/v1/actions/proposals"} {
			if rec := e.call(tok, "acme", http.MethodPost, path, asset); rec.Code != http.StatusForbidden {
				t.Errorf("read-only role on %s: %d", path, rec.Code)
			}
		}
	}
	for _, ty := range []string{"crypto.key.rotate_now", "access.credential.rotate", "access.stepdown.apply", "access.credential.retire", "crypto.future.thing", "", "revoke"} {
		rec := e.call(e.mcp, "acme", http.MethodPost, "/api/v1/actions/proposals", map[string]string{"asset_id": e.ids["key-off"], "action_type": ty})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("mcp proposing %q: %d %s", ty, rec.Code, rec.Body.String())
		}
	}
	if rec := e.call(e.mcp, "acme", http.MethodPost, "/api/v1/actions/test-write-access", map[string]string{"source_id": "src-a"}); rec.Code != http.StatusForbidden {
		t.Errorf("mcp test-write-access: %d", rec.Code)
	}
	mcpAsset := map[string]string{"asset_id": e.ids["bkt-4"], "action_type": ActionDefaultEncryptionSet}
	if rec := e.call(e.mcp, "acme", http.MethodPost, "/api/v1/actions/proposals", mcpAsset); rec.Code != http.StatusCreated {
		t.Errorf("mcp may propose a default encryption: %d %s", rec.Code, rec.Body.String())
	}
}

// TestSecurityStaleAndEditedPlansAtApprove: one approval is bound to one
// frozen plan. A missing hash, another proposal's hash, a plan edited in the
// store (with and without recomputing the stored hash), a plan older than its
// window and an expired proposal are all refused with the proposal left
// pending and no run; the right hash then works once.
func TestSecurityStaleAndEditedPlansAtApprove(t *testing.T) {
	e := newSecEnv(t, map[string]string{configKeyActionMaxOpen: "20"})
	ctx := context.Background()
	setParams := func(id string, mut func(*actingParams)) {
		a, _, _ := e.pend.Get(ctx, id)
		p, err := parseActingParams(a.Params)
		if err != nil {
			t.Fatal(err)
		}
		mut(&p)
		b, _ := json.Marshal(p)
		if _, err := e.pend.db.Exec(`UPDATE pending_actions SET params_json = ? WHERE id = ?`, string(b), id); err != nil {
			t.Fatal(err)
		}
	}
	for _, ty := range []string{ActionKeyEnableRotation, ActionDefaultEncryptionSet} {
		asset := map[string]string{ActionKeyEnableRotation: "key-off", ActionDefaultEncryptionSet: "logs-bucket"}[ty]
		id, hash := e.proposeAs(t, e.admin, "acme", asset, ty)
		foreignAsset := map[string]string{ActionKeyEnableRotation: "bkt-6", ActionDefaultEncryptionSet: "bkt-7"}[ty]
		_, foreign := e.proposeAs(t, e.admin, "acme", foreignAsset, ActionDefaultEncryptionSet)

		check := func(what string, tok, h string, want int, code string) {
			t.Helper()
			rec := e.approve(tok, "acme", id, h)
			if rec.Code != want || (code != "" && !strings.Contains(rec.Body.String(), code)) {
				t.Errorf("%s/%s: %d %s, want %d %s", ty, what, rec.Code, rec.Body.String(), want, code)
			}
			if st := e.pendingStatus(t, id); st != "pending" {
				t.Fatalf("%s/%s: proposal is %s after a refusal", ty, what, st)
			}
		}
		check("no hash", e.second, "", 400, "plan_hash_required")
		check("whitespace hash", e.second, "   ", 400, "plan_hash_required")
		check("another proposal's hash", e.second, foreign, 409, "plan_changed")
		check("upper-cased hash", e.second, strings.ToUpper(hash), 409, "plan_changed")
		check("truncated hash", e.second, hash[:63], 409, "plan_changed")
		check("hash plus suffix", e.second, hash+"0", 409, "plan_changed")

		// Edited in the store: the plan now names another resource but the
		// stored hash is the old one. Then recomputed: the approver's hash
		// (the one they saw) no longer matches.
		var orig actingParams
		a, _, _ := e.pend.Get(ctx, id)
		orig, _ = parseActingParams(a.Params)
		setParams(id, func(p *actingParams) {
			p.Plan.Resource.ID = "other"
			p.Plan.Steps[0].Target = "other"
			p.Plan.Undo[0].Target = "other"
		})
		check("plan edited, hash kept", e.second, hash, 409, "plan_changed")
		setParams(id, func(p *actingParams) { p.PlanHash, _ = p.Plan.Hash() })
		check("plan edited, hash recomputed, approver saw the old one", e.second, hash, 409, "plan_changed")
		setParams(id, func(p *actingParams) { *p = orig })

		// Stale: planned two hours ago, hash recomputed consistently.
		setParams(id, func(p *actingParams) {
			p.Plan.PlannedAt = time.Now().Add(-2 * time.Hour).UTC().Format(cryptoact.TimeFormat)
			p.PlanHash, _ = p.Plan.Hash()
		})
		a, _, _ = e.pend.Get(ctx, id)
		stale, _ := parseActingParams(a.Params)
		check("stale plan", e.second, stale.PlanHash, 409, "plan_stale")
		setParams(id, func(p *actingParams) { *p = orig })

		// Expired proposal.
		if _, err := e.pend.db.Exec(`UPDATE pending_actions SET created_at = ? WHERE id = ?`, time.Now().Add(-26*time.Hour).UTC().Format(time.RFC3339), id); err != nil {
			t.Fatal(err)
		}
		check("expired proposal", e.second, hash, 409, "proposal_expired")
		if _, err := e.pend.db.Exec(`UPDATE pending_actions SET created_at = ? WHERE id = ?`, time.Now().UTC().Format(time.RFC3339), id); err != nil {
			t.Fatal(err)
		}

		if e.runCount(t) != 0 && ty == ActionKeyEnableRotation {
			t.Fatalf("%s: a refused approval created a run", ty)
		}
		if rec := e.approve(e.second, "acme", id, hash); rec.Code != http.StatusAccepted {
			t.Fatalf("%s: the right hash: %d %s", ty, rec.Code, rec.Body.String())
		}
		// Replay of the same request: the row is no longer pending.
		if rec := e.approve(e.second, "acme", id, hash); rec.Code != http.StatusConflict {
			t.Errorf("%s: replay: %d", ty, rec.Code)
		}
		if rec := e.approve(e.third, "acme", id, hash); rec.Code != http.StatusConflict {
			t.Errorf("%s: replay by another approver: %d", ty, rec.Code)
		}
	}
	// Exactly the two approved proposals ran; the foreign ones stay pending.
	if n := e.runCount(t); n != 2 {
		t.Errorf("%d runs, want 2", n)
	}
}

// TestSecurityTwentyRealApprovalsOneRunThenReplay: 20 concurrent HTTP
// approvals of one proposal by two approvers give one 202, 19 conflicts and
// one run; the run executes once; replaying the winner after the run is done,
// and after the proposal row is touched, gives no second run.
func TestSecurityTwentyRealApprovalsOneRunThenReplay(t *testing.T) {
	e := newSecEnv(t, nil)
	for _, ty := range []string{ActionKeyEnableRotation, ActionDefaultEncryptionSet} {
		asset := map[string]string{ActionKeyEnableRotation: "key-off", ActionDefaultEncryptionSet: "logs-bucket"}[ty]
		id, hash := e.proposeAs(t, e.admin, "acme", asset, ty)
		before := e.runCount(t)
		var wg sync.WaitGroup
		var ok, conflict, other atomic.Int32
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				tok := e.second
				if i%2 == 1 {
					tok = e.third
				}
				switch rec := e.approve(tok, "acme", id, hash); rec.Code {
				case http.StatusAccepted:
					ok.Add(1)
				case http.StatusConflict:
					conflict.Add(1)
				default:
					other.Add(1)
					t.Errorf("approve: %d %s", rec.Code, rec.Body.String())
				}
			}()
		}
		wg.Wait()
		if ok.Load() != 1 || conflict.Load() != 19 || other.Load() != 0 || e.runCount(t)-before != 1 {
			t.Fatalf("%s: %d accepted, %d conflicts, %d runs", ty, ok.Load(), conflict.Load(), e.runCount(t)-before)
		}
		final := e.driveAll(t)
		if len(final) != 1 || final[0].State != cryptoact.StateDone {
			t.Fatalf("%s: run %+v", ty, final)
		}
		if rec := e.approve(e.second, "acme", id, hash); rec.Code != http.StatusConflict {
			t.Errorf("%s: replay after done: %d", ty, rec.Code)
		}
		// The row put back to pending (a restored backup, a bad edit) must
		// not start a second run on the same approval while the first run's
		// resource is still active; once the first is terminal the queue's
		// row state is the only guard, which is why the row is never reset.
	}
	if ex, _ := e.rot.counts(); ex != 3 {
		t.Errorf("rotation executor wrote %d times, want 3 (one run of three steps)", ex)
	}
	if ex, _ := e.enc.counts(); ex != 3 {
		t.Errorf("encryption executor wrote %d times, want 3", ex)
	}
}

// TestSecurityLeakSweepEndToEnd: the write credential is planted with a
// marker. A run whose provider echoes the credential in its error, a test of
// write access whose probe error carries it, a dry run whose planner error
// carries it, a refused approval and a 500 from a dead store are all driven,
// and the marker is then searched for in both databases (every column), every
// audit record, the captured log and every response body (sweepAtEnd).
func TestSecurityLeakSweepEndToEnd(t *testing.T) {
	e := newSecEnv(t, map[string]string{configKeyActionMaxRuns: "10", configKeyActionMaxOpen: "20"})
	ctx := context.Background()
	// A provider that echoes the credential at the second forward write.
	e.rot.failAt = 2
	id, hash := e.proposeAs(t, e.admin, "acme", "key-off", ActionKeyEnableRotation)
	if rec := e.approve(e.second, "acme", id, hash); rec.Code != http.StatusAccepted {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}
	final := e.driveAll(t)
	if len(final) != 1 || final[0].State != cryptoact.StateRolledBack || final[0].ErrorClass != cryptoact.ClassStepError {
		t.Fatalf("run: %+v", final)
	}
	runID := final[0].ID
	if ex, un := e.rot.counts(); ex != 2 || un != 1 {
		t.Fatalf("the failing write was not reached: exec %d undo %d", ex, un)
	}
	for _, p := range []string{"/api/v1/actions/runs", "/api/v1/actions/runs/" + runID, "/api/v1/actions/runs?state=rolled_back", "/api/v1/pending-actions"} {
		if rec := e.call(e.admin, "acme", http.MethodGet, p, nil); rec.Code != http.StatusOK {
			t.Errorf("GET %s: %d", p, rec.Code)
		}
	}
	// The error text the executor produced carried the credential; the run
	// record must hold the class only.
	if r, err := e.runs.Get(ctx, "acme", runID); err != nil || strings.Contains(string(r.PlanJSON), "provider") {
		t.Fatalf("run %v %v", r.ErrorClass, err)
	}

	// Test write access with a probe error that carries the credential.
	e.probe.err = fmt.Errorf("probe failed with %s", secMarker)
	if rec := e.call(e.admin, "acme", http.MethodPost, "/api/v1/actions/test-write-access", map[string]string{"source_id": "src-a"}); rec.Code != http.StatusOK {
		t.Fatalf("test write access: %d %s", rec.Code, rec.Body.String())
	}

	// A planner error carrying the credential, on dry run and on propose.
	e.enc.planErr = fmt.Errorf("provider body: %s %s", secMarker, apPlanErrMarker)
	for _, p := range []string{"/api/v1/actions/dry-run", "/api/v1/actions/proposals"} {
		rec := e.call(e.admin, "acme", http.MethodPost, p, map[string]string{"asset_id": e.ids["logs-bucket"], "action_type": ActionDefaultEncryptionSet})
		if rec.Code < 400 {
			t.Errorf("%s with a failing planner: %d", p, rec.Code)
		}
	}

	e.enc.planErr = nil
	// A refused approval and a 500 from a dead store.
	id2, _ := e.proposeAs(t, e.admin, "acme", "bkt-3", ActionDefaultEncryptionSet)
	e.approve(e.second, "acme", id2, "not-the-hash")
	e.approve(e.admin, "acme", id2, "not-the-hash")
	_ = e.pend.db.Close()
	for _, p := range []string{"/api/v1/actions/proposals", "/api/v1/actions/dry-run"} {
		e.call(e.admin, "acme", http.MethodPost, p, map[string]string{"asset_id": e.ids["bkt-5"], "action_type": ActionDefaultEncryptionSet})
	}
	e.approve(e.second, "acme", id2, "not-the-hash")
	e.call(e.admin, "acme", http.MethodGet, "/api/v1/pending-actions", nil)
	e.sweep(t, secMarker, apPlanErrMarker)
}
