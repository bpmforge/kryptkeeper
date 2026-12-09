// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoact"
)

const (
	roleIDMarker   = "KKLEAKMARKER-role-id"
	oldSecretIDVal = "KKLEAKMARKER-old-secret-id-0001"
)

// fakeVault is the AppRole part of Vault or OpenBao: login, secret id create,
// list, accessor lookup and destroy, secret id lookup.
type fakeVault struct {
	mu         sync.Mutex
	srv        *httptest.Server
	secrets    map[string]string            // secret id -> accessor
	meta       map[string]map[string]string // accessor -> metadata
	tokens     map[string]bool
	seq        int
	requests   []string // method and path, no bodies
	bodies     []string
	failLogin  map[string]bool // secret ids refused at login
	failCreate bool
	// failDestroy answers 500 to a destroy and keeps the accessor.
	failDestroy bool
}

func newFakeVault(t *testing.T) *fakeVault {
	v := &fakeVault{secrets: map[string]string{}, meta: map[string]map[string]string{}, tokens: map[string]bool{}, failLogin: map[string]bool{}}
	v.srv = httptest.NewServer(http.HandlerFunc(v.handle))
	t.Cleanup(v.srv.Close)
	return v
}

func (v *fakeVault) addSecret(secretID string, meta map[string]string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.seq++
	acc := fmt.Sprintf("acc-%03d", v.seq)
	v.secrets[secretID] = acc
	v.meta[acc] = meta
	return acc
}

func (v *fakeVault) alive(acc string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	_, ok := v.meta[acc]
	return ok
}

func (v *fakeVault) canLogin(secretID string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	_, ok := v.secrets[secretID]
	return ok && !v.failLogin[secretID]
}

func (v *fakeVault) count() int { v.mu.Lock(); defer v.mu.Unlock(); return len(v.meta) }

func (v *fakeVault) handle(w http.ResponseWriter, r *http.Request) {
	v.mu.Lock()
	defer v.mu.Unlock()
	var body map[string]any
	raw := make([]byte, 0)
	if r.Body != nil {
		buf := new(strings.Builder)
		b := make([]byte, 4096)
		for {
			n, err := r.Body.Read(b)
			buf.Write(b[:n])
			if err != nil {
				break
			}
		}
		raw = []byte(buf.String())
		_ = json.Unmarshal(raw, &body)
	}
	v.requests = append(v.requests, r.Method+" "+r.URL.Path)
	v.bodies = append(v.bodies, string(raw))
	reply := func(code int, data map[string]any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(data)
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1/auth/approle")
	switch {
	case path == "/login":
		sid, _ := body["secret_id"].(string)
		if _, ok := v.secrets[sid]; !ok || v.failLogin[sid] || body["role_id"] != roleIDMarker {
			reply(400, map[string]any{"errors": []string{"invalid role or secret ID"}})
			return
		}
		v.seq++
		tok := fmt.Sprintf("tok-%d", v.seq)
		v.tokens[tok] = true
		reply(200, map[string]any{"auth": map[string]any{"client_token": tok}})
		return
	}
	if !v.tokens[r.Header.Get("X-Vault-Token")] {
		reply(403, map[string]any{"errors": []string{"permission denied"}})
		return
	}
	switch {
	case path == "/role/web/secret-id" && r.Method == http.MethodPost:
		if v.failCreate {
			reply(500, map[string]any{"errors": []string{"boom"}})
			return
		}
		v.seq++
		sid := fmt.Sprintf("sid-%04d-generated", v.seq)
		acc := fmt.Sprintf("acc-%03d", v.seq)
		meta := map[string]string{}
		if ms, _ := body["metadata"].(string); ms != "" {
			_ = json.Unmarshal([]byte(ms), &meta)
		}
		v.secrets[sid], v.meta[acc] = acc, meta
		reply(200, map[string]any{"data": map[string]any{"secret_id": sid, "secret_id_accessor": acc}})
	case path == "/role/web/secret-id" && r.Method == http.MethodGet:
		keys := []string{}
		for a := range v.meta {
			keys = append(keys, a)
		}
		reply(200, map[string]any{"data": map[string]any{"keys": keys}})
	case path == "/role/web/secret-id-accessor/lookup":
		acc, _ := body["secret_id_accessor"].(string)
		m, ok := v.meta[acc]
		if !ok {
			reply(400, map[string]any{"errors": []string{"failed to find accessor entry"}})
			return
		}
		reply(200, map[string]any{"data": map[string]any{"metadata": m}})
	case path == "/role/web/secret-id-accessor/destroy":
		acc, _ := body["secret_id_accessor"].(string)
		if v.failDestroy {
			reply(500, map[string]any{"errors": []string{"boom"}})
			return
		}
		if _, ok := v.meta[acc]; !ok {
			// OpenBao and Vault answer 500, not 404, for an accessor that is gone.
			reply(500, map[string]any{"errors": []string{"failed to find accessor entry"}})
			return
		}
		delete(v.meta, acc)
		for s, a := range v.secrets {
			if a == acc {
				delete(v.secrets, s)
			}
		}
		w.WriteHeader(204)
	case path == "/role/web/secret-id/lookup":
		sid, _ := body["secret_id"].(string)
		acc, ok := v.secrets[sid]
		if !ok {
			w.WriteHeader(204) // a secret id that is gone: success, empty body
			return
		}
		reply(200, map[string]any{"data": map[string]any{"secret_id_accessor": acc}})
	default:
		reply(404, map[string]any{"errors": []string{"unsupported path"}})
	}
}

type approleFixture struct {
	h      *harness
	vault  *fakeVault
	oldAcc string
}

func newAppRoleFixture(t *testing.T) *approleFixture {
	t.Helper()
	h := newHarness(t)
	v := newFakeVault(t)
	oldAcc := v.addSecret(oldSecretIDVal, nil)
	h.addCredential(map[string]any{
		"base_url": v.srv.URL, "role_name": "web", "role_id": roleIDMarker, "secret_id": oldSecretIDVal, "mount": "approle", "keystore_password": keystoreMarker,
	})
	h.targets.m[h.ref] = Target{Tenant: testTenant, Ref: h.ref}
	h.rot.HTTP = func(string) *http.Client { return http.DefaultClient }
	return &approleFixture{h: h, vault: v, oldAcc: oldAcc}
}

func (fx *approleFixture) invariant(t *testing.T, where string) {
	t.Helper()
	if !fx.vault.canLogin(fx.h.currentPayload().str("secret_id")) {
		t.Fatalf("%s: the stored current secret id does not log in", where)
	}
}

func TestAppRoleRotationHappyPath(t *testing.T) {
	fx := newAppRoleFixture(t)
	sc := &scenario{h: fx.h}
	run, f, plan := sc.drive(t)
	if run.State != cryptoact.StateDone {
		t.Fatalf("state %s (%s) errors %v", run.State, run.ErrorClass, f.errs)
	}
	cur := fx.h.currentPayload()
	newSID := cur.str("secret_id")
	if newSID == oldSecretIDVal || !fx.vault.canLogin(newSID) {
		t.Fatal("the new secret id is not stored or does not log in")
	}
	if cur.str("keystore_password") != keystoreMarker || cur.str("role_id") != roleIDMarker {
		t.Error("other payload fields were not carried over")
	}
	// The old accessor is kept for the undo until the grace period is over.
	if !fx.vault.alive(fx.oldAcc) || !fx.vault.canLogin(oldSecretIDVal) {
		t.Fatal("the old secret id was destroyed inside the grace period")
	}
	if got := fx.h.versionStatuses(); len(got) != 2 {
		t.Errorf("versions %v", got)
	}
	if done, err := fx.h.rot.Finalize(context.Background(), testTenant, fx.h.ref); done || err != nil {
		t.Fatalf("finalize inside grace: %v %v", done, err)
	}
	fx.h.clk.add(25 * time.Hour)
	if done, err := fx.h.rot.Finalize(context.Background(), testTenant, fx.h.ref); !done || err != nil {
		t.Fatalf("finalize after grace: %v %v", done, err)
	}
	if fx.vault.alive(fx.oldAcc) || fx.vault.canLogin(oldSecretIDVal) {
		t.Error("the old accessor was not destroyed after the grace period")
	}
	if !fx.vault.canLogin(newSID) {
		t.Error("finalize broke the new secret id")
	}
	if got := fx.h.versionStatuses(); len(got) != 1 {
		t.Errorf("versions after finalize %v", got)
	}
	pj, _ := plan.Marshal()
	leakScan(t, "plan", string(pj), oldSecretIDVal, newSID, roleIDMarker, keystoreMarker)
	leakScan(t, "database", fx.h.dump(), oldSecretIDVal, newSID, roleIDMarker, keystoreMarker)
	// The vault sees only the paths of the policy.
	allowed := []string{"login", "/secret-id", "/secret-id-accessor/destroy", "/secret-id/lookup", "/secret-id-accessor/lookup"}
	for _, r := range fx.vault.requests {
		ok := false
		for _, a := range allowed {
			ok = ok || strings.Contains(r, a)
		}
		if !ok {
			t.Errorf("unexpected vault call %q", r)
		}
	}
}

// The old secret id can be gone before the grace period ends (its TTL, an
// operator, or a hub that stopped between the destroy and the purge). Finalize
// must still drop the previous version, or the next rotation is refused.
func TestAppRoleFinalizeWhenTheOldSecretIDIsAlreadyGone(t *testing.T) {
	for name, stored := range map[string]bool{"accessor stored": true, "accessor looked up": false} {
		t.Run(name, func(t *testing.T) {
			fx := newAppRoleFixture(t)
			run, _, _ := (&scenario{h: fx.h}).drive(t)
			if run.State != cryptoact.StateDone {
				t.Fatal(run.State)
			}
			if stored {
				// The payload of an old version that already names its accessor.
				st, err := fx.h.rot.state(context.Background(), testTenant, fx.h.ref)
				if err != nil {
					t.Fatal(err)
				}
				j := &job{r: fx.h.rot, tenant: testTenant, ref: fx.h.ref}
				cur, err := fx.h.rot.open(st.cur)
				if err != nil {
					t.Fatal(err)
				}
				api, tok, c, err := j.session(context.Background(), cur)
				if err != nil {
					t.Fatal(err)
				}
				if err := j.destroyAccessor(context.Background(), api, tok, c, fx.oldAcc); err != nil {
					t.Fatal(err)
				}
				if err := j.destroyAccessor(context.Background(), api, tok, c, fx.oldAcc); err != nil {
					t.Fatalf("destroying a destroyed accessor: %v", err)
				}
			} else {
				fx.vault.mu.Lock()
				delete(fx.vault.secrets, oldSecretIDVal)
				delete(fx.vault.meta, fx.oldAcc)
				fx.vault.mu.Unlock()
			}
			fx.h.clk.add(25 * time.Hour)
			if done, err := fx.h.rot.Finalize(context.Background(), testTenant, fx.h.ref); !done || err != nil {
				t.Fatalf("finalize: %v %v", done, err)
			}
			if got := fx.h.versionStatuses(); len(got) != 1 {
				t.Errorf("versions %v", got)
			}
		})
	}
}

// A destroy that fails while the accessor still exists stays an error.
func TestAppRoleDestroyFailureOnALiveAccessorIsReported(t *testing.T) {
	fx := newAppRoleFixture(t)
	run, _, _ := (&scenario{h: fx.h}).drive(t)
	if run.State != cryptoact.StateDone {
		t.Fatal(run.State)
	}
	fx.vault.mu.Lock()
	fx.vault.failDestroy = true
	fx.vault.mu.Unlock()
	fx.h.clk.add(25 * time.Hour)
	done, err := fx.h.rot.Finalize(context.Background(), testTenant, fx.h.ref)
	if done || !errors.Is(err, ErrVaultCall) {
		t.Fatalf("finalize: %v %v", done, err)
	}
	if got := fx.h.versionStatuses(); len(got) != 2 {
		t.Errorf("the previous version must be kept, got %v", got)
	}
}

func TestAppRoleUndoKeepsTheOldAccessorUntilGraceEnds(t *testing.T) {
	fx := newAppRoleFixture(t)
	sc := &scenario{h: fx.h}
	run, _, plan := sc.drive(t)
	if run.State != cryptoact.StateDone {
		t.Fatal(run.State)
	}
	newSID := fx.h.currentPayload().str("secret_id")
	if err := fx.h.rot.UndoSwitch(context.Background(), plan, testTenant); err != nil {
		t.Fatalf("undo: %v", err)
	}
	if fx.h.currentPayload().str("secret_id") != oldSecretIDVal || !fx.vault.canLogin(oldSecretIDVal) {
		t.Fatal("the old secret id must be current and working after the undo")
	}
	if fx.vault.canLogin(newSID) {
		t.Fatal("the new secret id was left alive after the undo")
	}
	if fx.vault.count() != 1 {
		t.Fatalf("%d accessors left, want only the old one", fx.vault.count())
	}
	// After the grace period an undo has nothing to go back to.
	fx2 := newAppRoleFixture(t)
	run2, _, plan2 := (&scenario{h: fx2.h}).drive(t)
	if run2.State != cryptoact.StateDone {
		t.Fatal(run2.State)
	}
	fx2.h.clk.add(25 * time.Hour)
	if done, _ := fx2.h.rot.Finalize(context.Background(), testTenant, fx2.h.ref); !done {
		t.Fatal("finalize")
	}
	if err := fx2.h.rot.UndoSwitch(context.Background(), plan2, testTenant); err == nil {
		t.Fatal("an undo after the grace period must refuse")
	}
}

func TestAppRoleRotationSurvivesAKillAtEveryStep(t *testing.T) {
	runMatrix(t, func(t *testing.T) *scenario {
		fx := newAppRoleFixture(t)
		return &scenario{h: fx.h, invariant: fx.invariant, final: func(t *testing.T, st cryptoact.State, _ *faultAction) {
			if fx.h.currentPayload().str("secret_id") == oldSecretIDVal {
				t.Fatal("a finished rotation stores the old secret id")
			}
			fx.invariant(t, "end")
			if !fx.vault.alive(fx.oldAcc) {
				t.Fatal("the old accessor must live until the grace period ends")
			}
			if fx.vault.count() != 2 {
				t.Fatalf("%d accessors, want 2 (old and new)", fx.vault.count())
			}
		}}
	}, cryptoact.StateDone)
}

func rollbackAppRole(t *testing.T) *scenario {
	fx := newAppRoleFixture(t)
	var newSID string
	sc := &scenario{h: fx.h, invariant: fx.invariant}
	sc.hook = func(f *faultAction) {
		f.beforeVerify = func() {
			newSID = fx.h.currentPayload().str("secret_id")
			fx.vault.mu.Lock()
			fx.vault.failLogin[newSID] = true
			fx.vault.mu.Unlock()
		}
		f.afterVerify = func() {
			fx.vault.mu.Lock()
			delete(fx.vault.failLogin, newSID)
			fx.vault.mu.Unlock()
		}
	}
	sc.final = func(t *testing.T, st cryptoact.State, _ *faultAction) {
		if fx.h.currentPayload().str("secret_id") != oldSecretIDVal || !fx.vault.canLogin(oldSecretIDVal) {
			t.Fatal("the old secret id must be stored and working after a rollback")
		}
		if fx.vault.count() != 1 || !fx.vault.alive(fx.oldAcc) {
			t.Fatalf("%d accessors after the rollback, want only the old one", fx.vault.count())
		}
		if got := fx.h.versionStatuses(); len(got) != 1 {
			t.Fatalf("versions %v", got)
		}
	}
	return sc
}

func TestAppRoleFailedVerifyKeepsTheOldSecretID(t *testing.T) {
	runMatrix(t, rollbackAppRole, cryptoact.StateRolledBack)
}

// The hub dies between creating the secret id and storing it: the undo of the
// next run, or any undo, destroys the orphan by its metadata.
func TestAppRoleOrphanSecretIDIsClearedByMetadata(t *testing.T) {
	fx := newAppRoleFixture(t)
	orphan := fx.vault.addSecret("orphan-secret-id-value", map[string]string{metaKey: markerFor(testTenant, fx.h.ref)})
	foreign := fx.vault.addSecret("someone-elses-secret-id", map[string]string{"owner": "app-team"})
	plan := fx.h.plan()
	j, err := fx.h.rot.newJob(context.Background(), testTenant, fx.h.ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.revokeNewSecretIDs(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fx.vault.alive(orphan) {
		t.Error("the orphan secret id of this rotation was not destroyed")
	}
	if !fx.vault.alive(foreign) || !fx.vault.alive(fx.oldAcc) {
		t.Error("a secret id this rotation did not create was destroyed")
	}
	_ = plan
}

func TestAppRoleVaultFailureStagesNothing(t *testing.T) {
	fx := newAppRoleFixture(t)
	fx.vault.failCreate = true
	run, f, _ := (&scenario{h: fx.h}).drive(t)
	if run.State != cryptoact.StateRolledBack {
		t.Fatalf("state %s errors %v", run.State, f.errs)
	}
	if got := fx.h.versionStatuses(); len(got) > 1 {
		t.Fatalf("versions %v", got)
	}
	for _, e := range f.errs {
		leakScan(t, "error", e, oldSecretIDVal, roleIDMarker, fx.vault.srv.URL)
	}
}

func TestAppRolePayloadMustNameAVaultAndRole(t *testing.T) {
	for name, edit := range map[string]func(p map[string]any){
		"no address":      func(p map[string]any) { delete(p, "base_url") },
		"role with slash": func(p map[string]any) { p["role_name"] = "web/../../x" },
		"mount with dots": func(p map[string]any) { p["mount"] = "../sys" },
		"no role":         func(p map[string]any) { delete(p, "role_name") },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			v := newFakeVault(t)
			v.addSecret(oldSecretIDVal, nil)
			p := map[string]any{"base_url": v.srv.URL, "role_name": "web", "role_id": roleIDMarker, "secret_id": oldSecretIDVal}
			edit(p)
			h.addCredential(p)
			h.targets.m[h.ref] = Target{Tenant: testTenant, Ref: h.ref}
			h.rot.HTTP = func(string) *http.Client { return http.DefaultClient }
			if _, err := NewAction(h.rot).Plan(context.Background(), cryptoact.PlanRequest{Tenant: testTenant, SourceID: h.ref, ResourceID: h.ref}); err == nil {
				t.Fatal("planned a rotation of a payload that does not name a vault and a role")
			}
		})
	}
}

func TestKindOf(t *testing.T) {
	for want, p := range map[Kind]string{
		KindSSHKey:   `{"private_key_pem":"x","user":"u"}`,
		KindPassword: `{"user":"u","password":"p"}`,
		KindAppRole:  `{"role_id":"r","secret_id":"s"}`,
	} {
		var pl Payload
		_ = json.Unmarshal([]byte(p), &pl)
		if got, err := KindOf(pl); err != nil || got != want {
			t.Errorf("%s: %v %v", p, got, err)
		}
	}
	var pl Payload
	_ = json.Unmarshal([]byte(`{"token":"t"}`), &pl)
	if _, err := KindOf(pl); err == nil {
		t.Error("a bare token is not rotatable")
	}
}
