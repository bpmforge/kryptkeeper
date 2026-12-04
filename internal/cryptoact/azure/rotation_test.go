// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoact"
)

const keyID = "https://lab.vault.azure.net/keys/payments"

var t0 = time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

// fakeVault is a recorded-response stand-in for the service: one key, one policy.
type fakeVault struct {
	policy  RotationPolicy
	created time.Time
	puts    int
	// failures to inject
	getErr, putErr error
	putApplies     bool // the PUT changes state and still reports putErr
	dropExpiry     bool // the service accepts the PUT but ignores the expiry
}

func (v *fakeVault) CurrentRotationPolicy(context.Context, string) (RotationPolicy, error) {
	return v.policy, v.getErr
}
func (v *fakeVault) ReplaceRotationPolicy(_ context.Context, _ string, p RotationPolicy) error {
	v.puts++
	if v.putErr != nil && !v.putApplies {
		return v.putErr
	}
	if v.dropExpiry {
		p.ExpiryTime = v.policy.ExpiryTime
	}
	v.policy = p
	return v.putErr
}
func (v *fakeVault) IsWriteClient() {}
func (v *fakeVault) RotationPolicyOf(context.Context, string) (RotationPolicy, error) {
	return v.policy, v.getErr
}
func (v *fakeVault) KeyCreatedAt(context.Context, string) (time.Time, error) {
	return v.created, nil
}

func newAction(v *fakeVault, factoryErr error) *EnableRotation {
	return &EnableRotation{
		newClient: func(context.Context, string, string) (WriteClient, func(), error) {
			if factoryErr != nil {
				return nil, nil, factoryErr
			}
			return v, func() {}, nil
		},
		newReader: func(context.Context, string, string) (Reader, error) { return v, nil },
		opts:      Options{Now: func() time.Time { return t0 }},
	}
}

func freshVault() *fakeVault {
	return &fakeVault{created: t0.Add(-10 * 24 * time.Hour), policy: RotationPolicy{ExpiryTime: "P2Y",
		Actions: []LifetimeAction{{Type: "Notify", TimeBeforeExpiry: "P30D"}}}}
}

var req = cryptoact.PlanRequest{Tenant: "t1", SourceID: "src", ResourceID: keyID}

func plan(t *testing.T, a *EnableRotation) cryptoact.Plan {
	t.Helper()
	p, err := a.Plan(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	return p
}

func step(p cryptoact.Plan, undo bool) cryptoact.StepInput {
	s := p.Steps[0]
	if undo {
		s = p.Undo[0]
	}
	return cryptoact.StepInput{Tenant: "t1", RunID: "r1", Plan: p, Step: s}
}

func TestRegisterClassAndPreview(t *testing.T) {
	reg := cryptoact.NewRegistry()
	if err := Register(reg, nil, nil, Options{}); err != nil {
		t.Fatal(err)
	}
	a, _ := reg.Get(TypeEnableRotation)
	if a.Class() != cryptoact.ClassA || !a.(*EnableRotation).Preview() {
		t.Fatal("want class A, preview")
	}
	if got := reg.Types(); len(got) != 1 || strings.Contains(got[0], "rotate_now") {
		t.Fatalf("types %v", got)
	}
}

func TestPlanSuccessRecordsPriorState(t *testing.T) {
	v := freshVault()
	p := plan(t, newAction(v, nil))
	if p.Before[stRotateAfter] != "" || p.Before[stNotifyBefore] != "P30D" || p.Before[stExpiry] != "P2Y" {
		t.Fatalf("before %v", p.Before)
	}
	if p.After[stRotateAfter] != "P90D" || p.After[stNotifyBefore] != "P30D" {
		t.Fatalf("after %v", p.After)
	}
	if p.Undo[0].Params[stRotateAfter] != "" || v.puts != 0 {
		t.Fatal("undo must carry the prior state and plan must not write")
	}
	h1, _ := p.Hash()
	h2, _ := plan(t, newAction(freshVault(), nil)).Hash()
	if h1 != h2 {
		t.Fatal("plan hash not deterministic")
	}
}

func TestPlanRefusals(t *testing.T) {
	cases := map[string]struct {
		mut  func(*fakeVault, *Options)
		want error
	}{
		"rotate time already due": {func(v *fakeVault, o *Options) { v.created = t0.Add(-100 * 24 * time.Hour) }, ErrRotateDue},
		"already set": {func(v *fakeVault, o *Options) {
			v.policy.Actions = append(v.policy.Actions, LifetimeAction{Type: "Rotate", TimeAfterCreate: "P3M"})
		}, ErrNoChange},
		"too short":           {func(v *fakeVault, o *Options) { o.RotateAfter = "P3D" }, ErrBadDuration},
		"not a duration":      {func(v *fakeVault, o *Options) { o.RotateAfter = "soon" }, ErrBadDuration},
		"too close to expiry": {func(v *fakeVault, o *Options) { o.RotateAfter = "P2Y" }, ErrBadDuration},
		"unknown action": {func(v *fakeVault, o *Options) {
			v.policy.Actions = append(v.policy.Actions, LifetimeAction{Type: "Purge"})
		}, ErrUnsupportedPolicy},
		"access denied": {func(v *fakeVault, o *Options) { v.getErr = ErrAccessDenied }, ErrAccessDenied},
	}
	for name, c := range cases {
		v := freshVault()
		a := newAction(v, nil)
		c.mut(v, &a.opts)
		if _, err := a.Plan(context.Background(), req); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v want %v", name, err, c.want)
		}
	}
}

func TestExecuteVerifySuccess(t *testing.T) {
	v := freshVault()
	a := newAction(v, nil)
	p := plan(t, a)
	if err := a.Execute(context.Background(), step(p, false)); err != nil {
		t.Fatal(err)
	}
	if v.puts != 1 {
		t.Fatalf("puts %d", v.puts)
	}
	// A repeated step (crash resume) does not write again.
	if err := a.Execute(context.Background(), step(p, false)); err != nil || v.puts != 1 {
		t.Fatalf("repeat: %v puts %d", err, v.puts)
	}
	res, err := a.Verify(context.Background(), p)
	if err != nil || !res.OK {
		t.Fatalf("verify %+v %v", res, err)
	}
}

func TestExecuteAccessDeniedChangesNothing(t *testing.T) {
	v := freshVault()
	v.putErr = ErrAccessDenied
	a := newAction(v, nil)
	p := plan(t, a)
	if err := a.Execute(context.Background(), step(p, false)); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("got %v", err)
	}
	if st, _ := stateOf(v.policy); st[stRotateAfter] != "" {
		t.Fatal("state changed")
	}
}

func TestExecutePreconditionMismatch(t *testing.T) {
	v := freshVault()
	a := newAction(v, nil)
	p := plan(t, a)
	v.policy.ExpiryTime = "P3Y" // someone else changed the policy after the plan
	err := a.Execute(context.Background(), step(p, false))
	if !errors.Is(err, cryptoact.ErrPrecondition) || v.puts != 0 {
		t.Fatalf("err %v puts %d", err, v.puts)
	}
}

func TestExecuteThrottled(t *testing.T) {
	v := freshVault()
	v.putErr = ErrThrottled
	a := newAction(v, nil)
	p := plan(t, a)
	if err := a.Execute(context.Background(), step(p, false)); !errors.Is(err, ErrThrottled) {
		t.Fatalf("got %v", err)
	}
}

func TestRevokedCredential(t *testing.T) {
	v := freshVault()
	a := newAction(v, ErrCredentialRevoked)
	a.newReader = func(context.Context, string, string) (Reader, error) { return v, nil }
	p := plan(t, newAction(v, nil))
	if err := a.Execute(context.Background(), step(p, false)); !errors.Is(err, ErrCredentialRevoked) || v.puts != 0 {
		t.Fatalf("exec %v puts %d", err, v.puts)
	}
	if err := a.Undo(context.Background(), step(p, true)); !errors.Is(err, ErrCredentialRevoked) {
		t.Fatalf("undo %v", err)
	}
}

// The PUT is applied by the service and the reply is lost: Undo must see the
// applied state and restore the prior one.
func TestPartialFailureThenUndo(t *testing.T) {
	v := freshVault()
	before := v.policy
	v.putErr, v.putApplies = errors.New("connection reset"), true
	a := newAction(v, nil)
	p := plan(t, a)
	if err := a.Execute(context.Background(), step(p, false)); err == nil {
		t.Fatal("want failure")
	}
	v.putErr, v.putApplies = nil, false
	if err := a.Undo(context.Background(), step(p, true)); err != nil {
		t.Fatal(err)
	}
	got, _ := stateOf(v.policy)
	want, _ := stateOf(before)
	if !statesEqual(got, want) || len(v.policy.Actions) != 1 {
		t.Fatalf("not restored: %+v", v.policy)
	}
	// Undo of a step that never applied is a no-op.
	puts := v.puts
	if err := a.Undo(context.Background(), step(p, true)); err != nil || v.puts != puts {
		t.Fatalf("second undo %v", err)
	}
}

func TestVerifyMismatchThenUndo(t *testing.T) {
	v := freshVault()
	a := newAction(v, nil)
	p := plan(t, a)
	v.dropExpiry = true
	// Make the service ignore expiry by changing what the plan expects.
	p.After[stExpiry] = "P5Y"
	if err := a.Execute(context.Background(), step(p, false)); err != nil {
		// precondition uses Expect from the step, which still says P2Y
		t.Fatal(err)
	}
	res, err := a.Verify(context.Background(), p)
	if err != nil || res.OK || len(res.Mismatches) != 1 || res.Mismatches[0] != stExpiry {
		t.Fatalf("verify %+v %v", res, err)
	}
	if err := a.Undo(context.Background(), step(p, true)); err != nil {
		t.Fatal(err)
	}
	if st, _ := stateOf(v.policy); st[stRotateAfter] != "" || st[stNotifyBefore] != "P30D" {
		t.Fatalf("not restored %v", st)
	}
}

func TestUndoPreconditionMismatch(t *testing.T) {
	v := freshVault()
	a := newAction(v, nil)
	p := plan(t, a)
	_ = a.Execute(context.Background(), step(p, false))
	v.policy.ExpiryTime = "P4Y" // third party edit after our change
	if err := a.Undo(context.Background(), step(p, true)); !errors.Is(err, cryptoact.ErrPrecondition) {
		t.Fatalf("got %v", err)
	}
}

// --- HTTP client against recorded responses ---

func httpPair(t *testing.T, h http.HandlerFunc, token string) (*Writer, *ReadClient, string) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	ts := func(context.Context) (string, error) { return token, nil }
	w, r := NewWriter(srv.Client(), ts), NewReadClient(srv.Client(), ts)
	for _, b := range []*httpBase{&w.httpBase, &r.httpBase} {
		b.allowHTTP, b.allowHost = true, func(string) bool { return true }
	}
	return w, r, srv.URL + "/keys/payments"
}

func TestHTTPClientRecorded(t *testing.T) {
	var gotBody string
	w, r, id := httpPair(t, func(rw http.ResponseWriter, rq *http.Request) {
		if rq.URL.Query().Get("api-version") != APIVersion || rq.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("bad request %s %v", rq.URL, rq.Header)
		}
		switch {
		case rq.Method == "GET" && strings.HasSuffix(rq.URL.Path, "/rotationpolicy"):
			io.WriteString(rw, `{"lifetimeActions":[{"trigger":{"timeAfterCreate":"P90D"},"action":{"type":"Rotate"}}],"attributes":{"expiryTime":"P2Y","updated":1}}`)
		case rq.Method == "GET":
			io.WriteString(rw, `{"attributes":{"created":1764756000}}`)
		case rq.Method == "PUT":
			b, _ := io.ReadAll(rq.Body)
			gotBody = string(b)
			io.WriteString(rw, `{}`)
		}
	}, "tok")
	ctx := context.Background()
	p, err := r.RotationPolicyOf(ctx, id)
	if err != nil || p.ExpiryTime != "P2Y" || len(p.Actions) != 1 || p.Actions[0].TimeAfterCreate != "P90D" {
		t.Fatalf("%+v %v", p, err)
	}
	if c, err := r.KeyCreatedAt(ctx, id); err != nil || c.Unix() != 1764756000 {
		t.Fatalf("%v %v", c, err)
	}
	if err := w.ReplaceRotationPolicy(ctx, id, p); err != nil {
		t.Fatal(err)
	}
	var back policyWire
	if json.Unmarshal([]byte(gotBody), &back) != nil || back.Attributes.ExpiryTime != "P2Y" || back.LifetimeActions[0].Action.Type != "Rotate" {
		t.Fatalf("body %s", gotBody)
	}
}

func TestHTTPClientErrorMapping(t *testing.T) {
	for code, want := range map[int]error{401: ErrCredentialRevoked, 403: ErrAccessDenied, 429: ErrThrottled, 500: ErrProvider} {
		w, _, id := httpPair(t, func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(code) }, "tok")
		if err := w.ReplaceRotationPolicy(context.Background(), id, RotationPolicy{}); !errors.Is(err, want) {
			t.Errorf("%d: got %v want %v", code, err, want)
		}
	}
	_, r, id := httpPair(t, func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(404) }, "tok")
	if _, err := r.KeyCreatedAt(context.Background(), id); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if p, err := r.RotationPolicyOf(context.Background(), id); err != nil || len(p.Actions) != 0 {
		t.Fatalf("404 on policy means none: %+v %v", p, err)
	}
}

func TestTokenOnlyGoesToVaultHosts(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	w := NewWriter(srv.Client(), func(context.Context) (string, error) { return "tok", nil })
	for _, id := range []string{srv.URL + "/keys/k", "https://evil.example.com/keys/k", "https://lab.vault.azure.net/keys", "https://lab.vault.azure.net/secrets/k", "https://lab.vault.azure.net/keys/k?x=1"} {
		if _, err := w.CurrentRotationPolicy(context.Background(), id); !errors.Is(err, ErrBadKeyID) {
			t.Errorf("%s: %v", id, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("token sent to a non-vault host")
	}
}

// A planted marker in the credential and in a provider error body must not
// reach an error string, a plan or a verify result.
func TestPlantedMarkerNeverLeaks(t *testing.T) {
	const marker = "PLANTED-MARKER-9f3a"
	w, r, id := httpPair(t, func(rw http.ResponseWriter, rq *http.Request) {
		rw.WriteHeader(403)
		io.WriteString(rw, `{"error":{"message":"`+marker+` `+rq.Header.Get("Authorization")+`"}}`)
	}, marker)
	ctx := context.Background()
	var all []string
	_, e1 := r.RotationPolicyOf(ctx, id)
	e2 := w.ReplaceRotationPolicy(ctx, id, RotationPolicy{})
	_, e3 := r.KeyCreatedAt(ctx, id)
	for _, e := range []error{e1, e2, e3} {
		if e == nil {
			t.Fatal("want error")
		}
		all = append(all, e.Error())
	}
	v := freshVault()
	p := plan(t, newAction(v, nil))
	pj, _ := p.Marshal()
	a := &EnableRotation{newClient: func(context.Context, string, string) (WriteClient, func(), error) { return w, func() {}, nil },
		newReader: func(context.Context, string, string) (Reader, error) { return r, nil }}
	_, ve := a.Verify(ctx, p)
	xe := a.Execute(ctx, step(p, false))
	pj2 := string(pj)
	all = append(all, ve.Error(), xe.Error(), pj2)
	for _, s := range all {
		if strings.Contains(s, marker) {
			t.Fatalf("marker leaked: %s", s)
		}
	}
}
