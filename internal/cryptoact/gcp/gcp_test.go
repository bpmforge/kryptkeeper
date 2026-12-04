// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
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

const (
	keyName  = "projects/p1/locations/us-central1/keyRings/ring/cryptoKeys/k1"
	keyName2 = "projects/p1/locations/us-central1/keyRings/ring/cryptoKeys/k2"
	bucket   = "lab-bucket"
)

var (
	t0  = time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	req = cryptoact.PlanRequest{Tenant: "t1", SourceID: "src", ResourceID: keyName}
)

func step(p cryptoact.Plan, undo bool) cryptoact.StepInput {
	s := p.Steps[0]
	if undo {
		s = p.Undo[0]
	}
	return cryptoact.StepInput{Tenant: "t1", RunID: "r1", Plan: p, Step: s}
}

// ---------- fake KMS ----------

type fakeKMS struct {
	key            CryptoKey
	patches        int
	getErr, patErr error
	patApplies     bool // the patch is applied and the reply is lost
	ignorePeriod   bool // the service accepts the patch and keeps the old period
	lastPeriod     string
}

func (f *fakeKMS) IsWriteClient() {}
func (f *fakeKMS) ReadKeyForWrite(context.Context, string) (CryptoKey, error) {
	return f.key, f.getErr
}
func (f *fakeKMS) CryptoKeyOf(context.Context, string) (CryptoKey, error) { return f.key, f.getErr }
func (f *fakeKMS) PatchKeyRotation(_ context.Context, _, period, next string) error {
	f.patches++
	f.lastPeriod = period
	if f.patErr != nil && !f.patApplies {
		return f.patErr
	}
	if !f.ignorePeriod {
		f.key.RotationPeriod, f.key.NextRotationTime = period, next
	}
	return f.patErr
}

func kmsAction(f *fakeKMS, factoryErr error) *EnableRotation {
	return &EnableRotation{
		newClient: func(context.Context, string, string) (KMSWriteClient, func(), error) {
			if factoryErr != nil {
				return nil, nil, factoryErr
			}
			return f, func() {}, nil
		},
		newReader: func(context.Context, string, string) (KMSReader, error) { return f, nil },
		opts:      RotationOptions{Now: func() time.Time { return t0 }},
	}
}

func freshKMS() *fakeKMS { return &fakeKMS{key: CryptoKey{Name: keyName, Purpose: purposeSym}} }

func kmsPlan(t *testing.T, a *EnableRotation) cryptoact.Plan {
	t.Helper()
	p, err := a.Plan(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRegisterBoth(t *testing.T) {
	reg := cryptoact.NewRegistry()
	if err := RegisterKMS(reg, nil, nil, RotationOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := RegisterBucket(reg, nil, nil, BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(reg.Types(), ",")
	if got != "crypto.default_encryption.set,crypto.key.enable_rotation" || strings.Contains(got, "rotate_now") {
		t.Fatal(got)
	}
	for _, ty := range reg.Types() {
		a, _ := reg.Get(ty)
		if a.Class() != cryptoact.ClassA {
			t.Fatal(ty)
		}
		if p, ok := a.(interface{ Preview() bool }); !ok || !p.Preview() {
			t.Fatalf("%s must be Preview", ty)
		}
	}
}

func TestKMSPlan(t *testing.T) {
	f := freshKMS()
	p := kmsPlan(t, kmsAction(f, nil))
	if p.Before[stPeriod] != "" || p.After[stPeriod] != "7776000s" || p.Steps[0].Params[stNext] == "" || f.patches != 0 {
		t.Fatalf("%+v", p)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		mut  func(*fakeKMS, *EnableRotation)
		want error
	}{
		"asymmetric key": {func(f *fakeKMS, _ *EnableRotation) { f.key.Purpose = "ASYMMETRIC_SIGN" }, ErrUnsupportedKey},
		"too short":      {func(_ *fakeKMS, a *EnableRotation) { a.opts.PeriodSeconds = 3600 }, ErrBadPeriod},
		"already set": {func(f *fakeKMS, _ *EnableRotation) {
			f.key.RotationPeriod, f.key.NextRotationTime = "7776000s", "2027-01-01T00:00:00Z"
		}, ErrNoChange},
		"denied": {func(f *fakeKMS, _ *EnableRotation) { f.getErr = ErrAccessDenied }, ErrAccessDenied},
	} {
		f := freshKMS()
		a := kmsAction(f, nil)
		c.mut(f, a)
		if _, err := a.Plan(context.Background(), req); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestKMSExecuteVerifySuccess(t *testing.T) {
	f := freshKMS()
	a := kmsAction(f, nil)
	p := kmsPlan(t, a)
	if err := a.Execute(context.Background(), step(p, false)); err != nil {
		t.Fatal(err)
	}
	if err := a.Execute(context.Background(), step(p, false)); err != nil || f.patches != 1 {
		t.Fatalf("repeat wrote again: %v %d", err, f.patches)
	}
	if res, err := a.Verify(context.Background(), p); err != nil || !res.OK {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestKMSFailures(t *testing.T) {
	ctx := context.Background()
	// access denied and throttle on the write; nothing changes
	for _, perr := range []error{ErrAccessDenied, ErrThrottled} {
		f := freshKMS()
		f.patErr = perr
		a := kmsAction(f, nil)
		p := kmsPlan(t, a)
		if err := a.Execute(ctx, step(p, false)); !errors.Is(err, perr) || f.key.RotationPeriod != "" {
			t.Fatalf("%v: %v", perr, err)
		}
	}
	// precondition mismatch
	f := freshKMS()
	a := kmsAction(f, nil)
	p := kmsPlan(t, a)
	f.key.RotationPeriod = "86400s"
	if err := a.Execute(ctx, step(p, false)); !errors.Is(err, cryptoact.ErrPrecondition) || f.patches != 0 {
		t.Fatalf("%v", err)
	}
	// revoked credential: refused before any call, undo too
	f = freshKMS()
	a = kmsAction(f, ErrCredentialRevoked)
	p = kmsPlan(t, kmsAction(f, nil))
	if err := a.Execute(ctx, step(p, false)); !errors.Is(err, ErrCredentialRevoked) {
		t.Fatal(err)
	}
	if err := a.Undo(ctx, step(p, true)); !errors.Is(err, ErrCredentialRevoked) || f.patches != 0 {
		t.Fatal(err)
	}
}

func TestKMSPartialFailureThenUndoClearsRotation(t *testing.T) {
	ctx := context.Background()
	f := freshKMS()
	f.patErr, f.patApplies = errors.New("reset"), true
	a := kmsAction(f, nil)
	p := kmsPlan(t, a)
	if a.Execute(ctx, step(p, false)) == nil || f.key.RotationPeriod == "" {
		t.Fatal("want applied-but-failed")
	}
	f.patErr, f.patApplies = nil, false
	if err := a.Undo(ctx, step(p, true)); err != nil {
		t.Fatal(err)
	}
	if f.key.RotationPeriod != "" || f.key.NextRotationTime != "" || f.lastPeriod != "" {
		t.Fatalf("not cleared: %+v", f.key)
	}
}

func TestKMSVerifyMismatchThenUndoRestoresPrior(t *testing.T) {
	ctx := context.Background()
	f := freshKMS()
	f.key.RotationPeriod, f.key.NextRotationTime = "2592000s", "2026-12-10T00:00:00Z"
	f.ignorePeriod = true
	a := kmsAction(f, nil)
	p := kmsPlan(t, a)
	if err := a.Execute(ctx, step(p, false)); err != nil {
		t.Fatal(err)
	}
	res, err := a.Verify(ctx, p)
	if err != nil || res.OK || len(res.Mismatches) == 0 || res.Mismatches[0] != stPeriod {
		t.Fatalf("%+v %v", res, err)
	}
	// The service did nothing, so undo sees the prior state and writes nothing.
	f.ignorePeriod = false
	puts := f.patches
	if err := a.Undo(ctx, step(p, true)); err != nil || f.patches != puts {
		t.Fatalf("%v", err)
	}
	// Now a real change that verify rejects (next time in the past), then undo.
	f.key.RotationPeriod = "7776000s"
	f.key.NextRotationTime = "2020-01-01T00:00:00Z"
	if res, _ := a.Verify(ctx, p); res.OK || res.Mismatches[0] != stNext {
		t.Fatalf("%+v", res)
	}
	if err := a.Undo(ctx, step(p, true)); err != nil {
		t.Fatal(err)
	}
	if f.key.RotationPeriod != "2592000s" || !futureTime(f.key.NextRotationTime, t0) {
		t.Fatalf("restored %+v", f.key)
	}
}

// ---------- limiter ----------

func TestLimiterThrottleOnExhaustion(t *testing.T) {
	now := t0
	var slept time.Duration
	l := NewLimiter(100, 5*time.Second)
	l.now = func() time.Time { return now }
	l.last = now
	l.sleep = func(_ context.Context, d time.Duration) error { slept += d; return nil }
	for i := 0; i < 100; i++ {
		if err := l.Wait(context.Background()); err != nil {
			t.Fatalf("token %d: %v", i, err)
		}
	}
	// The 101st token needs 0.6s: within budget, so it waits.
	if err := l.Wait(context.Background()); err != nil || slept < 500*time.Millisecond {
		t.Fatalf("%v slept %v", err, slept)
	}
	// Pile up debt until the wait exceeds the budget: ErrThrottled.
	var err error
	for i := 0; i < 20 && err == nil; i++ {
		err = l.Wait(context.Background())
	}
	if !errors.Is(err, ErrThrottled) {
		t.Fatalf("want ErrThrottled, got %v", err)
	}
	// Time passes and tokens come back.
	now = now.Add(time.Minute)
	if err := l.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestWriterThrottlesBeforeAnyRequest(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); io.WriteString(w, "{}") }))
	defer srv.Close()
	w := NewWriter(srv.Client(), func(context.Context) (string, error) { return "tok", nil }, srv.URL, srv.URL)
	w.limiters = NewLimiterSet(1, time.Millisecond) // one token, then exhausted
	ctx := context.Background()
	if err := w.PatchKeyRotation(ctx, keyName, "7776000s", "2027-03-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if err := w.PatchKeyRotation(ctx, keyName, "7776000s", "2027-03-01T00:00:00Z"); !errors.Is(err, ErrThrottled) || hits.Load() != 1 {
		t.Fatalf("%v hits %d", err, hits.Load())
	}
	// Another project and Region has its own bucket of tokens.
	other := "projects/p2/locations/europe-west1/keyRings/r/cryptoKeys/k"
	if err := w.PatchKeyRotation(ctx, other, "", ""); err != nil {
		t.Fatal(err)
	}
}

// ---------- fake bucket ----------

type fakeBucket struct {
	b                Bucket
	agentOK          bool
	patches          int
	getErr, patErr   error
	patApplies       bool
	ignorePatch      bool
	lastKey          string
	concurrentChange bool // bump the metageneration inside the patch (412)
}

func (f *fakeBucket) IsWriteClient() {}
func (f *fakeBucket) ReadBucketForWrite(context.Context, string) (Bucket, error) {
	return f.b, f.getErr
}
func (f *fakeBucket) BucketOf(context.Context, string) (Bucket, error) { return f.b, f.getErr }
func (f *fakeBucket) ServiceAgentMayUseKey(context.Context, string, string) (bool, error) {
	return f.agentOK, nil
}
func (f *fakeBucket) PatchBucketDefaultKey(_ context.Context, _, key string, ifMetagen int64) error {
	f.patches++
	f.lastKey = key
	if f.concurrentChange || ifMetagen != f.b.Metageneration {
		return ErrMetagenerationChanged
	}
	if f.patErr != nil && !f.patApplies {
		return f.patErr
	}
	if !f.ignorePatch {
		f.b.DefaultKmsKeyName = key
		f.b.Metageneration++
	}
	return f.patErr
}

func bucketAction(f *fakeBucket, factoryErr error) *DefaultEncryption {
	return &DefaultEncryption{
		newClient: func(context.Context, string, string) (BucketWriteClient, func(), error) {
			if factoryErr != nil {
				return nil, nil, factoryErr
			}
			return f, func() {}, nil
		},
		newReader: func(context.Context, string, string) (BucketReader, error) { return f, nil },
		opts: BucketOptions{Now: func() time.Time { return t0 },
			KeyFor: func(context.Context, cryptoact.PlanRequest) (string, error) { return keyName, nil }},
	}
}

func freshBucket() *fakeBucket {
	return &fakeBucket{agentOK: true, b: Bucket{Name: bucket, Location: "US-CENTRAL1", LocationType: "region", ProjectNumber: "123", Metageneration: 4, DefaultKmsKeyName: keyName2 + "/cryptoKeyVersions/3"}}
}

var breq = cryptoact.PlanRequest{Tenant: "t1", SourceID: "src", ResourceID: bucket}

func bucketPlan(t *testing.T, a *DefaultEncryption) cryptoact.Plan {
	t.Helper()
	p, err := a.Plan(context.Background(), breq)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBucketPlanRecordsPriorStateAndRefusals(t *testing.T) {
	f := freshBucket()
	p := bucketPlan(t, bucketAction(f, nil))
	if p.Before[stDefaultKey] != keyName2 || p.Before[stMetagen] != "4" || p.After[stDefaultKey] != keyName || p.Undo[0].Params[stDefaultKey] != keyName2 || f.patches != 0 {
		t.Fatalf("%+v", p)
	}
	for name, c := range map[string]struct {
		mut  func(*fakeBucket, *DefaultEncryption)
		want error
	}{
		"dual region":        {func(f *fakeBucket, _ *DefaultEncryption) { f.b.LocationType = "dual-region" }, ErrDualRegion},
		"key elsewhere":      {func(f *fakeBucket, _ *DefaultEncryption) { f.b.Location = "EUROPE-WEST1" }, ErrKeyLocation},
		"already this key":   {func(f *fakeBucket, _ *DefaultEncryption) { f.b.DefaultKmsKeyName = keyName }, ErrNoChange},
		"agent lacks role":   {func(f *fakeBucket, _ *DefaultEncryption) { f.agentOK = false }, ErrServiceAgentNoUse},
		"no key chosen":      {func(_ *fakeBucket, a *DefaultEncryption) { a.opts.KeyFor = nil }, ErrNoKey},
		"read access denied": {func(f *fakeBucket, _ *DefaultEncryption) { f.getErr = ErrAccessDenied }, ErrAccessDenied},
	} {
		f := freshBucket()
		a := bucketAction(f, nil)
		c.mut(f, a)
		if _, err := a.Plan(context.Background(), breq); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestBucketExecuteVerifyUndo(t *testing.T) {
	ctx := context.Background()
	f := freshBucket()
	a := bucketAction(f, nil)
	p := bucketPlan(t, a)
	if err := a.Execute(ctx, step(p, false)); err != nil {
		t.Fatal(err)
	}
	if err := a.Execute(ctx, step(p, false)); err != nil || f.patches != 1 {
		t.Fatalf("repeat: %v %d", err, f.patches)
	}
	if res, err := a.Verify(ctx, p); err != nil || !res.OK {
		t.Fatalf("%+v %v", res, err)
	}
	if err := a.Undo(ctx, step(p, true)); err != nil || f.b.DefaultKmsKeyName != keyName2 {
		t.Fatalf("%v %+v", err, f.b)
	}
}

func TestBucketUndoRemovesKeyWhenThereWasNone(t *testing.T) {
	ctx := context.Background()
	f := freshBucket()
	f.b.DefaultKmsKeyName = ""
	a := bucketAction(f, nil)
	p := bucketPlan(t, a)
	_ = a.Execute(ctx, step(p, false))
	if err := a.Undo(ctx, step(p, true)); err != nil || f.b.DefaultKmsKeyName != "" || f.lastKey != "" {
		t.Fatalf("%v %+v", err, f.b)
	}
}

func TestBucketFailures(t *testing.T) {
	ctx := context.Background()
	for _, perr := range []error{ErrAccessDenied, ErrThrottled} {
		f := freshBucket()
		f.patErr = perr
		a := bucketAction(f, nil)
		p := bucketPlan(t, a)
		if err := a.Execute(ctx, step(p, false)); !errors.Is(err, perr) || normKey(f.b.DefaultKmsKeyName) != keyName2 {
			t.Fatalf("%v %v", perr, err)
		}
	}
	// someone changed the bucket after the plan: key, then metageneration only
	f := freshBucket()
	a := bucketAction(f, nil)
	p := bucketPlan(t, a)
	f.b.Metageneration++
	if err := a.Execute(ctx, step(p, false)); !errors.Is(err, cryptoact.ErrPrecondition) || f.patches != 0 {
		t.Fatalf("%v", err)
	}
	f.b.DefaultKmsKeyName = keyName2 + "-other"
	if err := a.Execute(ctx, step(p, false)); !errors.Is(err, cryptoact.ErrPrecondition) {
		t.Fatalf("%v", err)
	}
	// 412 from the service between our read and write
	f = freshBucket()
	a = bucketAction(f, nil)
	p = bucketPlan(t, a)
	f.concurrentChange = true
	if err := a.Execute(ctx, step(p, false)); !errors.Is(err, cryptoact.ErrPrecondition) {
		t.Fatalf("%v", err)
	}
	// revoked
	f = freshBucket()
	rev := bucketAction(f, ErrCredentialRevoked)
	p = bucketPlan(t, bucketAction(f, nil))
	if err := rev.Execute(ctx, step(p, false)); !errors.Is(err, ErrCredentialRevoked) || f.patches != 0 {
		t.Fatal(err)
	}
}

func TestBucketPartialFailureAndVerifyMismatchThenUndo(t *testing.T) {
	ctx := context.Background()
	f := freshBucket()
	f.patErr, f.patApplies = errors.New("reset"), true
	a := bucketAction(f, nil)
	p := bucketPlan(t, a)
	if a.Execute(ctx, step(p, false)) == nil || f.b.DefaultKmsKeyName != keyName {
		t.Fatal("want applied-but-failed")
	}
	f.patErr, f.patApplies = nil, false
	if err := a.Undo(ctx, step(p, true)); err != nil || f.b.DefaultKmsKeyName != keyName2 {
		t.Fatalf("%v %+v", err, f.b)
	}
	// verify mismatch: the service reports another key after the write
	f = freshBucket()
	a = bucketAction(f, nil)
	p = bucketPlan(t, a)
	_ = a.Execute(ctx, step(p, false))
	f.b.DefaultKmsKeyName = keyName2
	if res, _ := a.Verify(ctx, p); res.OK || res.Mismatches[0] != stDefaultKey {
		t.Fatalf("%+v", res)
	}
	// and the undo of a state that already equals the prior one writes nothing
	puts := f.patches
	if err := a.Undo(ctx, step(p, true)); err != nil || f.patches != puts {
		t.Fatalf("%v", err)
	}
}

// ---------- HTTP client against recorded responses ----------

func TestHTTPRecorded(t *testing.T) {
	var kmsBody, bucketQuery, bucketBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("auth %q", r.Header.Get("Authorization"))
		}
		b, _ := io.ReadAll(r.Body)
		switch {
		case r.Method == "GET" && strings.Contains(r.URL.Path, "/cryptoKeys/"):
			io.WriteString(w, `{"name":"`+keyName+`","purpose":"ENCRYPT_DECRYPT","rotationPeriod":"7776000s","nextRotationTime":"2027-03-01T00:00:00Z"}`)
		case r.Method == "PATCH" && strings.Contains(r.URL.Path, "/cryptoKeys/"):
			kmsBody = string(b)
			if r.URL.Query().Get("updateMask") != "rotationPeriod,nextRotationTime" {
				t.Errorf("mask %s", r.URL.RawQuery)
			}
			io.WriteString(w, "{}")
		case strings.HasSuffix(r.URL.Path, ":getIamPolicy"):
			io.WriteString(w, `{"bindings":[{"role":"roles/cloudkms.cryptoKeyEncrypterDecrypter","members":["serviceAccount:service-123@gs-project-accounts.iam.gserviceaccount.com"]}]}`)
		case r.Method == "GET":
			io.WriteString(w, `{"name":"lab-bucket","location":"US-CENTRAL1","locationType":"region","projectNumber":"123","metageneration":"4","encryption":{"defaultKmsKeyName":"`+keyName+`/cryptoKeyVersions/1"}}`)
		case r.Method == "PATCH":
			bucketQuery, bucketBody = r.URL.RawQuery, string(b)
			io.WriteString(w, `{"metageneration":"5"}`)
		}
	}))
	defer srv.Close()
	ts := func(context.Context) (string, error) { return "tok", nil }
	w := NewWriter(srv.Client(), ts, srv.URL, srv.URL)
	w.limiters = NewLimiterSet(100, time.Second)
	r := NewReadClient(srv.Client(), ts, srv.URL, srv.URL)
	ctx := context.Background()
	if k, err := r.CryptoKeyOf(ctx, keyName); err != nil || k.RotationPeriod != "7776000s" || k.Purpose != purposeSym {
		t.Fatalf("%+v %v", k, err)
	}
	if err := w.PatchKeyRotation(ctx, keyName, "", ""); err != nil || kmsBody != "{}" {
		t.Fatalf("%v %s", err, kmsBody)
	}
	if err := w.PatchKeyRotation(ctx, keyName, "7776000s", "2027-03-01T00:00:00Z"); err != nil || !strings.Contains(kmsBody, `"rotationPeriod":"7776000s"`) {
		t.Fatalf("%v %s", err, kmsBody)
	}
	b, err := r.BucketOf(ctx, bucket)
	if err != nil || b.Metageneration != 4 || b.DefaultKmsKeyName != keyName+"/cryptoKeyVersions/1" || b.ProjectNumber != "123" {
		t.Fatalf("%+v %v", b, err)
	}
	if ok, err := r.ServiceAgentMayUseKey(ctx, keyName, "123"); err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	if ok, _ := r.ServiceAgentMayUseKey(ctx, keyName, "999"); ok {
		t.Fatal("other project's agent must not match")
	}
	if err := w.PatchBucketDefaultKey(ctx, bucket, "", 4); err != nil || bucketBody != `{"encryption":null}` || !strings.Contains(bucketQuery, "ifMetagenerationMatch=4") {
		t.Fatalf("%v %s %s", err, bucketBody, bucketQuery)
	}
	if err := w.PatchBucketDefaultKey(ctx, bucket, keyName, 4); err != nil || !strings.Contains(bucketBody, `"defaultKmsKeyName"`) {
		t.Fatalf("%v %s", err, bucketBody)
	}
	for _, bad := range []string{"../x", "UPPER", "a"} {
		if _, err := r.BucketOf(ctx, bad); !errors.Is(err, ErrBadName) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestHTTPErrorMapping(t *testing.T) {
	for code, want := range map[int]error{401: ErrCredentialRevoked, 403: ErrAccessDenied, 404: ErrNotFound, 412: cryptoact.ErrPrecondition, 429: ErrThrottled, 500: ErrProvider} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
		w := NewWriter(srv.Client(), func(context.Context) (string, error) { return "tok", nil }, srv.URL, srv.URL)
		w.limiters = NewLimiterSet(100, time.Second)
		if err := w.PatchBucketDefaultKey(context.Background(), bucket, keyName, 1); !errors.Is(err, want) {
			t.Errorf("%d: %v", code, err)
		}
		srv.Close()
	}
	revoked := NewWriter(nil, func(context.Context) (string, error) { return "", errors.New("revoked") }, "http://127.0.0.1:1", "http://127.0.0.1:1")
	if err := revoked.PatchBucketDefaultKey(context.Background(), bucket, keyName, 1); !errors.Is(err, ErrCredentialRevoked) {
		t.Fatal(err)
	}
}

// A planted marker in the credential and in a provider error body must not
// reach an error string, a plan or a verify result.
func TestPlantedMarkerNeverLeaks(t *testing.T) {
	const marker = "PLANTED-MARKER-77c1"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		io.WriteString(w, `{"error":{"message":"`+marker+` `+r.Header.Get("Authorization")+`"}}`)
	}))
	defer srv.Close()
	ts := func(context.Context) (string, error) { return marker, nil }
	w := NewWriter(srv.Client(), ts, srv.URL, srv.URL)
	w.limiters = NewLimiterSet(100, time.Second)
	r := NewReadClient(srv.Client(), ts, srv.URL, srv.URL)
	ctx := context.Background()
	var all []string
	_, e1 := r.CryptoKeyOf(ctx, keyName)
	_, e2 := r.BucketOf(ctx, bucket)
	_, e3 := r.ServiceAgentMayUseKey(ctx, keyName, "123")
	e4 := w.PatchKeyRotation(ctx, keyName, "7776000s", "2027-01-01T00:00:00Z")
	e5 := w.PatchBucketDefaultKey(ctx, bucket, keyName, 1)
	_, e6 := w.ReadBucketForWrite(ctx, bucket)
	for _, e := range []error{e1, e2, e3, e4, e5, e6} {
		if e == nil {
			t.Fatal("want error")
		}
		all = append(all, e.Error())
	}
	f := freshKMS()
	p := kmsPlan(t, kmsAction(f, nil))
	pj, _ := p.Marshal()
	bp := bucketPlan(t, bucketAction(freshBucket(), nil))
	bj, _ := bp.Marshal()
	ka := &EnableRotation{newClient: func(context.Context, string, string) (KMSWriteClient, func(), error) { return w, func() {}, nil },
		newReader: func(context.Context, string, string) (KMSReader, error) { return r, nil }}
	_, ve := ka.Verify(ctx, p)
	xe := ka.Execute(ctx, step(p, false))
	all = append(all, ve.Error(), xe.Error(), string(pj), string(bj))
	for _, s := range all {
		if strings.Contains(s, marker) {
			t.Fatalf("marker leaked: %s", s)
		}
	}
}
