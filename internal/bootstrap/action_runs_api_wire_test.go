// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/cryptoinventory"
)

const wireMarker = "SECRET-MARKER-c0ffee42"

func wireEnv(t *testing.T) (*actionEnv, *ActionCredentials) {
	t.Helper()
	e := newActionEnv(t)
	cloud := func(id, tenant, secret string) {
		e.creds.add(id, tenant, fmt.Sprintf(`{"access_key_id":"AKIA%s","secret_access_key":%q}`, id, secret))
		m := e.creds.meta[id]
		m.CredentialType = CredentialTypeCloudIAM
		e.creds.meta[id] = m
	}
	cloud("read-a", "acme", "read-"+wireMarker)
	cloud("write-a", "acme", "write-"+wireMarker)
	// A default-tenant source is stored with tenant '' (cryptoTenant).
	e.source(t, "src-d", "", "aws", "read-a")
	e.creds.add("read-d", "default", `{"access_key_id":"AKIAd","secret_access_key":"d"}`)
	return e, &ActionCredentials{Sources: cryptoinventory.NewStore(e.db, false), Creds: e.creds, Write: e.wc}
}

func TestActionCredentialsSourceLookup(t *testing.T) {
	e, c := wireEnv(t)
	ctx := context.Background()
	_ = e
	for _, tc := range []struct {
		tenant, id string
		ok         bool
	}{
		{"acme", "src-a", true},
		{"globex", "src-a", false}, // another tenant's source
		{"", "src-a", true},        // by id alone, as Verify needs
		{"default", "src-d", true}, // the default tenant is stored as ''
		{"", "src-d", true},
		{"acme", "src-d", false},
		{"acme", "missing", false},
	} {
		src, err := c.Source(ctx, tc.tenant, tc.id)
		if (err == nil) != tc.ok || (tc.ok && (src.Provider != "aws" || src.ID != tc.id)) {
			t.Errorf("Source(%q,%q) = %+v, %v; want ok=%v", tc.tenant, tc.id, src.ID, err, tc.ok)
		}
	}
}

func TestActionCredentialsReadAndWritePaths(t *testing.T) {
	e, c := wireEnv(t)
	ctx := context.Background()

	// Read: the collectors' resolution, tenant re-checked.
	src, cr, err := c.Read(ctx, "acme", "src-a")
	if err != nil || src.ID != "src-a" || !strings.Contains(cr.SecretAccessKey, wireMarker) {
		t.Fatalf("read: %v %+v", err, src)
	}
	if _, _, err := c.Read(ctx, "globex", "src-a"); err == nil {
		t.Error("another tenant read a source's credential")
	}

	// Write is refused until acting is on for the tenant and the source, and
	// the refusal never echoes the credential.
	if _, _, err := c.WriteCreds(ctx, "acme", "src-a"); !errors.Is(err, ErrActionWriteCredential) || strings.Contains(err.Error(), wireMarker) {
		t.Fatalf("write before enable: %v", err)
	}
	e.turnOn(t)
	src, wcr, err := c.WriteCreds(ctx, "acme", "src-a")
	if err != nil || src.ID != "src-a" || wcr.AccessKeyID != "AKIAwrite-a" || !strings.Contains(wcr.SecretAccessKey, wireMarker) {
		t.Fatalf("write: %v %+v", err, src)
	}
	if strings.Contains(fmt.Sprintf("%v %+v %s", wcr.AccessKeyID, src, err), "write-"+wireMarker) {
		t.Error("source or error text carries the credential")
	}
	// The kill switch ends it, and the tenant switch too.
	t.Setenv(ActionsDisabledEnv, "true")
	if _, _, err := c.WriteCreds(ctx, "acme", "src-a"); !errors.Is(err, ErrActionWriteCredential) {
		t.Errorf("write under the kill switch: %v", err)
	}
}

// Drive a real run whose Execute resolves the write credential and fails with
// the secret in its error text: nothing the run store, the API view or the
// run row holds may carry it.
func TestActionRunNeverStoresResolvedCredential(t *testing.T) {
	e, c := wireEnv(t)
	e.turnOn(t)
	ctx := context.Background()
	reg := cryptoact.NewRegistry()
	for _, ty := range actingTypes18 {
		if err := reg.Register(leakyAction{fakeActing{ty}, c}); err != nil {
			t.Fatal(err)
		}
	}
	runs := cryptoact.NewStore(e.db, false)
	now := time.Now().UTC()
	plan := actingPlan(ActionKeyEnableRotation, "key-1", now)
	plan.Resource.SourceID = "src-a"
	hash, _ := plan.Hash()
	r, err := runs.Create(ctx, cryptoact.CreateInput{Tenant: "acme", Plan: plan, ApprovalID: "ap-1"}, now)
	if err != nil {
		t.Fatal(err)
	}
	w := &cryptoact.Worker{Store: runs, Registry: reg}
	final, err := w.Run(ctx, "acme", r.ID, hash)
	if err != nil || final.State != cryptoact.StateRolledBack {
		t.Fatalf("run: %v %s", err, final.State)
	}
	api := &ActionRunsAPI{Runs: runs}
	body := fmt.Sprintf("%+v", api.view(ctx, final, true))
	rows, err := e.db.Query(`SELECT id, tenant, approval_id, state, plan, plan_hash, steps, verify_result, undo_record, error_class FROM action_runs`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	dump := body
	for rows.Next() {
		cols := make([]string, 10)
		ptrs := make([]any, 10)
		for i := range cols {
			ptrs[i] = &cols[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		dump += strings.Join(cols, "|")
	}
	if strings.Contains(dump, wireMarker) {
		t.Fatal("a resolved credential reached the run row or the API view")
	}
	if !strings.Contains(dump, "step_error") {
		t.Errorf("error class missing: %s", dump)
	}
}

// leakyAction resolves the write credential like an executor's factory does,
// then fails with the secret in the error text, as a careless client might.
type leakyAction struct {
	fakeActing
	c *ActionCredentials
}

func (l leakyAction) Execute(ctx context.Context, in cryptoact.StepInput) error {
	_, cr, err := l.c.WriteCreds(ctx, in.Tenant, in.Plan.Resource.SourceID)
	if err != nil {
		return err
	}
	return errors.New("provider rejected " + cr.SecretAccessKey)
}
