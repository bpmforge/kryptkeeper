// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"testing"

	"kryptkeeper/internal/credrotate"
	"kryptkeeper/internal/cryptoact"
)

func TestRegisterCredRotateAddsTheClassBType(t *testing.T) {
	reg := cryptoact.NewRegistry()
	stop, err := registerCredRotate(reg, actingDeps{})
	if err != nil || stop == nil {
		t.Fatalf("no database: %v", err)
	}
	if len(reg.Types()) != 0 {
		t.Fatal("registered without a database")
	}
	db := actingTestDB(t)
	stop, err = registerCredRotate(reg, actingDeps{DB: db})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	a, err := reg.Get(credrotate.ActionType)
	if err != nil {
		t.Fatal(err)
	}
	if a.Class() != cryptoact.ClassB {
		t.Errorf("class %s, want B", a.Class())
	}
	for kind, want := range map[credrotate.Kind]bool{credrotate.KindSSHKey: true, credrotate.KindPassword: true, credrotate.KindAppRole: false, "": true} {
		p := cryptoact.Plan{ActionType: credrotate.ActionType, Before: map[string]string{"kind": string(kind)}}
		// Through the registry: the gate, audit and undo wrappers keep the label.
		for name, wrapped := range map[string]cryptoact.Action{"registered": a, "audited": auditedAction{Action: a}} {
			if got := cryptoact.IsPreview(context.Background(), wrapped, "t", p); got != want {
				t.Errorf("%s preview for %q = %v, want %v", name, kind, got, want)
			}
		}
	}
	if _, err := registerCredRotate(reg, actingDeps{DB: db}); err == nil {
		t.Error("a second registration of the type was allowed")
	}
	// Until the credential store exports its envelope functions the action
	// refuses to touch anything rather than act without them.
	if _, err := a.Plan(context.Background(), cryptoact.PlanRequest{Tenant: "t", SourceID: "c", ResourceID: "c"}); err == nil {
		t.Error("planned with no sealer")
	}
}
