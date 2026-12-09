// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"testing"
	"time"

	"kryptkeeper/internal/bootstrap"
	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/stepdown"
)

func TestRegisterStepdownAbsentWithoutStores(t *testing.T) {
	reg := cryptoact.NewRegistry()
	stop, err := registerStepdown(reg, actingDeps{}, nil)
	if err != nil || len(reg.Types()) != 0 {
		t.Fatalf("%v %v", err, reg.Types())
	}
	stop()
	bootstrap.RecordStepdownOutcome(context.Background(), "default", "t1", true, time.Now()) // nothing wired: a no-op
}

func TestRegisterStepdownTypesAreClassBAndSeparateFromProviderTypes(t *testing.T) {
	c := &actClients{}
	reg, err := c.registerProviders()
	if err != nil {
		t.Fatal(err)
	}
	before := len(reg.Types())
	window := func(context.Context) time.Duration { return 21 * 24 * time.Hour }
	stop, err := registerStepdownWith(reg, &bootstrap.StepdownBackends{}, nil, nil, nil, nil, nil, nil, window)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	got := reg.Types()
	if len(got) != before+2 {
		t.Fatalf("types: %v", got)
	}
	for _, typ := range []string{"access.stepdown.apply", "access.credential.retire"} {
		a, err := reg.Get(typ)
		if err != nil || a.Class() != cryptoact.ClassB {
			t.Errorf("%s: %v %v", typ, a, err)
		}
		if !cryptoact.IsPreview(context.Background(), a, "t", cryptoact.Plan{ActionType: typ}) {
			t.Errorf("%s: the registered action lost its Preview label", typ)
		}
	}
	// The configured observation window reaches the executor.
	a, _ := reg.Get("access.stepdown.apply")
	apply := a.(gatedAction).Action.(cryptoact.ReversibleB).Action.(*stepdown.Apply)
	if apply.WindowSetting == nil || apply.WindowSetting(context.Background()) != 21*24*time.Hour {
		t.Error("the observation window setting is not wired")
	}
	// Registering twice is refused, never silently replaced.
	if _, err := registerStepdownWith(reg, &bootstrap.StepdownBackends{}, nil, nil, nil, nil, nil, nil, nil); err == nil {
		t.Fatal("duplicate registration accepted")
	}
}
