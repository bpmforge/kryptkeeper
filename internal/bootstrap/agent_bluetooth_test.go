// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"database/sql"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoinventory"
)

type btHarness struct {
	mux   *http.ServeMux
	store AgentStore
	inv   *cryptoinventory.Store
	svc   *CryptoInventoryService
}

func newBluetoothHarness(t *testing.T) btHarness {
	t.Helper()
	t.Setenv("KRYPTKEEPER_AGENT_OPEN_REGISTRATION", "true")
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "crypto.db")+sqliteDSNParams)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	inv := cryptoinventory.NewStore(db, false)
	if err := inv.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	svc := &CryptoInventoryService{Store: inv}
	store := NewAgentStore()
	mux := http.NewServeMux()
	registerAgentHandlers(mux, newAgentTestAuth(t), store, stubAuditProvider{}, newBluetoothIngest(svc, stubAuditProvider{}))
	return btHarness{mux: mux, store: store, inv: inv, svc: svc}
}

func btBlock(status string) map[string]any {
	return map[string]any{
		"status":   status,
		"adapters": []map[string]any{{"index": 0, "sc_supported": true, "debug_keys": false}},
		"bonds": []map[string]any{{
			"device_ref": strings.Repeat("a", 32), "adapter_index": 0, "technologies": []string{"bredr"},
			"classic_key_type": 3, "last_changed_at": time.Now().UTC().Format(time.RFC3339),
		}},
	}
}

func radioAssets(t *testing.T, inv *cryptoinventory.Store, tenant string) []cryptoinventory.Asset {
	t.Helper()
	out, err := inv.List(context.Background(), cryptoinventory.Filter{Scope: cryptoinventory.Scope{Tenant: tenant}, Kind: cryptoinventory.KindRadioLink})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAgentInventoryRefusedBluetoothBlockIsIgnoredButThePushIsAccepted(t *testing.T) {
	h := newBluetoothHarness(t)
	id, token := registerTestAgent(t, h.mux, "bt-agent", AgentTypeLinux)
	body := hostPushFixture()
	body["bluetooth"] = btBlock("ok")
	body["bluetooth"].(map[string]any)["bonds"].([]map[string]any)[0]["device_ref"] = "not-a-reference"
	pushInventory(t, h.mux, id, token, body) // pushInventory fails the test on anything but 200

	hr := h.store.list()[0].HostReport
	if hr == nil || hr.BluetoothStatus != "invalid" || !hr.PostureKnown || hr.UnreadableCount != 1 {
		t.Fatalf("the rest of the push must still be recorded: %+v", hr)
	}
	if got := radioAssets(t, h.inv, ""); len(got) != 0 {
		t.Fatalf("%d assets from a refused block", len(got))
	}
	if srcs, _ := h.inv.ListSources(context.Background(), cryptoinventory.Scope{All: true}); len(srcs) != 0 {
		t.Fatalf("a refused block registered %d sources", len(srcs))
	}
}

func TestAgentInventoryBluetoothDefaultTenantAndStatuses(t *testing.T) {
	h := newBluetoothHarness(t)
	id, token := registerTestAgent(t, h.mux, "bt-agent", AgentTypeLinux)

	// An agent that sends no block leaves no status.
	pushInventory(t, h.mux, id, token, map[string]any{"certs": []any{}})
	if hr := h.store.list()[0].HostReport; hr != nil && hr.BluetoothStatus != "" {
		t.Fatalf("status %q without a block", hr.BluetoothStatus)
	}
	for _, st := range []string{"disabled", "unsupported"} {
		pushInventory(t, h.mux, id, token, map[string]any{"certs": []any{}, "bluetooth": map[string]any{"status": st}})
		if hr := h.store.list()[0].HostReport; hr.BluetoothStatus != st {
			t.Fatalf("status %q, want %s", hr.BluetoothStatus, st)
		}
	}
	if srcs, _ := h.inv.ListSources(context.Background(), cryptoinventory.Scope{All: true}); len(srcs) != 0 {
		t.Fatalf("%q created a source", "disabled")
	}

	pushInventory(t, h.mux, id, token, map[string]any{"certs": []any{}, "bluetooth": btBlock("ok")})
	if hr := h.store.list()[0].HostReport; hr.BluetoothStatus != "ok" {
		t.Fatalf("status %q", hr.BluetoothStatus)
	}
	// A secret-registered agent has no enrollment token: the default tenant.
	got := radioAssets(t, h.inv, "")
	if len(got) != 2 {
		t.Fatalf("%d assets in the default tenant", len(got))
	}
	if other := radioAssets(t, h.inv, "acme"); len(other) != 0 {
		t.Fatalf("%d assets leaked into another tenant", len(other))
	}
	srcs, _ := h.inv.ListSources(context.Background(), cryptoinventory.Scope{All: true})
	if len(srcs) != 1 || srcs[0].Provider != cryptoinventory.ProviderHost || srcs[0].Name != "bt-agent" || srcs[0].Scope.AgentID != id {
		t.Fatalf("sources %+v", srcs)
	}
}

func TestAgentTenantFollowsTheRedeemedEnrollmentToken(t *testing.T) {
	h := newBluetoothHarness(t)
	now := time.Now()
	_, secret, err := h.store.mintEnrollmentToken("t", "admin", "acme", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.redeemEnrollmentToken(secret, "agent-acme", now); err != nil {
		t.Fatal(err)
	}
	if got := agentTenant(h.store, "agent-acme"); got != "acme" {
		t.Errorf("tenant %q, want acme", got)
	}
	if got := agentTenant(h.store, "agent-without-token"); got != DefaultTenant {
		t.Errorf("tenant %q, want the default", got)
	}
	// An unredeemed token names no agent.
	if _, _, err := h.store.mintEnrollmentToken("u", "admin", "globex", time.Hour, now); err != nil {
		t.Fatal(err)
	}
	if got := agentTenant(h.store, ""); got != DefaultTenant {
		t.Errorf("tenant %q for an empty agent id", got)
	}
}

func TestBluetoothBondsAppearInTheCBOM(t *testing.T) {
	h := newBluetoothHarness(t)
	id, token := registerTestAgent(t, h.mux, "bt-agent", AgentTypeLinux)
	block := btBlock("ok")
	block["bonds"].([]map[string]any)[0]["classic_key_type"] = 8
	pushInventory(t, h.mux, id, token, map[string]any{"certs": []any{}, "bluetooth": block})

	comps, _, err := cryptoCBOM(context.Background(), h.svc, cryptoinventory.Scope{Tenant: ""})
	if err != nil {
		t.Fatal(err)
	}
	var bond, algorithm bool
	for _, c := range comps {
		if m := relatedMaterial(c); m != nil && m.ID == strings.Repeat("a", 32) {
			bond = m.AlgorithmRef == "algorithm:ECDH-P256" && m.Type == "key" && m.Size == 256
		}
		if c.BOMRef == "algorithm:ECDH-P256" {
			algorithm = true
		}
		if strings.HasPrefix(c.Name, "hci") {
			t.Errorf("an adapter became a CBOM component: %s", c.Name)
		}
	}
	if !bond || !algorithm {
		t.Fatalf("bond component %v, algorithm component %v", bond, algorithm)
	}
}

func relatedMaterial(c cbomComponent) *cbomRelatedCryptoMaterial {
	if c.CryptoProperties == nil {
		return nil
	}
	return c.CryptoProperties.RelatedCryptoMaterial
}
