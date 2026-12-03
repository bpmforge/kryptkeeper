// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"testing"
	"time"

	"kryptkeeper/internal/agentclient"
	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/discovery/scanner"
	"kryptkeeper/internal/hostcrypto"
)

func storageBlock(status string) *hostcrypto.Report {
	return &hostcrypto.Report{
		Status: status, CollectedAt: time.Now().UTC().Format(time.RFC3339),
		Volumes: []hostcrypto.Volume{{Mount: "/", Role: hostcrypto.RoleOS, Encryption: hostcrypto.EncNone}},
	}
}

func TestRecordStorageIngestsAndRefusesBadBlock(t *testing.T) {
	h := newBluetoothHarness(t)
	id, _ := registerTestAgent(t, h.mux, "st-agent", AgentTypeLinux)
	b := newBluetoothIngest(h.svc, stubAuditProvider{})
	ctx := context.Background()
	now := time.Now()

	if got := b.recordStorage(ctx, h.store, id, nil, now); got != "" {
		t.Errorf("no block: %q", got)
	}
	bad := storageBlock(hostcrypto.StatusOK)
	bad.Volumes[0].Mount = "relative"
	if got := b.recordStorage(ctx, h.store, id, bad, now); got != "invalid" {
		t.Errorf("bad block: %q", got)
	}
	if srcs, _ := h.inv.ListSources(ctx, cryptoinventory.Scope{All: true}); len(srcs) != 0 {
		t.Fatalf("a refused block created %d sources", len(srcs))
	}
	if got := b.recordStorage(ctx, h.store, id, storageBlock(hostcrypto.StatusDisabled), now); got != hostcrypto.StatusDisabled {
		t.Errorf("disabled: %q", got)
	}
	if srcs, _ := h.inv.ListSources(ctx, cryptoinventory.Scope{All: true}); len(srcs) != 0 {
		t.Fatalf("disabled created %d sources", len(srcs))
	}
	if got := b.recordStorage(ctx, h.store, id, storageBlock(hostcrypto.StatusOK), now); got != hostcrypto.StatusOK {
		t.Errorf("ok: %q", got)
	}
	vols, err := h.inv.List(ctx, cryptoinventory.Filter{Scope: cryptoinventory.Scope{Tenant: ""}, Subtype: "host-volume"})
	if err != nil || len(vols) != 1 || vols[0].Encryption != "none" {
		t.Fatalf("volumes %+v err=%v", vols, err)
	}
	var nilIngest *bluetoothIngest
	if got := nilIngest.recordStorage(ctx, h.store, id, storageBlock(hostcrypto.StatusOK), now); got != hostcrypto.StatusOK {
		t.Errorf("nil ingest: %q", got)
	}
}

func TestKeyProtectionPersistsSQLite(t *testing.T)   { runKeyProtectionCase(t, false) }
func TestKeyProtectionPersistsPostgres(t *testing.T) { runKeyProtectionCase(t, true) }

func runKeyProtectionCase(t *testing.T, postgres bool) {
	_, db := migratedLinkStore(t, postgres)
	ctx := context.Background()
	obs := &scanner.HostObservations{FilesScanned: true, Files: []scanner.HostFile{
		hostFile("/etc/ssl/a.key", "key", "standard", nil), hostFile("/etc/ssl/ks.p12", "p12", "standard", nil), hostFile("/etc/ssl/c.pem", "pem", "standard", nil),
	}}
	if err := persistHostFiles(ctx, db, postgres, "", "h1", obs); err != nil {
		t.Fatal(err)
	}
	files := []agentclient.HostFile{
		{Path: "/etc/ssl/a.key", KeyProtection: "pem_legacy", KeyProtectionDetail: "AES-128-CBC"},
		{Path: "/etc/ssl/ks.p12", Keystore: &agentclient.KeystoreProtection{Format: "pkcs12", BagAlgorithms: []string{"pbeWithSHAAnd40BitRC2-CBC"}, MACAlgorithm: "sha1", MACIterations: 1024, DefaultPassword: true}},
		{Path: "/etc/ssl/c.pem"},
		{Path: "/etc/ssl/missing.key", KeyProtection: "none"}, // no row: nothing is inserted
	}
	if err := persistKeyProtection(ctx, db, postgres, "", "h1", files); err != nil {
		t.Fatal(err)
	}
	got, err := loadKeyProtection(ctx, db, postgres, "", "h1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("%d rows, want 3 (no insert): %+v", len(got), got)
	}
	if p := got["/etc/ssl/a.key"]; p.Protection != "pem_legacy" || p.Detail != "AES-128-CBC" || p.Keystore != nil {
		t.Errorf("key %+v", p)
	}
	if p := got["/etc/ssl/ks.p12"]; p.Keystore == nil || p.Keystore.MACIterations != 1024 || !p.Keystore.DefaultPassword || p.Keystore.BagAlgorithms[0] != "pbeWithSHAAnd40BitRC2-CBC" {
		t.Errorf("keystore %+v", p)
	}
	if p := got["/etc/ssl/c.pem"]; p.Protection != "" || p.Keystore != nil {
		t.Errorf("untouched row %+v", p)
	}
	// An unknown value is stored as unreadable, never echoed.
	if err := persistKeyProtection(ctx, db, postgres, "", "h1", []agentclient.HostFile{{Path: "/etc/ssl/a.key", KeyProtection: "<script>"}}); err != nil {
		t.Fatal(err)
	}
	if got, _ := loadKeyProtection(ctx, db, postgres, "", "h1"); got["/etc/ssl/a.key"].Protection != "unreadable" {
		t.Errorf("unknown value: %+v", got["/etc/ssl/a.key"])
	}
}
