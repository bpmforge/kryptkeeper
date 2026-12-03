// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"strings"
	"testing"

	"kryptkeeper/internal/agentclient"
	"kryptkeeper/internal/agentdiscovery"
	"kryptkeeper/internal/agentinstall"
	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/hostcrypto"
)

const targetStorageDump = `@@KK LINUX
@@KK F /proc/self/mountinfo
30 1 8:1 / / rw - ext4 /dev/sda1 rw
@@KK END
@@KK F /sys/class/block/sda1/dev
8:1
@@KK END
@@KK DONE
`

// sshStorageExec answers the one fixed storage command and otherwise behaves
// as the certificate-walk fake.
type sshStorageExec struct {
	sshDiscFakeExec
	dump string
}

func (s *sshStorageExec) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name == "sh" {
		return []byte(s.dump), nil
	}
	return s.sshDiscFakeExec.Run(ctx, name, args...)
}

func hostVolumes(t *testing.T, h btHarness, tenant string) []cryptoinventory.Asset {
	t.Helper()
	out, err := h.inv.List(context.Background(), cryptoinventory.Filter{Scope: cryptoinventory.Scope{Tenant: tenant}, Subtype: "host-volume"})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSSHTargetScanStoresStorageInTheTargetsTenant(t *testing.T) {
	h := newBluetoothHarness(t)
	ing := newBluetoothIngest(h.svc, stubAuditProvider{})
	exec := &sshStorageExec{dump: targetStorageDump}
	targets, creds := winrmTestStores(t)
	if _, err := creds.Create(context.Background(), "cred-ssh", "linux", CredentialTypeSSHKey, "", sshCredentialJSONWithMarker(t, "M")); err != nil {
		t.Fatal(err)
	}
	tgt, err := targets.Create(context.Background(), ManagedTarget{ID: "t-ssh", Name: "linux", Host: "192.0.2.20",
		DiscoveryMode: "network", InstallMode: "ssh", RenewalMethod: "manual", CredentialRef: "cred-ssh", Tenant: "tenant-a"})
	if err != nil {
		t.Fatal(err)
	}
	run := newSSHTargetScanner(targets, creds, &sshRecordingAudit{}, func(context.Context, agentinstall.SSHTarget) (agentinstall.Executor, func() error, error) {
		return exec, func() error { return nil }, nil
	}, withStorageSink(ing.recordTargetStorage))
	run(context.Background(), tgt.ID)
	vols := hostVolumes(t, h, "tenant-a")
	if len(vols) != 1 || vols[0].Encryption != "none" {
		t.Fatalf("volumes %+v", vols)
	}
	if other := hostVolumes(t, h, "tenant-b"); len(other) != 0 {
		t.Fatalf("tenant-b sees %+v", other)
	}
	srcs, _ := h.inv.ListSources(context.Background(), cryptoinventory.Scope{Tenant: "tenant-a"})
	if len(srcs) != 1 || srcs[0].Scope.AgentID != "target:"+tgt.ID || !strings.HasPrefix(srcs[0].Name, "target: ") {
		t.Fatalf("sources %+v", srcs)
	}
}

func TestWinRMTargetScanStoresStorageAndFailedReportRetiresNothing(t *testing.T) {
	h := newBluetoothHarness(t)
	ing := newBluetoothIngest(h.svc, stubAuditProvider{})
	targets, creds := winrmTestStores(t)
	if _, err := creds.Create(context.Background(), "cred-win", "w", CredentialTypeWindowsPassword, "",
		[]byte(`{"base_url":"https://192.0.2.10:5986/wsman","username":"u","password":"p"}`)); err != nil {
		t.Fatal(err)
	}
	tgt, err := targets.Create(context.Background(), ManagedTarget{ID: "t-win", Name: "win", Host: "192.0.2.10", DiscoveryMode: "winrm", InstallMode: "iis", RenewalMethod: "manual", CredentialRef: "cred-win", Tenant: "tenant-a"})
	if err != nil {
		t.Fatal(err)
	}
	rep := storageBlock(hostcrypto.StatusOK)
	enumerate := func(_ context.Context, _ agentdiscovery.WinRMConfig, host string) agentdiscovery.AgentlessScanResult {
		return agentdiscovery.AgentlessScanResult{Host: host, Certs: []agentclient.DiscoveredCert{}, Storage: rep}
	}
	run := newWinRMTargetScanner(targets, creds, enumerate, withStorageSink(ing.recordTargetStorage))
	run(context.Background(), tgt.ID)
	if len(hostVolumes(t, h, "tenant-a")) != 1 || len(hostVolumes(t, h, "tenant-b")) != 0 {
		t.Fatal("volume not stored in the target's tenant only")
	}
	// A later failed read must keep what is known, not retire it.
	rep = storageBlock(hostcrypto.StatusFailed)
	run(context.Background(), tgt.ID)
	if len(hostVolumes(t, h, "tenant-a")) != 1 {
		t.Fatal("a failed storage report retired existing volumes")
	}
}
