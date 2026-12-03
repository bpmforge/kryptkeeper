// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoinventory"
)

const hostEncSecretMarker = "KEYMATERIAL-MARKER-7f3a"

func hostEncAsset(id, source, subtype, name, enc string, attrs cryptoinventory.Attributes) cryptoinventory.Asset {
	return cryptoinventory.Asset{ID: id, NativeID: name, SourceID: source, Kind: cryptoinventory.KindResource, Subtype: subtype, Name: name, Encryption: enc, Attributes: attrs}
}

func hostEncFinding(code, asset string, suppressed bool) CryptoFinding {
	return CryptoFinding{Finding: cryptoinventory.Finding{Code: code, AssetID: asset, Severity: "high"}, Suppressed: suppressed}
}

func TestBuildHostEncryption(t *testing.T) {
	assets := []cryptoinventory.Asset{
		hostEncAsset("a1", "h1", "host-volume", "/data", "none", cryptoinventory.Attributes{"role": "data", "mount": "/data"}),
		hostEncAsset("a2", "h1", "host-volume", "/var", "none", cryptoinventory.Attributes{"role": "data", "mount": "/var"}),
		hostEncAsset("a3", "h2", "host-volume", "/", "host_fde", cryptoinventory.Attributes{"role": "os", "mount": "/", "layer_format": "luks2", "cipher": "aes-xts-plain64", "passphrase": hostEncSecretMarker}),
		hostEncAsset("a4", "h3", "host-volume", "/srv", "none", cryptoinventory.Attributes{"role": "data", "mount": "/srv"}),
		hostEncAsset("d1", "h1", "db-postgres", "postgres:5432", "none", cryptoinventory.Attributes{"native_encryption": "off", "volume_encryption": "none"}),
		hostEncAsset("d2", "h2", "db-mysql", "mysql:3306", "native", nil),
		hostEncAsset("k1", "h1", "k8s-cluster", "control plane", "none", nil),
		hostEncAsset("k2", "h2", "k8s-cluster", "control plane", "kms", nil),
		{ID: "s1", SourceID: "h1", Kind: cryptoinventory.KindSecret, Name: "irrelevant"},
	}
	found := []CryptoFinding{
		hostEncFinding("disk.unencrypted", "a1", false),
		hostEncFinding("disk.unencrypted", "a2", false), // same host as a1: one host
		hostEncFinding("disk.unencrypted", "a4", true),  // accepted risk: not counted
		hostEncFinding("db.unencrypted_at_rest", "d1", false),
		hostEncFinding("k8s.secrets_not_encrypted", "k1", false),
		hostEncFinding("resource.unencrypted", "a1", false), // not a host encryption code
	}
	sources := []cryptoinventory.Source{{ID: "h1", Name: "web-01"}, {ID: "h2", Name: "db-01"}}
	ev := buildHostEncryption(assets, found, sources, time.Now())
	if ev == nil {
		t.Fatal("nil block")
	}
	want := HostEncryptionSummary{HostsWithUnencryptedVolumes: 1, HostsReportingStorage: 3, DatabasesNoEncryptionAtRest: 1, Databases: 2, KubernetesPlainSecrets: 1, KubernetesClusters: 2}
	if ev.HostEncryptionSummary != want {
		t.Fatalf("summary: %+v want %+v", ev.HostEncryptionSummary, want)
	}
	if len(ev.VolumeRows) != 4 || len(ev.DatabaseRows) != 2 || len(ev.ClusterRows) != 2 {
		t.Fatalf("rows: %d %d %d", len(ev.VolumeRows), len(ev.DatabaseRows), len(ev.ClusterRows))
	}
	// Sorted by host then mount; the host is the source name.
	if v := ev.VolumeRows[0]; v.Host != "db-01" || v.Mount != "/" || v.LayerFormat != "luks2" || v.Cipher != "aes-xts-plain64" || len(v.Findings) != 0 {
		t.Errorf("first volume: %+v", v)
	}
	if v := ev.VolumeRows[1]; v.Host != "h3" || len(v.Findings) != 0 {
		t.Errorf("an unnamed source falls back to its id and a suppressed finding is not listed: %+v", v)
	}
	if v := ev.VolumeRows[2]; v.Host != "web-01" || v.Mount != "/data" || len(v.Findings) != 1 || v.Findings[0] != "disk.unencrypted" {
		t.Errorf("data volume: %+v", v)
	}
	raw, _ := json.Marshal(ev)
	if bytes.Contains(raw, []byte(hostEncSecretMarker)) {
		t.Error("an attribute value leaked into the report")
	}
	if buildHostEncryption([]cryptoinventory.Asset{assets[8]}, nil, nil, time.Now()) != nil {
		t.Error("no host encryption asset must give no block")
	}
}

func TestHostEncryptionReportsAreTenantScoped(t *testing.T) {
	e := newCryptoEnv(t)
	t.Setenv("MULTI_TENANCY", "on")
	keyInventoryCrypto = e.svc
	t.Cleanup(func() { keyInventoryCrypto = nil })
	e.seed("acme", "h-acme", cryptoinventory.Result{Assets: []cryptoinventory.Asset{
		hostEncAsset("", "", "host-volume", "/data", "none", cryptoinventory.Attributes{"role": "data", "mount": "/data"}),
	}})
	e.seed("globex", "h-globex", cryptoinventory.Result{Assets: []cryptoinventory.Asset{
		hostEncAsset("", "", "host-volume", "/a", "none", cryptoinventory.Attributes{"role": "data", "mount": "/a"}),
		hostEncAsset("", "", "host-volume", "/b", "none", cryptoinventory.Attributes{"role": "data", "mount": "/b"}),
		hostEncAsset("", "", "db-postgres", "postgres:5432", "none", cryptoinventory.Attributes{"native_encryption": "off", "volume_encryption": "none"}),
		hostEncAsset("", "", "k8s-cluster", "control plane", "none", nil),
	}})
	now := time.Now()
	ctx := context.Background()

	acme := hostEncryptionIfWired(ctx, cryptoinventory.Scope{Tenant: "acme"}, now)
	if acme == nil || acme.HostsWithUnencryptedVolumes != 1 || acme.HostsReportingStorage != 1 || acme.Databases != 0 || acme.KubernetesClusters != 0 || len(acme.VolumeRows) != 1 {
		t.Fatalf("acme sees only its own: %+v", acme)
	}
	for _, v := range acme.VolumeRows {
		if strings.Contains(v.Host, "globex") || v.Mount == "/a" || v.Mount == "/b" {
			t.Errorf("another tenant's volume in the report: %+v", v)
		}
	}
	globex := hostEncryptionSummaryIfWired(ctx, cryptoinventory.Scope{Tenant: "globex"}, now)
	if globex == nil || globex.HostsWithUnencryptedVolumes != 1 || globex.DatabasesNoEncryptionAtRest != 1 || globex.KubernetesPlainSecrets != 1 {
		t.Fatalf("globex: %+v", globex)
	}
	if got := hostEncryptionIfWired(ctx, cryptoinventory.Scope{Tenant: "initech"}, now); got != nil {
		t.Fatalf("a tenant with no host assets gets no block: %+v", got)
	}
	all := hostEncryptionIfWired(ctx, cryptoinventory.Scope{All: true}, now)
	if all == nil || all.HostsWithUnencryptedVolumes != 2 || len(all.VolumeRows) != 3 {
		t.Fatalf("fleet-wide pack: %+v", all)
	}
	keyInventoryCrypto = nil
	if hostEncryptionIfWired(ctx, cryptoinventory.Scope{All: true}, now) != nil {
		t.Fatal("no inventory wired, no block")
	}
}

func TestHostEncryptionPDFSections(t *testing.T) {
	ev := &HostEncryptionEvidence{
		HostEncryptionSummary: HostEncryptionSummary{HostsWithUnencryptedVolumes: 1, HostsReportingStorage: 2, Databases: 1, KubernetesClusters: 1},
		VolumeRows:            []HostVolumeRow{{Host: "web-01", Mount: "/data", Encryption: "none", Findings: []string{"disk.unencrypted"}}},
		DatabaseRows:          []HostResourceRow{{Host: "web-01", Name: "postgres:5432", Type: "postgres", Encryption: "none"}},
		ClusterRows:           []HostResourceRow{{Host: "web-01", Name: "control plane", Type: "kubernetes", Encryption: "kms", Findings: []string{}}},
	}
	for i := 0; i < maxHostEncryptionPDFRows+3; i++ {
		ev.VolumeRows = append(ev.VolumeRows, HostVolumeRow{Host: "h", Mount: "/m", Encryption: "none"})
	}
	now := time.Now()
	for _, h := range []*HostEncryptionEvidence{nil, ev} {
		var s *HostEncryptionSummary
		if h != nil {
			s = &h.HostEncryptionSummary
		}
		if b, err := renderExecutiveSummaryPDF(ExecutiveSummary{Org: "Example", HostEncryption: s}, now); err != nil || len(b) == 0 {
			t.Fatalf("executive summary pdf: %v", err)
		}
		if b, err := renderComplianceEvidencePDF(ComplianceEvidenceReport{Framework: "soc2", HostEncryption: h}, 0, now); err != nil || len(b) == 0 {
			t.Fatalf("evidence pdf: %v", err)
		}
	}
	lines := hostEncryptionLines(ev.HostEncryptionSummary)
	if len(lines) != 3 || !strings.Contains(lines[0], "1 of 2 hosts") || !strings.Contains(lines[2], "plain text") {
		t.Errorf("lines: %v", lines)
	}
}
