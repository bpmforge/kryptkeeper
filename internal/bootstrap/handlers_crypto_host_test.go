// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"net/http"
	"slices"
	"testing"

	"kryptkeeper/internal/cryptoinventory"
)

func hostEstate() cryptoinventory.Result {
	vol := func(id, role, enc string, extra cryptoinventory.Attributes) cryptoinventory.Asset {
		attrs := cryptoinventory.Attributes{"role": role}
		for k, v := range extra {
			attrs[k] = v
		}
		return cryptoinventory.Asset{Kind: cryptoinventory.KindResource, Subtype: "host-volume", NativeID: id, Name: id, Encryption: enc, Attributes: attrs}
	}
	return cryptoinventory.Result{Assets: []cryptoinventory.Asset{
		vol("v-os", "os", "host_fde", nil),
		vol("v-data", "data", "none", nil),
		vol("v-unk", "data", "unknown", nil),
		vol("v-boot", "boot", "none", nil),
		vol("v-usb", "removable", "none", nil),
		vol("v-nfs", "data", "none", cryptoinventory.Attributes{"not_local": true}),
		{Kind: cryptoinventory.KindResource, Subtype: "db-postgres", NativeID: "db1", Name: "postgres:5432", Encryption: "none",
			Attributes: cryptoinventory.Attributes{"native_encryption": "off", "volume_encryption": "none"}},
		{Kind: cryptoinventory.KindResource, Subtype: "db-mysql", NativeID: "db2", Name: "mysql:3306", Encryption: "unknown",
			Attributes: cryptoinventory.Attributes{"native_encryption": "unknown"}},
		{Kind: cryptoinventory.KindResource, Subtype: "k8s-cluster", NativeID: "k1", Name: "control plane", Encryption: "none",
			Attributes: cryptoinventory.Attributes{"managed": false}},
		{Kind: cryptoinventory.KindResource, Subtype: "vault-server", NativeID: "vault:a", Name: "a", Attributes: cryptoinventory.Attributes{}},
	}}
}

func TestCryptoSummaryHostEncryption(t *testing.T) {
	e := newCryptoEnv(t)
	admin := "crypto-test-token"
	e.seed("", "src1", hostEstate())
	sum := decode[cryptoSummary](t, e.do(admin, http.MethodGet, "/api/v1/crypto/summary", nil))
	h := sum.HostEncryption
	if h.Volumes.Total != 3 || h.Volumes.Encrypted != 1 || h.Volumes.Unencrypted != 1 || h.Volumes.Unknown != 1 {
		t.Errorf("volumes: %+v", h.Volumes)
	}
	if h.Databases.Total != 2 || h.Databases.NoEncryption != 1 {
		t.Errorf("databases: %+v", h.Databases)
	}
	if h.Kubernetes.Clusters != 1 || h.Kubernetes.SecretsNotEncrypted != 1 || h.VaultServers != 1 {
		t.Errorf("kubernetes/vault: %+v", h)
	}
	// disk.unencrypted and k8s.secrets_not_encrypted are high; db.unencrypted_at_rest too.
	total := 0
	for _, n := range h.BySeverity {
		total += n
	}
	if total < 3 || h.BySeverity["high"] < 3 {
		t.Errorf("findings by severity: %v", h.BySeverity)
	}
	// Existing fields are unchanged: the generic rule must not double-count host resources.
	if sum.Resources.Total != 10 {
		t.Errorf("resources: %d", sum.Resources.Total)
	}

	fs := decode[struct {
		Codes []string `json:"codes"`
	}](t, e.do(admin, http.MethodGet, "/api/v1/crypto/findings", nil))
	for _, code := range []string{"disk.unencrypted", "db.unencrypted_at_rest", "k8s.secrets_not_encrypted", "vault.sealed"} {
		if !slices.Contains(fs.Codes, code) {
			t.Errorf("codes lack %s", code)
		}
	}
}

func TestCryptoAssetsSubtypeFilterReachesHostAssets(t *testing.T) {
	e := newCryptoEnv(t)
	admin := "crypto-test-token"
	e.seed("", "src1", hostEstate())
	page := decode[assetPage](t, e.do(admin, http.MethodGet, "/api/v1/crypto/assets?subtype=host-volume", nil))
	if len(page.Assets) != 6 {
		t.Fatalf("host-volume assets: %d", len(page.Assets))
	}
	if page := decode[assetPage](t, e.do(admin, http.MethodGet, "/api/v1/crypto/assets?subtype=vault-server", nil)); len(page.Assets) != 1 {
		t.Fatalf("vault-server assets: %d", len(page.Assets))
	}
}
