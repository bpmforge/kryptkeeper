// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"encoding/json"
	"strings"
	"testing"
)

func boolp(b bool) *bool { return &b }

func goodReport() Report {
	return Report{
		Status:        StatusOK,
		HeadersStatus: StatusOK,
		CollectedAt:   "2026-12-02T10:00:00Z",
		Volumes: []Volume{
			{Mount: "/", FSType: "ext4", Device: "dm-0", Role: RoleOS, Encryption: EncHostFDE, Layers: []Layer{{
				Format: LayerLUKS2, UUID: "0b8e2f4c-1d3a-4b5c-9e7f-1234567890ab", Device: "nvme0n1p3",
				Cipher: "aes-xts-plain64", KeyBits: 512, SectorSize: 4096, Digests: 1,
				KeySlots: []KeySlot{{Index: 0, KeyBits: 512, AreaCipher: "aes-xts-plain64", KDF: KDFArgon2id, TimeCost: 4, MemoryKiB: 1048576, CPUs: 4}},
				Tokens:   []Token{{Type: TokenTPM2, KeySlots: []int{1}, TPM2PCRs: []int{7}, TPM2PIN: boolp(false)}},
				Unlock:   []string{UnlockPassphrase, UnlockTPM},
			}}},
			{Mount: "C:", Role: RoleOS, Encryption: EncHostFDE, Layers: []Layer{{Format: LayerBitLocker, Cipher: "xts-aes-128", KeyBits: 128, ProtectionOn: boolp(true), ConversionState: ConvFullyEncrypted, Unlock: []string{UnlockTPM, UnlockRecoveryKey}}}},
			{Mount: "/mnt/nfs", FSType: "nfs4", Role: RoleNotLocal, Encryption: EncUnknown, UnknownReason: "network file system"},
		},
		Swaps:     []Swap{{Index: 0, Kind: SwapPartition, Device: "nvme0n1p4", Encryption: EncNone}},
		Databases: []Database{{Tech: DBMariaDB, Port: 3306, DataDir: "/var/lib/mysql", VolumeMount: "/", NativeEncryption: NativeOn, KeyManager: KeyMgrFileOnHost, KeyFilePath: "/etc/mysql/keys.enc", KeyFileMode: "0600", Settings: map[string]string{"innodb_encrypt_tables": "ON"}}},
		Kubernetes: &K8sEncryption{Source: K8sSourceK3s, Found: true, ConfigPath: "/var/lib/rancher/k3s/server/cred/encryption-config.json", Mode: "0600",
			Rules: []K8sResourceRule{{Resources: []string{"secrets"}, Providers: []K8sProvider{{Type: K8sAESCBC, KeyCount: 1}, {Type: K8sIdentity}}}}},
	}
}

func TestValidateAcceptsGoodReport(t *testing.T) {
	if err := goodReport().Validate(); err != nil {
		t.Fatal(err)
	}
	// And it survives the wire.
	raw, err := json.Marshal(goodReport())
	if err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if err := back.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateRefuses(t *testing.T) {
	cases := map[string]func(*Report){
		"status":          func(r *Report) { r.Status = "great" },
		"headers status":  func(r *Report) { r.HeadersStatus = "x" },
		"relative mount":  func(r *Report) { r.Volumes[0].Mount = "home" },
		"control char":    func(r *Report) { r.Volumes[0].Mount = "/a\nb" },
		"duplicate mount": func(r *Report) { r.Volumes[1].Mount = "/" },
		"role":            func(r *Report) { r.Volumes[0].Role = "x" },
		"encryption":      func(r *Report) { r.Volumes[0].Encryption = "kms" },
		"layer format":    func(r *Report) { r.Volumes[0].Layers[0].Format = "zfs" },
		"kdf":             func(r *Report) { r.Volumes[0].Layers[0].KeySlots[0].KDF = "scrypt" },
		"token type":      func(r *Report) { r.Volumes[0].Layers[0].Tokens[0].Type = "blob" },
		"pcr":             func(r *Report) { r.Volumes[0].Layers[0].Tokens[0].TPM2PCRs = []int{24} },
		"unlock":          func(r *Report) { r.Volumes[0].Layers[0].Unlock = []string{"magic"} },
		"cipher shape":    func(r *Report) { r.Volumes[0].Layers[0].Cipher = "aes xts with spaces" },
		"conversion":      func(r *Report) { r.Volumes[1].Layers[0].ConversionState = "half" },
		"swap kind":       func(r *Report) { r.Swaps[0].Kind = "ram" },
		"db tech":         func(r *Report) { r.Databases[0].Tech = "oracle" },
		"db native":       func(r *Report) { r.Databases[0].NativeEncryption = "yes" },
		"db keymgr":       func(r *Report) { r.Databases[0].KeyManager = "hsm" },
		"db setting nl":   func(r *Report) { r.Databases[0].Settings["x"] = "a\nb" },
		"db mode":         func(r *Report) { r.Databases[0].KeyFileMode = "rw" },
		"k8s source":      func(r *Report) { r.Kubernetes.Source = "kind" },
		"k8s provider":    func(r *Report) { r.Kubernetes.Rules[0].Providers[0].Type = "vault" },
		"k8s api version": func(r *Report) { r.Kubernetes.Rules[0].Providers[0].APIVersion = "v3" },
		"detail length":   func(r *Report) { r.Detail = strings.Repeat("x", 201) },
		"time":            func(r *Report) { r.CollectedAt = "yesterday" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := goodReport()
			mutate(&r)
			if err := r.Validate(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
