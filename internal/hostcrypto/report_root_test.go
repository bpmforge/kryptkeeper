// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import "testing"

func TestRootReportValidate(t *testing.T) {
	good := RootReport{Status: StatusOK, Layers: []Layer{{Format: LayerLUKS2, Device: "sda3", Cipher: "aes-xts-plain64"}}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]RootReport{
		"status":   {Status: StatusDisabled},
		"detail":   {Status: StatusOK, Detail: string(make([]byte, 201))},
		"format":   {Status: StatusOK, Layers: []Layer{{Format: LayerPlain, Device: "sda"}}},
		"device":   {Status: StatusOK, Layers: []Layer{{Format: LayerLUKS1, Device: ".."}}},
		"nodevice": {Status: StatusOK, Layers: []Layer{{Format: LayerLUKS1}}},
		"layer":    {Status: StatusOK, Layers: []Layer{{Format: LayerLUKS1, Device: "sda", KeyBits: -1}}},
		"many":     {Status: StatusOK, Layers: make([]Layer, MaxRootLayers+1)},
	}
	for n, r := range bad {
		if r.Validate() == nil {
			t.Errorf("%s accepted", n)
		}
	}
	for _, d := range []string{"sda3", "nvme0n1p2", "dm-0", "md0"} {
		if !ValidRootDevice(d) {
			t.Errorf("%q refused", d)
		}
	}
	for _, d := range []string{"", ".", "..", "a/b", "-x", "a b"} {
		if ValidRootDevice(d) {
			t.Errorf("%q accepted", d)
		}
	}
}

func TestMergeRootKeepsUUIDAndFlagsMissing(t *testing.T) {
	rep := Report{Status: StatusOK, Volumes: []Volume{{Mount: "/", Role: RoleOS, Encryption: EncHostFDE,
		Layers: []Layer{{Format: LayerLUKS2, UUID: "aaaa", Device: "sda3"}, {Format: LayerLUKS1, Device: "sdz9"}}}}}
	MergeRoot(&rep, RootReport{Status: StatusOK, Layers: []Layer{{Format: LayerLUKS2, Device: "sda3", Cipher: "c", UUID: "bbbb"}}})
	if rep.HeadersStatus != StatusPartial || rep.Volumes[0].Layers[0].Cipher != "c" || rep.Volumes[0].Layers[0].UUID != "bbbb" {
		t.Fatalf("%+v", rep)
	}
	rep2 := Report{Status: StatusOK, Volumes: []Volume{{Mount: "/", Role: RoleOS, Encryption: EncHostFDE,
		Layers: []Layer{{Format: LayerLUKS2, UUID: "aaaa", Device: "sda3"}}}}}
	MergeRoot(&rep2, RootReport{Status: StatusOK, Layers: []Layer{{Format: LayerLUKS2, Device: "sda3", Cipher: "c"}}})
	if rep2.HeadersStatus != StatusOK || rep2.Volumes[0].Layers[0].UUID != "aaaa" {
		t.Fatalf("%+v", rep2)
	}
	MergeRoot(&rep2, RootReport{Status: StatusFailed})
	if rep2.HeadersStatus != StatusFailed {
		t.Fatal("failed not propagated")
	}
}

func TestRootReportKubernetesAndMerge(t *testing.T) {
	k := &K8sEncryption{Source: K8sSourceK3s, Found: true, ConfigPath: "/var/lib/rancher/k3s/server/cred/encryption-config.json", Mode: "0600",
		Rules: []K8sResourceRule{{Resources: []string{"secrets"}, Providers: []K8sProvider{{Type: K8sAESCBC, KeyCount: 1}, {Type: K8sIdentity}}}}}
	rr := RootReport{Status: StatusOK, Kubernetes: k, DBConfigs: []DBConfigFile{{Path: "/etc/redis/redis.conf", Family: famRedis, Settings: map[string]string{"dir": "/var/lib/redis"}}}}
	if err := rr.Validate(); err != nil {
		t.Fatal(err)
	}
	rep := Report{Status: StatusOK}
	MergeRoot(&rep, rr)
	if rep.Kubernetes != k || rep.HeadersStatus != StatusOK {
		t.Fatalf("%+v", rep)
	}
	if err := rep.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := RootReport{Status: StatusOK, Kubernetes: &K8sEncryption{Source: "gke"}}
	if bad.Validate() == nil {
		t.Fatal("bad kubernetes source accepted")
	}
}
