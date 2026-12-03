// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func k8sFixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "k8s", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func provTypes(r K8sResourceRule) string {
	var s []string
	for _, p := range r.Providers {
		s = append(s, p.Type)
	}
	return strings.Join(s, ",")
}

func TestParseEncryptionConfigOrders(t *testing.T) {
	cases := []struct {
		file, order string
		resources   int
		check       func(*testing.T, K8sResourceRule)
	}{
		{"aescbc-first.yaml", "aescbc,identity", 1, func(t *testing.T, r K8sResourceRule) {
			if r.Providers[0].KeyCount != 2 {
				t.Errorf("key count %d", r.Providers[0].KeyCount)
			}
		}},
		{"identity-first.yaml", "identity,aesgcm,secretbox", 2, func(t *testing.T, r K8sResourceRule) {
			if r.Providers[1].KeyCount != 1 || r.Providers[2].KeyCount != 1 {
				t.Errorf("%+v", r.Providers)
			}
		}},
		{"kms-v1.yaml", "kms,identity", 1, func(t *testing.T, r K8sResourceRule) {
			if p := r.Providers[0]; p.APIVersion != "v1" || p.Name != "myKmsPlugin" {
				t.Errorf("%+v", p)
			}
		}},
		{"kms-v2.yaml", "kms,identity", 1, func(t *testing.T, r K8sResourceRule) {
			if p := r.Providers[0]; p.APIVersion != "v2" || p.Name != "myKmsPluginV2" {
				t.Errorf("%+v", p)
			}
		}},
		{"k3s-default.json", "aescbc,identity", 1, nil},
	}
	for _, c := range cases {
		rules, ok := parseEncryptionConfig(bytes.NewReader(k8sFixture(t, c.file)))
		if !ok || len(rules) != 1 {
			t.Fatalf("%s: ok=%v rules=%d", c.file, ok, len(rules))
		}
		if got := provTypes(rules[0]); got != c.order || len(rules[0].Resources) != c.resources {
			t.Errorf("%s: order %q resources %v", c.file, got, rules[0].Resources)
		}
		if c.check != nil {
			c.check(t, rules[0])
		}
		k := K8sEncryption{Source: K8sSourceK3s, Found: true, Rules: rules}
		if err := k.validate(); err != nil {
			t.Errorf("%s: %v", c.file, err)
		}
	}
}

func TestParseEncryptionConfigRejects(t *testing.T) {
	for name, doc := range map[string]string{
		"kind":     "apiVersion: apiserver.config.k8s.io/v1\nkind: Other\n",
		"api":      "apiVersion: v1\nkind: EncryptionConfiguration\n",
		"provider": "apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nresources:\n- resources: [secrets]\n  providers:\n  - rot13: {}\n",
		"twokeys":  "apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nresources:\n- resources: [secrets]\n  providers:\n  - identity: {}\n    aescbc: {}\n",
		"yaml":     "a: [",
		"keys":     "apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nresources:\n- resources: [secrets]\n  providers:\n  - aescbc:\n      keys: LEAKMARK-notalist\n",
	} {
		if r, ok := parseEncryptionConfig(strings.NewReader(doc)); ok {
			t.Errorf("%s accepted: %v", name, r)
		}
	}
	// Wildcard resources are kept: "*.*" covers Secrets when no earlier rule names them.
	rules, ok := parseEncryptionConfig(strings.NewReader("apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nresources:\n- resources: ['*.*']\n  providers: [{identity: {}}]\n- resources: [secrets, '*.apps']\n  providers: [{identity: {}}]\n"))
	if !ok || len(rules) != 2 || rules[0].Resources[0] != "*.*" || len(rules[1].Resources) != 2 {
		t.Fatalf("%v %v", ok, rules)
	}
}

func TestApiServerFlagValue(t *testing.T) {
	if p, ok := apiServerFlagValue(bytes.NewReader(k8sFixture(t, "static-pod.yaml"))); !ok || p != "/etc/kubernetes/enc/enc.yaml" {
		t.Fatalf("%q %v", p, ok)
	}
	if p, ok := apiServerFlagValue(bytes.NewReader(k8sFixture(t, "static-pod-noflag.yaml"))); !ok || p != "" {
		t.Fatalf("%q %v", p, ok)
	}
	sep := "spec:\n  containers:\n  - args: [--encryption-provider-config, /e/c.yaml]\n"
	if p, _ := apiServerFlagValue(strings.NewReader(sep)); p != "/e/c.yaml" {
		t.Fatalf("separate arg: %q", p)
	}
	if _, ok := apiServerFlagValue(strings.NewReader("a: [")); ok {
		t.Fatal("bad yaml")
	}
}

func k8sTree(t *testing.T, files map[string]string) fstest.MapFS {
	m := fstest.MapFS{}
	for p, fixture := range files {
		m[p] = &fstest.MapFile{Data: k8sFixture(t, fixture), Mode: 0o600, ModTime: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)}
	}
	return m
}

func TestReadK8sEncryptionStaticPod(t *testing.T) {
	tree := k8sTree(t, map[string]string{
		"etc/kubernetes/manifests/kube-apiserver.yaml": "static-pod.yaml",
		"etc/kubernetes/enc/enc.yaml":                  "identity-first.yaml",
	})
	k, partial := ReadK8sEncryption(tree)
	if partial || k == nil || !k.Found || k.Source != K8sSourceStaticPod || k.ConfigPath != "/etc/kubernetes/enc/enc.yaml" {
		t.Fatalf("%+v %v", k, partial)
	}
	if k.Mode != "0600" || k.ModifiedAt != "2026-05-01T12:00:00Z" || provTypes(k.Rules[0]) != "identity,aesgcm,secretbox" {
		t.Fatalf("%+v", k)
	}
	// flag points at a missing file: nothing is guessed.
	delete(tree, "etc/kubernetes/enc/enc.yaml")
	if k, partial := ReadK8sEncryption(tree); k != nil || !partial {
		t.Fatalf("%+v %v", k, partial)
	}
	// relative or unclean flag value is refused.
	for _, v := range []string{"enc.yaml", "/etc/../enc.yaml"} {
		tree["etc/kubernetes/manifests/kube-apiserver.yaml"] = &fstest.MapFile{Data: []byte("spec:\n  containers:\n  - command: [kube-apiserver, --encryption-provider-config=" + v + "]\n")}
		if k, partial := ReadK8sEncryption(tree); k != nil || !partial {
			t.Fatalf("%s: %+v %v", v, k, partial)
		}
	}
}

func TestReadK8sEncryptionNoFlag(t *testing.T) {
	tree := k8sTree(t, map[string]string{"etc/kubernetes/manifests/kube-apiserver.yaml": "static-pod-noflag.yaml"})
	k, partial := ReadK8sEncryption(tree)
	if partial || k == nil || k.Found || k.Source != K8sSourceStaticPod || len(k.Rules) != 0 {
		t.Fatalf("%+v", k)
	}
}

func TestReadK8sEncryptionK3sRKE2(t *testing.T) {
	k, partial := ReadK8sEncryption(k8sTree(t, map[string]string{"var/lib/rancher/k3s/server/cred/encryption-config.json": "k3s-default.json"}))
	if partial || k == nil || !k.Found || k.Source != K8sSourceK3s || provTypes(k.Rules[0]) != "aescbc,identity" {
		t.Fatalf("%+v", k)
	}
	k, _ = ReadK8sEncryption(k8sTree(t, map[string]string{"var/lib/rancher/rke2/server/cred/encryption-config.json": "k3s-default.json"}))
	if k == nil || k.Source != K8sSourceRKE2 {
		t.Fatalf("%+v", k)
	}
	// Server directory but no config: encryption is off.
	m := fstest.MapFS{"var/lib/rancher/k3s/server/cred/passwd": {Data: []byte("x")}}
	if k, _ := ReadK8sEncryption(m); k == nil || k.Found || k.Source != K8sSourceK3s {
		t.Fatalf("%+v", k)
	}
	// No control plane at all.
	if k, partial := ReadK8sEncryption(fstest.MapFS{}); k != nil || partial {
		t.Fatalf("%+v %v", k, partial)
	}
	// Unusable config: partial, not a guess.
	bad := fstest.MapFS{"var/lib/rancher/k3s/server/cred/encryption-config.json": {Data: []byte("{")}}
	if k, partial := ReadK8sEncryption(bad); k != nil || !partial {
		t.Fatalf("%+v %v", k, partial)
	}
}

// TestK8sSecretsNeverLeak: the fixtures carry marked fake key values; none of
// them may reach the result or its JSON.
func TestK8sSecretsNeverLeak(t *testing.T) {
	var out []byte
	for _, f := range []string{"aescbc-first.yaml", "identity-first.yaml", "k3s-default.json"} {
		if !bytes.Contains(k8sFixture(t, f), []byte("FAKE-MARKER-NOT-A-KEY")) {
			t.Fatalf("%s lost its marker", f)
		}
		rules, ok := parseEncryptionConfig(bytes.NewReader(k8sFixture(t, f)))
		if !ok {
			t.Fatal(f)
		}
		b, _ := json.Marshal(K8sEncryption{Source: K8sSourceK3s, Found: true, Rules: rules})
		out = append(out, b...)
	}
	// Also base64-shaped values, in YAML and JSON, with the secret under odd keys.
	doc := "apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nresources:\n- resources: [secrets]\n  providers:\n  - aescbc:\n      keys:\n      - {name: k, secret: TEFFS01BUkstYjY0LXNlY3JldA==}\n  - kms: {name: p, endpoint: unix:///LEAKMARK-sock, secret: LEAKMARK-kms}\n"
	rules, _ := parseEncryptionConfig(strings.NewReader(doc))
	b, _ := json.Marshal(rules)
	out = append(out, b...)
	for _, s := range []string{"FAKE-MARKER", "TEFFS01BUkst", "LEAKMARK", "unix://"} {
		if bytes.Contains(out, []byte(s)) {
			t.Fatalf("%q reached the output", s)
		}
	}
}
