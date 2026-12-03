// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Kubernetes Secrets encryption config (W44-08, D-367). The file holds the
// encryption keys themselves, so it is decoded into structs that declare no
// `secret` field: yaml.v3 skips undeclared keys, which leaves a key value
// nowhere to be stored. No error from this file is ever returned as text,
// because a decoder's message can quote a value.

const (
	encryptionFlag = "--encryption-provider-config"

	k8sStaticPodManifest = "/etc/kubernetes/manifests/kube-apiserver.yaml"
	k3sEncryptionConfig  = "/var/lib/rancher/k3s/server/cred/encryption-config.json"
	rke2EncryptionConfig = "/var/lib/rancher/rke2/server/cred/encryption-config.json"
	k3sServerDir         = "/var/lib/rancher/k3s/server/cred"
	rke2ServerDir        = "/var/lib/rancher/rke2/server/cred"
)

type k8sEncDoc struct {
	Kind       string `yaml:"kind"`
	APIVersion string `yaml:"apiVersion"`
	Resources  []struct {
		Resources []string `yaml:"resources"`
		// A provider is a one-key map; the value is decoded per type below so
		// only the declared fields are ever read.
		Providers []map[string]yaml.Node `yaml:"providers"`
	} `yaml:"resources"`
}

type k8sKeyed struct {
	Keys []struct {
		Name string `yaml:"name"`
	} `yaml:"keys"`
}

type k8sKMS struct {
	APIVersion string `yaml:"apiVersion"`
	Name       string `yaml:"name"`
}

// parseEncryptionConfig reads an EncryptionConfiguration (YAML or JSON).
// ok is false for anything that is not one or holds a provider this package
// does not know; the caller then reports the pass as partial.
func parseEncryptionConfig(r io.Reader) (rules []K8sResourceRule, ok bool) {
	data, err := io.ReadAll(io.LimitReader(r, maxConfigBytes))
	if err != nil {
		return nil, false
	}
	var doc k8sEncDoc
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, false
	}
	if doc.Kind != "EncryptionConfiguration" || !strings.HasPrefix(doc.APIVersion, "apiserver.config.k8s.io/") {
		return nil, false
	}
	for _, rr := range doc.Resources {
		if len(rules) >= MaxK8sRules {
			break
		}
		rule := K8sResourceRule{}
		for _, res := range rr.Resources {
			if reK8sResource.MatchString(res) && len(rule.Resources) < 64 {
				rule.Resources = append(rule.Resources, res)
			}
		}
		for _, pm := range rr.Providers {
			if len(rule.Providers) >= MaxK8sProvs {
				break
			}
			if len(pm) != 1 {
				return nil, false
			}
			for typ, node := range pm {
				p, good := decodeProvider(typ, node)
				if !good {
					return nil, false
				}
				rule.Providers = append(rule.Providers, p)
			}
		}
		if len(rule.Resources) == 0 {
			continue
		}
		rules = append(rules, rule)
	}
	return rules, true
}

func decodeProvider(typ string, n yaml.Node) (K8sProvider, bool) {
	switch typ {
	case K8sIdentity:
		return K8sProvider{Type: typ}, true
	case K8sAESCBC, K8sAESGCM, K8sSecretbox:
		var k k8sKeyed
		if err := n.Decode(&k); err != nil {
			return K8sProvider{}, false
		}
		c := len(k.Keys)
		if c > 64 {
			c = 64
		}
		return K8sProvider{Type: typ, KeyCount: c}, true
	case K8sKMS:
		var k k8sKMS
		if err := n.Decode(&k); err != nil {
			return K8sProvider{}, false
		}
		p := K8sProvider{Type: typ, APIVersion: "v1"} // the API server's default
		if k.APIVersion == "v2" {
			p.APIVersion = "v2"
		}
		if reShort.MatchString(k.Name) {
			p.Name = k.Name
		}
		return p, true
	}
	return K8sProvider{}, false
}

// apiServerFlagValue finds --encryption-provider-config in the static pod
// manifest: only spec.containers[].command and .args are decoded. ok is false
// when the manifest is not a pod; path is "" when the flag is absent.
func apiServerFlagValue(r io.Reader) (p string, ok bool) {
	data, err := io.ReadAll(io.LimitReader(r, maxConfigBytes))
	if err != nil {
		return "", false
	}
	var pod struct {
		Spec struct {
			Containers []struct {
				Command []string `yaml:"command"`
				Args    []string `yaml:"args"`
			} `yaml:"containers"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(data, &pod); err != nil {
		return "", false
	}
	for _, c := range pod.Spec.Containers {
		argv := append(append([]string{}, c.Command...), c.Args...)
		for i, a := range argv {
			var v string
			switch {
			case strings.HasPrefix(a, encryptionFlag+"="):
				v = strings.TrimPrefix(a, encryptionFlag+"=")
			case a == encryptionFlag && i+1 < len(argv):
				v = argv[i+1]
			default:
				continue
			}
			return v, true
		}
	}
	return "", true
}

// ReadK8sEncryption finds and parses the control plane's encryption config
// under fsys. It returns nil when no API server is found. partial is true when
// a config was named but could not be read or parsed: nil is then returned
// rather than a guess, since an empty rule list would claim "no encryption".
func ReadK8sEncryption(fsys fs.FS) (k *K8sEncryption, partial bool) {
	if f, _, err := openRegular(fsys, k8sStaticPodManifest); err == nil {
		flag, ok := apiServerFlagValue(f)
		f.Close()
		if !ok {
			return nil, true
		}
		if flag == "" {
			return &K8sEncryption{Source: K8sSourceStaticPod, Found: false}, false
		}
		if !strings.HasPrefix(flag, "/") || path.Clean(flag) != flag || !validPath(flag, false) {
			return nil, true
		}
		k, part := readEncryptionFile(fsys, K8sSourceStaticPod, flag)
		// The manifest named this file, so it being absent is a failure.
		return k, part || k == nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, true
	}
	for _, c := range []struct{ src, file, dir string }{
		{K8sSourceK3s, k3sEncryptionConfig, k3sServerDir},
		{K8sSourceRKE2, rke2EncryptionConfig, rke2ServerDir},
	} {
		k, part := readEncryptionFile(fsys, c.src, c.file)
		if k != nil || part {
			return k, part
		}
	}
	// A server directory with no config file: the control plane runs with
	// Secrets encryption off.
	for _, c := range []struct{ src, dir string }{{K8sSourceK3s, k3sServerDir}, {K8sSourceRKE2, rke2ServerDir}} {
		if fi, err := fs.Stat(fsys, relPath(c.dir)); err == nil && fi.IsDir() {
			return &K8sEncryption{Source: c.src, Found: false}, false
		}
	}
	return nil, false
}

func sprintMode(fi fs.FileInfo) string { return fmt.Sprintf("%04o", fi.Mode().Perm()) }

func readEncryptionFile(fsys fs.FS, src, p string) (*K8sEncryption, bool) {
	f, fi, err := openRegular(fsys, p)
	if err != nil {
		// Absent at a default path means no config there, which is not a failure.
		return nil, !errors.Is(err, fs.ErrNotExist)
	}
	defer f.Close()
	rules, ok := parseEncryptionConfig(f)
	if !ok {
		return nil, true
	}
	owner, group := ownerGroup(fi)
	k := &K8sEncryption{
		Source: src, Found: true, ConfigPath: p, Owner: owner, Group: group,
		Mode:       sprintMode(fi),
		ModifiedAt: fi.ModTime().UTC().Format(time.RFC3339),
		Rules:      rules,
	}
	return k, false
}
