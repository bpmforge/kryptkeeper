// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func FuzzK8sEncryptionConfig(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join("testdata", "k8s", "*"))
	for _, p := range files {
		if b, err := os.ReadFile(p); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte(`{"kind":"EncryptionConfiguration","apiVersion":"apiserver.config.k8s.io/v1","resources":[{"resources":["secrets"],"providers":[{"kms":{"name":"x"}}]}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if rules, ok := parseEncryptionConfig(bytes.NewReader(data)); ok {
			k := K8sEncryption{Source: K8sSourceStaticPod, Found: true, Rules: rules}
			if err := (Report{Status: StatusOK, Kubernetes: &k}).Validate(); err != nil {
				t.Fatalf("parsed config fails validation: %v", err)
			}
			if b, _ := json.Marshal(k); bytes.Contains(b, []byte(`"secret":`)) {
				t.Fatal("a secret field name reached the output")
			}
		}
		apiServerFlagValue(bytes.NewReader(data))
	})
}
