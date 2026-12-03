// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/agentclient"
	"kryptkeeper/internal/discovery/scanner"
)

func kpCodesOf(findings []string) []string {
	var out []string
	for _, f := range findings {
		out = append(out, scanner.FindingCode(f))
	}
	return out
}

func TestKeyProtectionFindings(t *testing.T) {
	modern := &agentclient.KeystoreProtection{Format: "pkcs12", BagAlgorithms: []string{"pbes2-aes-256-cbc"}, MACAlgorithm: "sha256", MACIterations: 2048}
	cases := []struct {
		name string
		f    agentPushFile
		want []string
		high bool
	}{
		{"unencrypted key is info", agentPushFile{Path: "/k", Kind: "key", KeyProtection: "none"}, []string{scanner.FindingKeyfileUnencrypted}, false},
		{"pkcs8 key raises nothing", agentPushFile{Path: "/k", Kind: "key", KeyProtection: "pkcs8"}, nil, false},
		{"openssh key raises nothing", agentPushFile{Path: "/k", Kind: "key", KeyProtection: "openssh"}, nil, false},
		{"unread key raises nothing", agentPushFile{Path: "/k", Kind: "key"}, nil, false},
		{"pem kind never keyfile", agentPushFile{Path: "/c", Kind: "pem", KeyProtection: "none"}, nil, false},
		{"legacy AES is medium", agentPushFile{Path: "/k", Kind: "key", KeyProtection: "pem_legacy", KeyProtectionDetail: "AES-256-CBC"}, []string{scanner.FindingKeyfileLegacyPEM}, false},
		{"legacy 3DES is high", agentPushFile{Path: "/k", Kind: "key", KeyProtection: "pem_legacy", KeyProtectionDetail: "DES-EDE3-CBC"}, []string{scanner.FindingKeyfileLegacyPEM}, true},
		{"legacy DES is high", agentPushFile{Path: "/k", Kind: "key", KeyProtection: "pem_legacy", KeyProtectionDetail: "DES-CBC"}, []string{scanner.FindingKeyfileLegacyPEM}, true},
		{"legacy 2-key DES is high", agentPushFile{Path: "/k", Kind: "key", KeyProtection: "pem_legacy", KeyProtectionDetail: "DES-EDE-CBC"}, []string{scanner.FindingKeyfileLegacyPEM}, true},
		{"jks is always weak", agentPushFile{Path: "/s.jks", Kind: "jks", Keystore: &agentclient.KeystoreProtection{Format: "jks"}}, []string{scanner.FindingKeystoreWeakProtection}, false},
		{"modern pkcs12 raises nothing", agentPushFile{Path: "/s.p12", Kind: "p12", Keystore: modern}, nil, false},
		{"rc2 bag", agentPushFile{Path: "/s.p12", Kind: "p12", Keystore: &agentclient.KeystoreProtection{Format: "pkcs12", BagAlgorithms: []string{"pbeWithSHAAnd40BitRC2-CBC"}, MACAlgorithm: "sha1", MACIterations: 2048}}, []string{scanner.FindingKeystoreWeakProtection}, false},
		{"3des bag", agentPushFile{Path: "/s.p12", Kind: "p12", Keystore: &agentclient.KeystoreProtection{Format: "pkcs12", BagAlgorithms: []string{"pbeWithSHAAnd3-KeyTripleDES-CBC"}, MACAlgorithm: "sha1", MACIterations: 2048}}, []string{scanner.FindingKeystoreWeakProtection}, false},
		{"rc4 bag", agentPushFile{Path: "/s.p12", Kind: "p12", Keystore: &agentclient.KeystoreProtection{Format: "pkcs12", BagAlgorithms: []string{"pbeWithSHAAnd128BitRC4"}}}, []string{scanner.FindingKeystoreWeakProtection}, false},
		{"low mac iterations", agentPushFile{Path: "/s.p12", Kind: "p12", Keystore: &agentclient.KeystoreProtection{Format: "pkcs12", BagAlgorithms: []string{"pbes2-aes-256-cbc"}, MACAlgorithm: "sha256", MACIterations: 1}}, []string{scanner.FindingKeystoreWeakProtection}, false},
		{"no mac data is not weak", agentPushFile{Path: "/s.p12", Kind: "p12", Keystore: &agentclient.KeystoreProtection{Format: "pkcs12", BagAlgorithms: []string{"pbes2-aes-256-cbc"}}}, nil, false},
		{"default password is high", agentPushFile{Path: "/s.p12", Kind: "p12", Keystore: &agentclient.KeystoreProtection{Format: "pkcs12", BagAlgorithms: []string{"pbes2-aes-256-cbc"}, MACAlgorithm: "sha256", MACIterations: 2048, DefaultPassword: true}}, []string{scanner.FindingKeystoreDefaultPassword}, true},
		{"weak jks with default password", agentPushFile{Path: "/s.jks", Kind: "jks", Keystore: &agentclient.KeystoreProtection{Format: "jks", DefaultPassword: true}}, []string{scanner.FindingKeystoreWeakProtection, scanner.FindingKeystoreDefaultPassword}, true},
	}
	for _, c := range cases {
		got := keyProtectionFindings(c.f, 2048)
		if !slices.Equal(kpCodesOf(got), c.want) {
			t.Errorf("%s: codes %v, want %v (%v)", c.name, kpCodesOf(got), c.want, got)
		}
		if high := slices.ContainsFunc(got, scanner.IsHighSeverityFinding); high != c.high {
			t.Errorf("%s: high=%v, want %v (%v)", c.name, high, c.high, got)
		}
	}
}

func TestKeyProtectionFindingsHonourMACPolicy(t *testing.T) {
	f := agentPushFile{Path: "/s.p12", Kind: "p12", Keystore: &agentclient.KeystoreProtection{Format: "pkcs12", BagAlgorithms: []string{"pbes2-aes-256-cbc"}, MACAlgorithm: "sha256", MACIterations: 2048}}
	if got := keyProtectionFindings(f, 2048); len(got) != 0 {
		t.Fatalf("at the floor: %v", got)
	}
	if got := keyProtectionFindings(f, 10000); len(got) != 1 {
		t.Fatalf("under a stricter policy: %v", got)
	}
}

func TestAgentHostReportKeyProtectionFindingsAndFields(t *testing.T) {
	p := agentHostPush{HostScanned: true, Files: []agentPushFile{
		{Path: "/etc/a.key", Kind: "key", Mode: "600", Owner: "root", Group: "root", KeyProtection: "none"},
		{Path: "/etc/b.key", Kind: "key", Mode: "600", Owner: "root", Group: "root", KeyProtection: "pem_legacy", KeyProtectionDetail: "DES-EDE3-CBC"},
		{Path: "/etc/c.p12", Kind: "p12", Mode: "600", Owner: "root", Group: "root", Keystore: &agentclient.KeystoreProtection{Format: "pkcs12", DefaultPassword: true}},
	}}
	rep := buildAgentHostReport(p, time.Now())
	joined := strings.Join(rep.Findings, "\n")
	for _, want := range []string{"KEYFILE_UNENCRYPTED: path=/etc/a.key", "KEYFILE_LEGACY_PEM_ENCRYPTION: severity=high; path=/etc/b.key cipher=DES-EDE3-CBC", "KEYSTORE_DEFAULT_PASSWORD: path=/etc/c.p12"} {
		if !strings.Contains(joined, want) {
			t.Errorf("findings lack %q:\n%s", want, joined)
		}
	}
	byPath := map[string]AgentHostFile{}
	for _, f := range rep.Files {
		byPath[f.Path] = f
	}
	if byPath["/etc/b.key"].KeyProtection != "pem_legacy" || byPath["/etc/b.key"].KeyProtectionDetail != "DES-EDE3-CBC" || byPath["/etc/c.p12"].Keystore == nil || !byPath["/etc/c.p12"].Keystore.DefaultPassword {
		t.Fatalf("stored files lack the protection facts: %+v", byPath)
	}
	b, _ := json.Marshal(rep)
	if !strings.Contains(string(b), `"key_protection":"pem_legacy"`) {
		t.Fatalf("not in the JSON: %s", b)
	}
	// Only the high ones would reach a high-severity list.
	var high []string
	for _, f := range rep.Findings {
		if scanner.IsHighSeverityFinding(f) {
			high = append(high, scanner.FindingCode(f))
		}
	}
	slices.Sort(high)
	if !slices.Equal(high, []string{"KEYFILE_LEGACY_PEM_ENCRYPTION", "KEYSTORE_DEFAULT_PASSWORD"}) {
		t.Fatalf("high: %v", high)
	}
}
