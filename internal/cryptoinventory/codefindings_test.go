// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory

import (
	"context"
	"slices"
	"testing"
	"time"
)

func codeUsage(attrs Attributes) Asset {
	return Asset{ID: "c1", Kind: KindCodeUsage, Name: "src/a.go:10", CurrentlyActive: true, Attributes: attrs}
}

func TestEveryCodeFindingCodeHasADefaultSeverity(t *testing.T) {
	if len(CodeFindingCodes) != 17 {
		t.Fatalf("%d code finding codes", len(CodeFindingCodes))
	}
	want := map[string]string{
		CodeBrokenHash: SeverityHigh, CodeBrokenCipher: SeverityHigh, CodeInsecureMode: SeverityHigh, CodeStaticIV: SeverityHigh,
		CodeKeyBelowPolicy: SeverityHigh, CodeWeakKDF: SeverityMedium, CodeInsecureRandom: SeverityHigh,
		CodeTLSVerifyDisabled: SeverityHigh, CodeTLSOldVersion: SeverityMedium, CodeHardcodedKey: SeverityHigh,
		CodeHomemadeCrypto: SeverityMedium, CodeWrapperBypass: SeverityMedium, CodeQuantumVulnerable: SeverityInfo,
		CodePrivateKeyCommitted: SeverityHigh, CodeDependencyDeprecated: SeverityMedium, CodeDependencyNoPQCPath: SeverityInfo,
		CodeSuppressionNoReason: SeverityMedium,
	}
	for _, code := range CodeFindingCodes {
		if SeverityOf(code) != want[code] || want[code] == "" {
			t.Errorf("%s: %q, want %q", code, SeverityOf(code), want[code])
		}
	}
}

func TestCodeUsageRaisesItsStoredCode(t *testing.T) {
	for _, code := range CodeFindingCodes {
		got := Evaluate(codeUsage(Attributes{"finding_code": code}), ctxWith(nil))
		if len(got) != 1 || got[0].Code != code || got[0].Severity != SeverityOf(code) || got[0].AssetID != "c1" {
			t.Errorf("%s: %+v", code, got)
		}
		if suppressed := Evaluate(codeUsage(Attributes{"finding_code": code, "suppressed": true}), ctxWith(nil)); len(suppressed) != 0 {
			t.Errorf("%s: a suppressed usage raised %+v", code, suppressed)
		}
	}
}

func TestCodeUsageSeverityAndToday(t *testing.T) {
	// The scan's severity stands: a key under a test path is low, a matched key is critical.
	cases := []struct {
		name  string
		attrs Attributes
		sev   string
		today bool
	}{
		{"scan severity", Attributes{"finding_code": CodePrivateKeyCommitted, "severity": SeverityLow}, SeverityLow, false},
		{"matched", Attributes{"finding_code": CodePrivateKeyCommitted, "severity": SeverityCritical, "key_match": KeyMatched}, SeverityCritical, true},
		{"unknown severity falls back", Attributes{"finding_code": CodeBrokenHash, "severity": "urgent"}, SeverityHigh, true},
		{"info never reaches Today", Attributes{"finding_code": CodeQuantumVulnerable}, SeverityInfo, false},
	}
	for _, c := range cases {
		got := Evaluate(codeUsage(c.attrs), ctxWith(nil))
		if len(got) != 1 || got[0].Severity != c.sev || got[0].Today != c.today {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}

func TestCodeUsageCannotInventCodes(t *testing.T) {
	for _, attrs := range []Attributes{
		{}, {"finding_code": "code.something_new"}, {"finding_code": FindingKeyPendingDeletion}, {"finding_code": 7},
	} {
		if got := Evaluate(codeUsage(attrs), ctxWith(nil)); len(got) != 0 {
			t.Errorf("%v raised %+v", attrs, got)
		}
	}
	retired := codeUsage(Attributes{"finding_code": CodeBrokenHash})
	retired.CurrentlyActive = false
	if got := Evaluate(retired, ctxWith(nil)); len(got) != 0 {
		t.Errorf("a retired usage raised %+v", got)
	}
}

func TestRepositorySourcesAreNeverDue(t *testing.T) {
	src := Source{Provider: ProviderRepository, Enabled: true, ScheduleMinutes: 15}
	if Due(src, time.Now().Add(1000*time.Hour)) {
		t.Error("a repository source must never be scheduled")
	}
	if !Due(Source{Provider: ProviderAWS, Enabled: true, ScheduleMinutes: 15}, time.Now()) {
		t.Error("a cloud source with no run is due")
	}
}

func TestStoreAcceptsCodeKindAndRelation(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		r := Result{
			Assets: []Asset{{Kind: KindCodeUsage, NativeID: "fp1", Name: "a.go:1", Attributes: Attributes{"finding_code": CodeBrokenHash}}},
			Links: []Link{{From: Endpoint{Kind: KindCodeUsage, NativeID: "fp1"}, Relation: RelationSameKeyAs,
				To: Endpoint{CertificateID: "cert-1"}}},
		}
		stats := apply(t, s, "", r, t0)
		if stats.Added != 1 || stats.Relations != 1 {
			t.Fatalf("stats: %+v", stats)
		}
		if got := list(t, s, Filter{Scope: Scope{Tenant: ""}, Kind: KindCodeUsage}); len(got) != 1 {
			t.Fatalf("code assets: %+v", got)
		}
		rels := relations(t, s, Scope{Tenant: ""}, "")
		if len(rels) != 1 || rels[0].Relation != "same_key_as" || rels[0].ToType != TypeCertificate {
			t.Fatalf("relations: %+v", rels)
		}
		if _, err := s.CreateSource(context.Background(), Source{Tenant: "", Provider: ProviderRepository, Name: "github.com/a/b",
			Scope: SourceScope{Repository: "github.com/a/b"}}, t0); err != nil {
			t.Fatalf("repository source: %v", err)
		}
		if !slices.Contains(severityWordsForTest(), SeverityOf(CodeBrokenHash)) {
			t.Fatal("severity vocabulary")
		}
	})
}

func severityWordsForTest() []string {
	return []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}
}
