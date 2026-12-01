// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/cryptopolicy"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func ctxWith(mut func(*EvalContext)) EvalContext {
	c := EvalContext{Now: now, Settings: cryptopolicy.DefaultSettings(), Protected: map[string]int{}}
	if mut != nil {
		mut(&c)
	}
	return c
}

func codes(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Code)
	}
	slices.Sort(out)
	return out
}

func key(mut func(*Asset)) Asset {
	a := Asset{ID: "k1", Kind: KindKey, Custody: CustodyCustomerManaged, Algorithm: "SYMMETRIC_DEFAULT", State: "Enabled",
		Usage: "ENCRYPT_DECRYPT", RotationEnabled: boolPtr(true), CurrentlyActive: true, Attributes: Attributes{}}
	if mut != nil {
		mut(&a)
	}
	return a
}

func intPtr(n int) *int { return &n }

func ago(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }

func TestFindingsRaiseAndClear(t *testing.T) {
	const day = 24 * time.Hour
	protecting := func(c *EvalContext) { c.Protected = map[string]int{"k1": 3} }
	cases := []struct {
		name  string
		asset Asset
		ctx   EvalContext
		want  string // the code raised
		clear Asset  // the same asset with the fact changed
	}{
		{"rotation off", key(func(a *Asset) { a.RotationEnabled = boolPtr(false) }), ctxWith(nil), FindingKeyRotationDisabled,
			key(nil)},
		{"rotation overdue", key(func(a *Asset) { a.RotationDays = intPtr(730) }), ctxWith(nil), FindingKeyRotationOverdue,
			key(func(a *Asset) { a.RotationDays = intPtr(365) })},
		{"strength below policy", key(func(a *Asset) { a.Algorithm, a.RotationEnabled = "RSA_1024", nil }), ctxWith(nil), FindingKeyStrengthBelowPolicy,
			key(func(a *Asset) { a.Algorithm, a.RotationEnabled = "RSA_3072", nil })},
		{"quantum vulnerable", key(func(a *Asset) { a.Algorithm, a.RotationEnabled = "RSA_3072", nil }), ctxWith(nil), FindingKeyQuantumVulnerable,
			key(func(a *Asset) { a.Algorithm, a.RotationEnabled, a.Usage = "RSA_3072", nil, "SIGN_VERIFY" })},
		{"any principal", key(func(a *Asset) { a.Attributes["policy_allows_any_principal"] = true }), ctxWith(nil), FindingKeyPolicyAnyPrincipal,
			key(func(a *Asset) { a.Attributes["policy_allows_any_principal"] = false })},
		{"pending deletion in use", key(func(a *Asset) { a.State = "PendingDeletion" }), ctxWith(protecting), FindingKeyPendingDeletion,
			key(func(a *Asset) { a.State = "PendingDeletion" })},
		{"import expiring", key(func(a *Asset) {
			a.Custody, a.RotationEnabled = CustodyImported, nil
			a.Attributes["valid_to"] = now.AddDate(0, 0, 10).Format(time.RFC3339)
		}), ctxWith(nil), FindingKeyImportExpiring, key(func(a *Asset) {
			a.Custody, a.RotationEnabled = CustodyImported, nil
			a.Attributes["valid_to"] = now.AddDate(0, 0, 90).Format(time.RFC3339)
		})},
		{"not visible", key(func(a *Asset) { a.State, a.Custody, a.RotationEnabled, a.Algorithm = StateNotVisible, "", nil, "" }), ctxWith(protecting), FindingKeyNotVisible,
			key(func(a *Asset) { a.State, a.Custody, a.RotationEnabled, a.Algorithm = StateNotVisible, "", nil, "" })},
		{"unencrypted", Asset{ID: "r1", Kind: KindResource, Encryption: EncryptionNone, CurrentlyActive: true}, ctxWith(nil), FindingResourceUnencrypted,
			Asset{ID: "r1", Kind: KindResource, Encryption: EncryptionProviderDefault, Custody: CustodyProviderOwned, CurrentlyActive: true}},
		{"provider managed key", Asset{ID: "r1", Kind: KindResource, Encryption: EncryptionKMS, Custody: CustodyProviderManaged, CurrentlyActive: true},
			ctxWith(func(c *EvalContext) { c.Settings.RequireCustomerManagedKeys = true }), FindingResourceProviderKey,
			Asset{ID: "r1", Kind: KindResource, Encryption: EncryptionKMS, Custody: CustodyCustomerManaged, CurrentlyActive: true}},
		{"secret no rotation", Asset{ID: "s1", Kind: KindSecret, RotationEnabled: boolPtr(false), CurrentlyActive: true,
			Attributes: Attributes{"last_rotated_at": ago(day)}}, ctxWith(nil), FindingSecretRotationDisabled,
			Asset{ID: "s1", Kind: KindSecret, RotationEnabled: boolPtr(true), CurrentlyActive: true, Attributes: Attributes{"last_rotated_at": ago(day)}}},
		{"secret stuck", Asset{ID: "s1", Kind: KindSecret, RotationEnabled: boolPtr(true), CurrentlyActive: true,
			Attributes: Attributes{"last_rotated_at": ago(day), "rotation_pending": true, "pending_since": ago(3 * day)}}, ctxWith(nil), FindingSecretRotationStuck,
			Asset{ID: "s1", Kind: KindSecret, RotationEnabled: boolPtr(true), CurrentlyActive: true,
				Attributes: Attributes{"last_rotated_at": ago(day), "rotation_pending": true, "pending_since": ago(time.Hour)}}},
		{"secret stale", Asset{ID: "s1", Kind: KindSecret, RotationEnabled: boolPtr(true), CurrentlyActive: true,
			Attributes: Attributes{"last_rotated_at": ago(400 * day)}}, ctxWith(nil), FindingSecretStale,
			Asset{ID: "s1", Kind: KindSecret, RotationEnabled: boolPtr(true), CurrentlyActive: true, Attributes: Attributes{"last_rotated_at": ago(20 * day)}}},
	}
	covered := map[string]bool{}
	for _, c := range cases {
		got := Evaluate(c.asset, c.ctx)
		if !slices.Contains(codes(got), c.want) {
			t.Errorf("%s: raised %v, want %s", c.name, codes(got), c.want)
			continue
		}
		covered[c.want] = true
		if c.name == "pending deletion in use" || c.name == "not visible" {
			// These clear when nothing depends on the key any more.
			if left := Evaluate(c.clear, ctxWith(nil)); slices.Contains(codes(left), c.want) {
				t.Errorf("%s: still raised with nothing protected", c.name)
			}
		} else if left := Evaluate(c.clear, c.ctx); slices.Contains(codes(left), c.want) {
			t.Errorf("%s: did not clear when the fact changed: %v", c.name, codes(left))
		}
		retired := c.asset
		retired.CurrentlyActive = false
		if len(Evaluate(retired, c.ctx)) != 0 {
			t.Errorf("%s: a retired asset raised findings", c.name)
		}
	}
	for _, code := range FindingCodes {
		if !covered[code] {
			t.Errorf("no raise-and-clear case for %s", code)
		}
		if SeverityOf(code) == "" {
			t.Errorf("%s has no severity", code)
		}
	}
}

func TestFindingSeverityAndToday(t *testing.T) {
	want := map[string]string{
		FindingKeyPendingDeletion: SeverityCritical, FindingKeyStrengthBelowPolicy: SeverityHigh, FindingKeyPolicyAnyPrincipal: SeverityHigh,
		FindingKeyImportExpiring: SeverityHigh, FindingResourceUnencrypted: SeverityHigh, FindingSecretRotationStuck: SeverityHigh,
		FindingKeyRotationDisabled: SeverityMedium, FindingKeyRotationOverdue: SeverityMedium, FindingSecretRotationDisabled: SeverityMedium,
		FindingKeyNotVisible: SeverityLow, FindingResourceProviderKey: SeverityLow, FindingSecretStale: SeverityLow, FindingKeyQuantumVulnerable: SeverityInfo,
	}
	for code, sev := range want {
		if SeverityOf(code) != sev {
			t.Errorf("%s: %s, want %s", code, SeverityOf(code), sev)
		}
	}
	got := Evaluate(key(func(a *Asset) { a.Algorithm, a.RotationEnabled = "RSA_3072", nil }), ctxWith(nil))
	if len(got) != 1 || got[0].Today || got[0].Severity != SeverityInfo {
		t.Errorf("quantum_vulnerable must never reach Today: %+v", got)
	}
	got = Evaluate(Asset{ID: "r", Kind: KindResource, Encryption: EncryptionNone, CurrentlyActive: true}, ctxWith(nil))
	if len(got) != 1 || !got[0].Today {
		t.Errorf("an unencrypted resource reaches Today: %+v", got)
	}
}

func TestFindingsAreQuietWhereTheyShouldBe(t *testing.T) {
	quiet := map[string]Asset{
		"healthy customer key":               key(nil),
		"aws managed key, no rotation":       key(func(a *Asset) { a.Custody, a.RotationEnabled = CustodyProviderManaged, boolPtr(false) }),
		"asymmetric key has no rotation":     key(func(a *Asset) { a.Algorithm, a.RotationEnabled, a.Usage = "RSA_3072", nil, "SIGN_VERIFY" }),
		"rsa 2048 is a warning, not a floor": key(func(a *Asset) { a.Algorithm, a.RotationEnabled, a.Usage = "RSA_2048", nil, "SIGN_VERIFY" }),
		"key of unknown algorithm":           key(func(a *Asset) { a.Algorithm, a.RotationEnabled = "", nil }),
		"hidden key nothing depends on":      key(func(a *Asset) { a.State, a.Algorithm, a.RotationEnabled = StateNotVisible, "", nil }),
		"provider default is encryption":     {ID: "r", Kind: KindResource, Encryption: EncryptionProviderDefault, Custody: CustodyProviderOwned, CurrentlyActive: true},
		"unreadable resource":                {ID: "r", Kind: KindResource, Encryption: EncryptionUnknown, CurrentlyActive: true},
		"managed secret": {ID: "s", Kind: KindSecret, RotationEnabled: boolPtr(false), CurrentlyActive: true,
			Attributes: Attributes{"owning_service": "rds", "last_rotated_at": ago(900 * 24 * time.Hour)}},
		"secret scheduled for deletion": {ID: "s", Kind: KindSecret, RotationEnabled: boolPtr(false), CurrentlyActive: true,
			Attributes: Attributes{"deletion_date": ago(time.Hour)}},
		"pending but unknown age": {ID: "s", Kind: KindSecret, RotationEnabled: boolPtr(true), CurrentlyActive: true,
			Attributes: Attributes{"rotation_pending": true, "last_rotated_at": ago(time.Hour)}},
	}
	for name, a := range quiet {
		if got := Evaluate(a, ctxWith(nil)); len(got) != 0 {
			t.Errorf("%s raised %v", name, codes(got))
		}
	}
	// provider_managed_key is off until the tenant asks.
	managed := Asset{ID: "r", Kind: KindResource, Encryption: EncryptionKMS, Custody: CustodyProviderManaged, CurrentlyActive: true}
	if len(Evaluate(managed, ctxWith(nil))) != 0 {
		t.Error("provider_managed_key must be off by default")
	}
}

func TestProfileAndDatesDecideTheFloor(t *testing.T) {
	rsa2048 := key(func(a *Asset) { a.Algorithm, a.RotationEnabled, a.Usage = "RSA_2048", nil, "SIGN_VERIFY" })
	cnsa := ctxWith(func(c *EvalContext) { c.Settings.Profile = cryptopolicy.ProfileCNSA20 })
	if !slices.Contains(codes(Evaluate(rsa2048, cnsa)), FindingKeyStrengthBelowPolicy) {
		t.Error("cnsa-2.0 must refuse RSA-2048")
	}
	late := ctxWith(func(c *EvalContext) { c.Now = time.Date(2036, 1, 2, 0, 0, 0, 0, time.UTC) })
	if !slices.Contains(codes(Evaluate(rsa2048, late)), FindingKeyStrengthBelowPolicy) {
		t.Error("a quantum-vulnerable key is below the floor once disallowed (IR 8547: after 2035)")
	}
	unknown := ctxWith(func(c *EvalContext) { c.Settings.Profile = "made-up" })
	if got := Evaluate(rsa2048, unknown); slices.Contains(codes(got), FindingKeyStrengthBelowPolicy) {
		t.Errorf("an unknown profile must fall back to the default: %v", codes(got))
	}
}

func TestProtectedCounts(t *testing.T) {
	assets := []Asset{{ID: "k", CurrentlyActive: true}, {ID: "a", CurrentlyActive: true}, {ID: "gone", CurrentlyActive: false}}
	rels := []Relation{
		{FromType: TypeAsset, FromID: "k", Relation: RelProtects, ToType: TypeAsset, ToID: "a"},
		{FromType: TypeAsset, FromID: "k", Relation: RelProtects, ToType: TypeAsset, ToID: "gone"},
		{FromType: TypeAsset, FromID: "k", Relation: RelWraps, ToType: TypeAsset, ToID: "a"},
		{FromType: TypeAsset, FromID: "k", Relation: RelProtects, ToType: TypeCertificate, ToID: "c"},
	}
	if got := ProtectedCounts(assets, rels); got["k"] != 1 || len(got) != 1 {
		t.Errorf("counts: %v", got)
	}
}

func TestTenantPolicy(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		if p, err := s.Policy(ctx, "acme"); err != nil || p != cryptopolicy.DefaultSettings() {
			t.Fatalf("default: %+v %v", p, err)
		}
		set := cryptopolicy.DefaultSettings()
		set.Profile, set.RequireCustomerManagedKeys, set.MaxRotationDays = cryptopolicy.ProfileCNSA20, true, 180
		if err := s.SetPolicy(ctx, "acme", set, "alice", now); err != nil {
			t.Fatal(err)
		}
		set.MaxRotationDays = 90
		if err := s.SetPolicy(ctx, "acme", set, "alice", now); err != nil {
			t.Fatalf("update: %v", err)
		}
		got, err := s.Policy(ctx, "acme")
		if err != nil || got != set {
			t.Fatalf("round trip: %+v %v", got, err)
		}
		if p, _ := s.Policy(ctx, "globex"); p != cryptopolicy.DefaultSettings() {
			t.Fatalf("another tenant's policy changed: %+v", p)
		}
		for name, mut := range map[string]func(*cryptopolicy.Settings){
			"profile":    func(p *cryptopolicy.Settings) { p.Profile = "fips-186" },
			"no profile": func(p *cryptopolicy.Settings) { p.Profile = "" },
			"rotation":   func(p *cryptopolicy.Settings) { p.MaxRotationDays = 1 },
			"age":        func(p *cryptopolicy.Settings) { p.SecretMaxAgeDays = 100000 },
			"window":     func(p *cryptopolicy.Settings) { p.ImportExpiryWindowDays = 0 },
		} {
			bad := cryptopolicy.DefaultSettings()
			mut(&bad)
			if err := s.SetPolicy(ctx, "acme", bad, "alice", now); err == nil || strings.Contains(err.Error(), "SQL") {
				t.Errorf("%s accepted or leaked: %v", name, err)
			}
		}
	})
}
