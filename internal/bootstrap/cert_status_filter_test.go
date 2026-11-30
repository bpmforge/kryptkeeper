// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"net/http"
	"testing"
	"time"
)

// The dashboard's "Expired" card links to /certificates?status=expired. The
// index used to know only active and revoked, so "expired" matched everything
// and the list showed the whole inventory under an Expired filter.
func TestCertStatusFilterSelectsDerivedStates(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	past := now.Add(-24 * time.Hour).Format(time.RFC3339)
	future := now.Add(30 * 24 * time.Hour).Format(time.RFC3339)
	revokedAt := now.Add(-time.Hour).Format(time.RFC3339)
	certs := []CertificateItem{
		{FingerprintSHA256: "valid", ValidUntil: future},
		{FingerprintSHA256: "expired", ValidUntil: past},
		{FingerprintSHA256: "revoked-and-expired", ValidUntil: past, RevokedAt: &revokedAt},
		{FingerprintSHA256: "reissue", ValidUntil: future, RenewalStatus: string(RenewalStatusReissueRequired)},
		{FingerprintSHA256: "no-date"},
	}
	want := map[string][]string{
		certStatusActive:          {"valid", "expired", "reissue", "no-date"},
		certStatusExpired:         {"expired"},
		certStatusRevoked:         {"revoked-and-expired"},
		certStatusReissueRequired: {"reissue"},
	}
	for status, fps := range want {
		var got []string
		for i := range certs {
			if matchesCertStatus(&certs[i], status, now) {
				got = append(got, certs[i].FingerprintSHA256)
			}
		}
		if len(got) != len(fps) {
			t.Errorf("status %s matched %v, want %v", status, got, fps)
			continue
		}
		for i := range fps {
			if got[i] != fps[i] {
				t.Errorf("status %s matched %v, want %v", status, got, fps)
				break
			}
		}
		if newCertFilter(CertificateListQuery{Status: status}).matchesAll() {
			t.Errorf("status %s must not take the whole-inventory fast path", status)
		}
	}
	if matchesCertStatus(&certs[0], "pending", now) {
		t.Error("an unknown status must match nothing")
	}
}

func TestCertStatusFilterAgreesAcrossProviders(t *testing.T) {
	past := time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339)
	future := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	certs := []CertificateItem{
		{FingerprintSHA256: "a", ValidUntil: future, RenewalStatus: "active"},
		{FingerprintSHA256: "b", ValidUntil: past, RenewalStatus: "active"},
	}
	got := filterFileCertificates(certs, CertificateListQuery{Status: certStatusExpired})
	if len(got) != 1 || got[0].FingerprintSHA256 != "b" {
		t.Errorf("file provider expired filter = %v, want only b", got)
	}
	f := newCertFilter(CertificateListQuery{Status: certStatusExpired})
	if f.matches(&certs[0]) || !f.matches(&certs[1]) {
		t.Error("index expired filter disagrees with the file provider")
	}
}

func TestCertStatusFilterRejectsUnknownValue(t *testing.T) {
	mux := trustTestMux(t, stubDiscoveryProvider{})
	if rec := getAuthed(mux, "/api/v1/certificates?status=pending"); rec.Code != http.StatusBadRequest {
		t.Errorf("status=pending = %d, want 400", rec.Code)
	}
	for _, s := range []string{"active", "expired", "revoked", "reissue_required"} {
		if rec := getAuthed(mux, "/api/v1/certificates?status="+s); rec.Code == http.StatusBadRequest {
			t.Errorf("status=%s rejected: %d %s", s, rec.Code, rec.Body.String())
		}
	}
}
