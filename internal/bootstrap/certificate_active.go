// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import "time"

// The one counting rule for "how many certificates do we have".
//
// An ACTIVE certificate is one that has not been revoked and has not been
// superseded by a renewal (renewal_status revoked / renewed). Revoked certificates cannot expire into an outage, be
// renewed or be migrated to a post-quantum algorithm, and a renewed
// predecessor has been superseded by its successor, so counting either in an
// estate total, an expiry timeline or a PQC/posture score only inflates the
// denominator (the successor is already counted). Expired and reissue_required
// certificates are still active here: they are exactly what the "expired"
// buckets and replacement work exist to surface. The per-CA "N certs" count
// (S-72) used to require renewal_status = 'active' and so dropped those too;
// it now follows this rule like every other surface.
//
// Every surface that labels a number "certificates" -- dashboard summary,
// per-CA counts, expiry timeline, crypto posture, PQC and compliance reports
// -- uses this rule. The inventory list is a record listing and still returns
// every row (revoked and superseded included; status filters select
// subsets). Revoked certificates are reported separately (dashboard
// `revoked`, the revocation-activity report). The SQL mirror of this rule is
// activeCertSQL.

// A discovered certificate whose every cloud resource was deleted at the
// source, and which no endpoint serves, is no longer active either
// (removed_at_source, W38-05): it cannot cause an outage where nothing uses
// it. It stays listed as a record, and is active again if found again.

// activeCertSQL is isActiveCertificate for the certificates table.
const activeCertSQL = "revoked_at IS NULL AND COALESCE(renewal_status, 'active') NOT IN ('revoked', 'renewed') AND removed_at_source IS NULL"

func isActiveCertificate(item *CertificateItem) bool {
	return item.RevokedAt == nil &&
		item.RenewalStatus != string(RenewalStatusRevoked) &&
		item.RenewalStatus != string(RenewalStatusRenewed) &&
		item.RemovedAtSource == ""
}

// Certificate list status filter values (?status=). They are derived states,
// not the renewal_status column: before this list existed, a value the hub did
// not know (the console offered "expired") was ignored and the whole inventory
// came back under an "Expired" filter.
const (
	certStatusActive          = "active"
	certStatusExpired         = "expired"
	certStatusRevoked         = "revoked"
	certStatusReissueRequired = "reissue_required"
)

func validCertStatusFilter(s string) bool {
	switch s {
	case certStatusActive, certStatusExpired, certStatusRevoked, certStatusReissueRequired:
		return true
	}
	return false
}

// matchesCertStatus is the one meaning of the list status filter, shared by
// the CA-backed index and the file provider. "active" keeps its existing
// meaning (not revoked), so an expired certificate is both active and expired:
// it still needs replacing, which is what the active-certificate rule above
// counts it for. "expired" is not revoked and past its notAfter.
func matchesCertStatus(item *CertificateItem, status string, now time.Time) bool {
	revoked := item.RevokedAt != nil
	switch status {
	case certStatusActive:
		return !revoked
	case certStatusRevoked:
		return revoked
	case certStatusExpired:
		if revoked {
			return false
		}
		until, err := time.Parse(time.RFC3339, item.ValidUntil)
		return err == nil && !now.Before(until)
	case certStatusReissueRequired:
		return item.RenewalStatus == string(RenewalStatusReissueRequired)
	}
	return false
}

// ownerFilterUnassigned is the only value of the list `owner` filter.
const ownerFilterUnassigned = "unassigned"

// unownedCertSQL is isUnownedCertificate for the certificates table: the
// dashboard count and the ?owner=unassigned list must be one definition
// (W22-24), so both build on the active-certificate rule.
const unownedCertSQL = activeCertSQL + " AND COALESCE(owner_team,'') = ''"

func isUnownedCertificate(item *CertificateItem) bool {
	return isActiveCertificate(item) && item.OwnerTeam == ""
}

// activeCertificates filters certs to the active ones, returning certs
// unchanged (no copy) when every certificate is active.
func activeCertificates(certs []CertificateItem) []CertificateItem {
	inactive := 0
	for i := range certs {
		if !isActiveCertificate(&certs[i]) {
			inactive++
		}
	}
	if inactive == 0 {
		return certs
	}
	out := make([]CertificateItem, 0, len(certs)-inactive)
	for i := range certs {
		if isActiveCertificate(&certs[i]) {
			out = append(out, certs[i])
		}
	}
	return out
}

// Short-lived leaves (W24-51). Service-mesh workload certificates live for
// hours and rotate constantly, so a cluster contributes hundreds of rows a
// day; counted in the dashboard headline they drown the certificates a person
// has to look after. The headline counts leave out active leaves whose whole
// lifetime is at most shortLivedMaxLifetime (48h, mesh_discovery_wiring.go)
// and report them as one short_lived number instead. Lifetime is fixed per
// certificate, so this never moves a row in or out over time. The rows stay
// in the inventory, the list and every report: this is a count-time filter,
// not an ingest one. Unowned keeps the full rule because it must equal the
// ?owner=unassigned list total.
const (
	shortLivedLeafSQLite   = "COALESCE(julianday(valid_until) - julianday(valid_from) <= 2.0, 0)"
	shortLivedLeafPostgres = "COALESCE(valid_until - valid_from <= INTERVAL '48 hours', FALSE)"
)

// revokedCertSQL selects the revoked subset reported alongside the active
// total. renewal_status = 'revoked' is honoured because the estate update path
// can write that status without a revoked_at timestamp. Superseded (renewed)
// certificates are neither active nor revoked.
const revokedCertSQL = "(revoked_at IS NOT NULL OR renewal_status = 'revoked')"
