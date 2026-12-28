// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"kryptkeeper/internal/logging"
)

// CertificateCloudLocation is one cloud resource a certificate was found in
// (certificate_cloud_resources, W38-05). Until now it was only in the database
// and the scan summary; the certificate page shows it so an operator can find
// the ACM, Key Vault or Certificate Manager entry to fix.
type CertificateCloudLocation struct {
	Provider        string `json:"provider"`
	Account         string `json:"account"`
	Region          string `json:"region"`
	ResourceID      string `json:"resource_id"`
	Status          string `json:"status"`
	InUse           bool   `json:"in_use"`
	FirstSeenAt     string `json:"first_seen_at"`
	LastSeenAt      string `json:"last_seen_at"`
	CurrentlyActive bool   `json:"currently_active"`
	RemovedAt       string `json:"removed_at,omitempty"`
}

// certificateCloudLocator is implemented by the DB-backed certificate
// provider; the file-backed one has no cloud links and answers an empty list.
type certificateCloudLocator interface {
	CertificateCloudLocations(ctx context.Context, fingerprint, tenant string, filter bool) ([]CertificateCloudLocation, error)
}

// CertificateCloudLocations lists the links of fingerprint. With filter set
// only the links tenant's own scans wrote are returned: the certificate row
// is shared, but which accounts hold it is tenant data.
func (p *caCertificateProvider) CertificateCloudLocations(ctx context.Context, fingerprint, tenant string, filter bool) ([]CertificateCloudLocation, error) {
	if p.db == nil {
		return nil, nil
	}
	q := `SELECT provider, account, region, resource_id, status, in_use, first_seen_at, last_seen_at,
	             currently_active, COALESCE(removed_at, '')
	      FROM certificate_cloud_resources WHERE fingerprint_sha256 = ?`
	args := []any{fingerprint}
	if filter {
		q += ` AND tenant = ?`
		args = append(args, tenant)
	}
	q += ` ORDER BY currently_active DESC, provider, account, region, resource_id`
	if p.postgres {
		q = rebindPostgres(q)
	}
	rows, err := p.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CertificateCloudLocation{}
	for rows.Next() {
		var l CertificateCloudLocation
		if err := rows.Scan(&l.Provider, &l.Account, &l.Region, &l.ResourceID, &l.Status, &l.InUse,
			&l.FirstSeenAt, &l.LastSeenAt, &l.CurrentlyActive, &l.RemovedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// registerCertificateCloudLocationsHandler mounts
// GET /api/v1/certificates/{fingerprint}/cloud-locations. Access follows the
// certificate itself (authorizeCertificateResourceAccess); the links are then
// cut to the principal's tenant unless it bypasses tenant filtering.
func registerCertificateCloudLocationsHandler(mux *http.ServeMux, auth *Authenticator, provider CertificateProvider, auditProvider AuditProvider) {
	const action = "certificate.cloud_locations"
	mux.HandleFunc("GET /api/v1/certificates/{fingerprint}/cloud-locations", func(w http.ResponseWriter, r *http.Request) {
		pd, err := auth.AuthenticatePrincipalDetails(r, time.Now())
		if err != nil {
			emitAuditEvent(r, auditProvider, "", action, "certificate", "fingerprint", AuditOutcomeDenied)
			writeUnauthorized(w)
			return
		}
		fp := strings.TrimSpace(r.PathValue("fingerprint"))
		item, err := authorizeCertificateResourceAccess(r.Context(), provider, pd, fp)
		if err != nil {
			switch {
			case errors.Is(err, errCertificateNotFound):
				emitAuditEvent(r, auditProvider, pd.ID, action, "certificate", fp, AuditOutcomeFailure)
				writeNotFound(w, "certificate not found")
			case errors.Is(err, errCertificateTeamScopeForbidden):
				denyCertificateAccess(w, r, auditProvider, pd.ID, action, fp, "team_id", item.TeamID, "team_scope_mismatch", certificateTeamScopeDeniedMessage)
			case errors.Is(err, errCertificateTenantForbidden):
				denyCertificateAccess(w, r, auditProvider, pd.ID, action, fp, "ca_id", item.CAID, "tenant_visibility", certificateCATenantDeniedMessage)
			default:
				emitAuditEvent(r, auditProvider, pd.ID, action, "certificate", fp, AuditOutcomeFailure)
				logging.Warnf("certificate cloud locations unavailable: %v", err)
				writeServiceUnavailable(w, "certificate cloud locations unavailable")
			}
			return
		}
		locations := []CertificateCloudLocation{}
		if cl, ok := provider.(certificateCloudLocator); ok {
			got, err := cl.CertificateCloudLocations(r.Context(), fp, discoveryTenantValue(pd.Tenant), !tenantBypass(pd))
			if err != nil {
				emitAuditEvent(r, auditProvider, pd.ID, action, "certificate", fp, AuditOutcomeFailure)
				logging.Warnf("certificate cloud locations unavailable: %v", err)
				writeServiceUnavailable(w, "certificate cloud locations unavailable")
				return
			}
			locations = got
		}
		emitAuditEvent(r, auditProvider, pd.ID, action, "certificate", fp, AuditOutcomeSuccess)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"fingerprint_sha256": fp,
			"removed_at_source":  item.RemovedAtSource,
			"locations":          locations,
		}})
	})
}
