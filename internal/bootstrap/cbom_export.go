// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"kryptkeeper/internal/cbom"
	"kryptkeeper/internal/keystore"
	"kryptkeeper/internal/logging"
)

// W6-05 (D-052/FR-P14): the cryptographic bill of materials. The export
// is CycloneDX 1.6 — field names grounded in the official
// CycloneDX/specification bom-1.6.schema.json, hand-built (no new
// dependency). Built from the LIVE providers on every call: always
// current, never cached.

// Aliases keep the hub's call sites unchanged; the model lives in internal/cbom.
type (
	cbomDocument              = cbom.Document
	cbomDependency            = cbom.Dependency
	cbomMetadata              = cbom.Metadata
	cbomComponent             = cbom.Component
	cbomProperty              = cbom.Property
	cbomCryptoProperties      = cbom.CryptoProperties
	cbomCertificateProperties = cbom.CertificateProperties
	cbomRelatedCryptoMaterial = cbom.RelatedCryptoMaterial
	cbomAlgorithmProperties   = cbom.AlgorithmProperties
	cbomProtocolProperties    = cbom.ProtocolProperties
)

func newCBOMSerialNumber() string                   { return cbom.NewSerialNumber() }
func algorithmAsset(name string) cbomComponent      { return cbom.AlgorithmComponent(name) }
func cbomProtocolType(protocol string) string       { return cbom.ProtocolType(protocol) }
func writeCBOM(w io.Writer, doc cbomDocument) error { return cbom.Write(w, doc) }

// BuildCBOM assembles the CBOM from the live inventory. Absent providers
// (nil) contribute nothing; a provider ERROR fails the export — a
// silently partial BOM would misrepresent the inventory.
func BuildCBOM(ctx context.Context, certs CertificateProvider, keys keystore.Store, discovery DiscoveryProvider) (cbomDocument, error) {
	return buildCBOMFor(ctx, AuthPrincipal{SuperAdmin: true}, certs, keys, discovery)
}

// buildCBOMFor is BuildCBOM scoped to a principal.
//
// pd scopes the inventory: a tenant-scoped principal gets only the certificates
// of its own tenant's CAs. Keys and discovered endpoints carry no tenant yet, so
// they are withheld from scoped callers (deny by default) instead of leaking
// other tenants' assets.
func buildCBOMFor(ctx context.Context, pd AuthPrincipal, certs CertificateProvider, keys keystore.Store, discovery DiscoveryProvider, crypto ...*CryptoInventoryService) (cbomDocument, error) {
	doc := cbomDocument{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: newCBOMSerialNumber(),
		Version:      1,
		Metadata:     cbomMetadata{Timestamp: time.Now().UTC().Format(time.RFC3339)},
		Components:   []cbomComponent{},
	}
	algorithms := map[string]bool{}
	// The schema cannot enforce bom-ref uniqueness; a repeated row (e.g. the
	// same fingerprint listed twice) is skipped rather than emitted twice.
	seenRefs := map[string]bool{}
	add := func(c cbomComponent) bool {
		if seenRefs[c.BOMRef] {
			return false
		}
		seenRefs[c.BOMRef] = true
		doc.Components = append(doc.Components, c)
		return true
	}

	if certs != nil {
		list, err := listAllCertificates(ctx, certs, CertificateListQuery{})
		if err != nil {
			return cbomDocument{}, fmt.Errorf("cbom: certificate inventory: %w", err)
		}
		for _, c := range filterCertificatesByTenant(ctx, activeTenantStore, pd, list.Items) {
			name := c.CommonName
			if name == "" {
				name = c.FingerprintSHA256
			}
			sigRef := ""
			if c.SignatureAlgorithm != "" {
				sigRef = "algorithm:" + c.SignatureAlgorithm
			}
			if !add(cbomComponent{
				Type:   "cryptographic-asset",
				BOMRef: "certificate:" + c.FingerprintSHA256,
				Name:   name,
				CryptoProperties: &cbomCryptoProperties{
					AssetType: "certificate",
					CertificateProperties: &cbomCertificateProperties{
						SubjectName:       c.SubjectDN,
						IssuerName:        c.IssuerDN,
						NotValidBefore:    c.ValidFrom,
						NotValidAfter:     c.ValidUntil,
						CertificateFormat: "X.509",

						SignatureAlgorithmRef: sigRef,
					},
				},
				Properties: []cbomProperty{
					{Name: "kryptkeeper:public-key-algorithm", Value: orUnknown(c.PublicKeyAlgorithm)},
					{Name: "kryptkeeper:signature-algorithm", Value: orUnknown(c.SignatureAlgorithm)},
					{Name: "kryptkeeper:key-size-bits", Value: strconv.Itoa(c.KeySizeBits)},
					{Name: "kryptkeeper:pqc-readiness", Value: orUnknown(c.PQCReadiness)},
				},
			}) {
				continue
			}
			if c.SignatureAlgorithm != "" {
				algorithms[c.SignatureAlgorithm] = true
			}
			if c.PublicKeyAlgorithm != "" {
				algorithms[c.PublicKeyAlgorithm] = true
			}
		}
	}

	if keys != nil && tenantBypass(pd) {
		metas, err := keys.List()
		if err != nil {
			return cbomDocument{}, fmt.Errorf("cbom: key inventory: %w", err)
		}
		for _, m := range metas {
			size := 0
			switch m.Algorithm {
			case keystore.RSA2048:
				size = 2048
			case keystore.RSA3072:
				size = 3072
			case keystore.RSA4096:
				size = 4096
			}
			// Metadata only — never key material.
			add(cbomComponent{
				Type:   "cryptographic-asset",
				BOMRef: "key:" + m.ID,
				Name:   m.ID,
				CryptoProperties: &cbomCryptoProperties{
					AssetType: "related-crypto-material",
					RelatedCryptoMaterial: &cbomRelatedCryptoMaterial{
						Type:         "private-key",
						ID:           m.ID,
						Size:         size,
						CreationDate: m.CreatedAt,
					},
				},
			})
			algorithms[string(m.Algorithm)] = true
		}
	}

	if discovery != nil {
		eps, err := discovery.ListEndpoints(withDiscoveryScope(ctx, pd), DiscoveryEndpointQuery{})
		if err != nil {
			return cbomDocument{}, fmt.Errorf("cbom: discovery inventory: %w", err)
		}
		for _, ep := range eps.Endpoints {
			add(cbomComponent{
				Type:   "cryptographic-asset",
				BOMRef: fmt.Sprintf("protocol:%s:%d", ep.Hostname, ep.Port),
				Name:   fmt.Sprintf("%s:%d", ep.Hostname, ep.Port),
				CryptoProperties: &cbomCryptoProperties{
					AssetType: "protocol",
					ProtocolProperties: &cbomProtocolProperties{
						Type: cbomProtocolType(ep.Protocol),
					},
				},
			})
		}
	}

	if len(crypto) > 0 && crypto[0] != nil {
		comps, deps, err := cryptoCBOM(ctx, crypto[0], cryptoScope(pd))
		if err != nil {
			return cbomDocument{}, fmt.Errorf("cbom: crypto inventory: %w", err)
		}
		for _, c := range comps {
			add(c)
		}
		doc.Dependencies = deps
	}
	for name := range algorithms {
		add(algorithmAsset(name))
	}
	return doc, nil
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// RegisterCBOMHandlers mounts GET /api/v1/cbom — the always-current
// CycloneDX export.
func RegisterCBOMHandlers(mux *http.ServeMux, auth *Authenticator, certs CertificateProvider, keys keystore.Store, discovery DiscoveryProvider, auditProvider AuditProvider, crypto ...*CryptoInventoryService) {
	mux.HandleFunc("/api/v1/cbom", func(w http.ResponseWriter, r *http.Request) {
		pd, err := auth.AuthenticatePrincipalDetails(r, time.Now())
		if err != nil {
			emitAuditEvent(r, auditProvider, "", "cbom.export", "cbom", "-", AuditOutcomeDenied)
			writeUnauthorized(w)
			return
		}
		if r.Method != http.MethodGet {
			writeMethodNotAllowed(w, http.MethodGet)
			return
		}
		doc, err := buildCBOMFor(r.Context(), pd, certs, keys, discovery, crypto...)
		if err != nil {
			emitAuditEvent(r, auditProvider, pd.ID, "cbom.export", "cbom", "-", AuditOutcomeFailure)
			writeServiceUnavailable(w, "cbom export failed")
			return
		}
		emitAuditEventDetail(r, auditProvider, pd.ID, "cbom.export", "cbom", doc.SerialNumber, AuditOutcomeSuccess,
			fmt.Sprintf(`{"components":%d}`, len(doc.Components)))
		w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
		w.WriteHeader(http.StatusOK)
		if err := writeCBOM(w, doc); err != nil {
			// Header already sent: the audit row above stands; no second status.
			logging.Infof("cbom: write after header failed: %v", err)
		}
	})
}
