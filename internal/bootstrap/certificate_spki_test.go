// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"kryptkeeper/internal/cloudinventory"
	"kryptkeeper/internal/discovery/scanner"
	"kryptkeeper/internal/spki"
)

// W42-11 (D-346): every path that writes a certificate row fills spki_sha256,
// and a row written before 1.4 fills when it is next seen with its DER at hand.

func storedSPKI(t *testing.T, db *sql.DB, postgres bool, fingerprint string) sql.NullString {
	t.Helper()
	var h sql.NullString
	if err := db.QueryRow(pgq(postgres, `SELECT spki_sha256 FROM certificates WHERE fingerprint_sha256 = ?`), fingerprint).Scan(&h); err != nil {
		t.Fatalf("read spki_sha256 of %s: %v", fingerprint, err)
	}
	return h
}

func TestIssuancePathsFillSPKI(t *testing.T) {
	db := setupIntegrationDB(t)
	provider, engine := newIntegrationCAProvider(t, db)
	ctx := context.Background()
	caID := getFirstCAID(t, engine)

	// API issuance (writeCertToDB).
	issued, err := provider.IssueCertificate(ctx, CertificateIssueRequest{
		CAID: caID, CSRPEM: generateTestCSRPEM(t, "spki.example.com", "spki.example.com"), TemplateID: "file-backed-default", TeamID: "team-spki",
	})
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	got := storedSPKI(t, db, false, issued.FingerprintSHA256)
	if !got.Valid || len(got.String) != 64 {
		t.Fatalf("an issued certificate must carry its key hash: %+v", got)
	}
	var certPEM sql.NullString
	if err := db.QueryRow(`SELECT raw_cert_b64 FROM certificates WHERE fingerprint_sha256 = ?`, issued.FingerprintSHA256).Scan(&certPEM); err != nil {
		t.Fatal(err)
	}
	if want := spki.FromCertificatePEM([]byte(certPEM.String)); got.String != want {
		t.Fatalf("stored hash %s, want %s", got.String, want)
	}

	// ACME, EST and SCEP all record through RecordIssuedCertificate.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(4242), Subject: pkix.Name{CommonName: "recorded.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	recorder, ok := provider.(interface {
		RecordIssuedCertificate(context.Context, string, *x509.Certificate, []byte, string) error
	})
	if !ok {
		t.Fatal("the provider no longer records issued certificates")
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := recorder.RecordIssuedCertificate(ctx, caID, leaf, chain, "acme"); err != nil {
		t.Fatalf("record: %v", err)
	}
	if h := storedSPKI(t, db, false, fingerprintOf(leaf)); !h.Valid || h.String != spki.FromCertificate(leaf) {
		t.Fatalf("a recorded (ACME/EST/SCEP) certificate must carry its key hash: %+v", h)
	}
}

func TestDiscoveryUpsertFillsSPKI(t *testing.T) {
	for _, postgres := range []bool{false, true} {
		name := "sqlite"
		if postgres {
			name = "postgres"
		}
		t.Run(name, func(t *testing.T) {
			store, db := migratedLinkStore(t, postgres)
			ctx := context.Background()
			plain := newSelfSignedForDiscovery(t, "plain.example.com")
			managed := newSelfSignedForDiscovery(t, "managed.example.com")

			scan := func(c *x509.Certificate, host string) {
				t.Helper()
				if _, err := store.upsertScanResults(ctx, []scanner.DiscoveredEndpoint{discoveredFromX509(c, host)}); err != nil {
					t.Fatalf("upsert: %v", err)
				}
			}
			scan(plain, "10.0.0.1")
			scan(managed, "10.0.0.2")
			for _, c := range []*x509.Certificate{plain, managed} {
				if h := storedSPKI(t, db, postgres, fingerprintOf(c)); !h.Valid || h.String != spki.FromCertificate(c) {
					t.Fatalf("a discovered certificate must carry its key hash: %+v", h)
				}
			}

			// Rows written before 1.4 have no hash; the next sighting fills it,
			// for a managed row too (its conflict update is otherwise gated off).
			if _, err := db.Exec(pgq(postgres, `UPDATE certificates SET spki_sha256 = NULL WHERE fingerprint_sha256 IN (?, ?)`),
				fingerprintOf(plain), fingerprintOf(managed)); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(pgq(postgres, `UPDATE certificates SET management_state = 'managed', risk_score = 7 WHERE fingerprint_sha256 = ?`), fingerprintOf(managed)); err != nil {
				t.Fatal(err)
			}
			scan(plain, "10.0.0.1")
			scan(managed, "10.0.0.2")
			for _, c := range []*x509.Certificate{plain, managed} {
				if h := storedSPKI(t, db, postgres, fingerprintOf(c)); !h.Valid || h.String != spki.FromCertificate(c) {
					t.Fatalf("an unfilled row must fill when next seen: %+v", h)
				}
			}
			var score int
			if err := db.QueryRow(pgq(postgres, `SELECT risk_score FROM certificates WHERE fingerprint_sha256 = ?`), fingerprintOf(managed)).Scan(&score); err != nil || score != 7 {
				t.Fatalf("filling the hash must not rewrite a managed row's other facts: score=%d err=%v", score, err)
			}
		})
	}
}

func TestCloudImportFillsSPKI(t *testing.T) {
	e := newCloudImportEnv(t)
	real := newSelfSignedForDiscovery(t, "real.example.com")
	managed := newSelfSignedForDiscovery(t, "hub.example.com")
	if _, err := e.db.Exec(`INSERT INTO certificates
		(fingerprint_sha256, serial_number, subject_dn, common_name, subject_alt_names, issuer_dn,
		 valid_from, valid_until, public_key_algorithm, signature_algorithm, risk_score, risk_flags,
		 raw_cert_b64, updated_at, source, origin, management_state)
		VALUES (?, '1', 'CN=hub.example.com', 'hub.example.com', '[]', 'CN=Hub', '2026-01-01T00:00:00Z', '2030-01-01T00:00:00Z',
		        'ECDSA', 'ECDSA-SHA256', 0, '[]', NULL, '2026-01-01T00:00:00Z', 'api', 'internal', 'managed')`, fingerprintOf(managed)); err != nil {
		t.Fatal(err)
	}
	e.listed = []cloudinventory.CloudCertificate{
		acmCert("real", "real.example.com", certPEMText(real), true),
		acmCert("meta", "meta.example.com", "", true),
		acmCert("hub", "hub.example.com", certPEMText(managed), true),
	}
	e.scan("")
	if h := storedSPKI(t, e.db, false, fingerprintOf(real)); !h.Valid || h.String != spki.FromCertificate(real) {
		t.Fatalf("a cloud certificate with a body must carry its key hash: %+v", h)
	}
	if h := storedSPKI(t, e.db, false, fingerprintOf(managed)); !h.Valid || h.String != spki.FromCertificate(managed) {
		t.Fatalf("a managed row seen in the cloud must fill: %+v", h)
	}
	var unhashed int
	if err := e.db.QueryRow(`SELECT COUNT(*) FROM certificates WHERE source = 'discovery_cloud' AND spki_sha256 IS NULL`).Scan(&unhashed); err != nil || unhashed != 1 {
		t.Fatalf("exactly the metadata-only row stays NULL: %d %v", unhashed, err)
	}
}
