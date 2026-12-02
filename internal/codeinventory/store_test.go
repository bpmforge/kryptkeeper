// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codeinventory

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	"kryptkeeper/internal/cryptoinventory"
	kkdb "kryptkeeper/internal/db"
	"kryptkeeper/internal/spki"
)

type env struct {
	db       *sql.DB
	postgres bool
	store    *Store
	inv      *cryptoinventory.Store
}

// forEachEngine runs a test on SQLite and, when a disposable Postgres is
// configured, on Postgres, both built from the real migrations.
func forEachEngine(t *testing.T, test func(t *testing.T, e *env)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) {
		db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "code.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		if err := kkdb.RunMigrations(db, "sqlite"); err != nil {
			t.Fatalf("migrate sqlite: %v", err)
		}
		inv := cryptoinventory.NewStore(db, false)
		test(t, &env{db: db, store: NewStore(db, false, inv), inv: inv})
	})
	t.Run("postgres", func(t *testing.T) {
		dsn := os.Getenv("KRYPTKEEPER_TEST_POSTGRES_DSN")
		if dsn == "" {
			t.Skip("KRYPTKEEPER_TEST_POSTGRES_DSN not set — skipping live Postgres integration test")
		}
		u, err := url.Parse(dsn)
		if err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
			t.Fatalf("refusing to reset a database whose name lacks \"test\"")
		}
		db, err := sql.Open("pgx", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		if _, err := db.Exec(`DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;`); err != nil {
			t.Fatalf("reset postgres schema: %v", err)
		}
		if err := kkdb.RunMigrations(db, "postgres"); err != nil {
			t.Fatalf("migrate postgres: %v", err)
		}
		inv := cryptoinventory.NewStore(db, true)
		test(t, &env{db: db, postgres: true, store: NewStore(db, true, inv), inv: inv})
	})
}

func (e *env) q(query string) string { return e.store.q(query) }

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// testKey returns a fresh key's SPKI hash and a certificate (DER) for it. The
// private key never leaves this function.
func testKey(t *testing.T) (hash string, der []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "code scan test"},
		NotBefore:    t0.Add(-time.Hour),
		NotAfter:     t0.Add(24 * time.Hour),
	}
	der, err = x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	h, err := spki.FromPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return h, der
}

type certRow struct {
	fingerprint string
	caID        string // "" for none
	spki        string // "" stores NULL
	body        string // raw_cert_b64
	validUntil  time.Time
	revoked     bool
}

func (e *env) insertCert(t *testing.T, c certRow) {
	t.Helper()
	if c.validUntil.IsZero() {
		c.validUntil = t0.Add(24 * time.Hour)
	}
	var ca, sp, body, revoked any
	if c.caID != "" {
		ca = c.caID
	}
	if c.spki != "" {
		sp = c.spki
	}
	if c.body != "" {
		body = c.body
	}
	if c.revoked {
		revoked = t0.Add(-time.Hour).Format(time.RFC3339)
	}
	if _, err := e.db.Exec(e.q(`INSERT INTO certificates (fingerprint_sha256, serial_number, subject_dn, issuer_dn, ca_id,
		valid_from, valid_until, public_key_algorithm, signature_algorithm, spki_sha256, raw_cert_b64, revoked_at)
		VALUES (?, ?, 'CN=x', 'CN=ca', ?, ?, ?, 'ECDSA', 'ecdsa-with-SHA256', ?, ?, ?)`),
		c.fingerprint, c.fingerprint, ca, t0.Add(-48*time.Hour).Format(time.RFC3339), c.validUntil.Format(time.RFC3339),
		sp, body, revoked); err != nil {
		t.Fatalf("insert certificate %s: %v", c.fingerprint, err)
	}
}

func (e *env) insertCA(t *testing.T, caID string) {
	t.Helper()
	if _, err := e.db.Exec(e.q(`INSERT INTO certificate_authorities (id, name, display_name, type, key_storage_type, status)
		VALUES (?, ?, ?, 'root', 'software', 'active')`), caID, "ca-"+caID[:4], "CA "+caID[:4]); err != nil {
		t.Fatalf("insert CA: %v", err)
	}
}

func (e *env) mapCA(t *testing.T, caID, tenant string) {
	t.Helper()
	e.insertCA(t, caID)
	if _, err := e.db.Exec(e.q(`INSERT INTO tenants (id, name, created_at) VALUES (?, ?, '2026-12-01T00:00:00Z') ON CONFLICT DO NOTHING`), tenant, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Exec(e.q(`INSERT INTO ca_tenants (ca_id, tenant_id) VALUES (?, ?)`), caID, tenant); err != nil {
		t.Fatal(err)
	}
}

const (
	caAcme   = "11111111-1111-1111-1111-111111111111"
	caGlobex = "22222222-2222-2222-2222-222222222222"
	caNone   = "33333333-3333-3333-3333-333333333333"
)

func finding(fp, code string) FindingInput {
	return FindingInput{
		Fingerprint: fp, Code: code, RuleID: "KK0001", Severity: "high", Confidence: "high", Path: "src/" + fp + ".go",
		Line: 10, Language: "go", Algorithm: "MD5", Subtype: SubtypeAPICall, New: true,
	}
}

func scan(repo string, findings ...FindingInput) ScanInput {
	return ScanInput{
		Tenant: "acme", APIKeyID: "key-1", Repository: repo, Commit: "abc123", Ref: "refs/heads/main", DefaultBranch: true,
		ScannerVersion: "1.4.0", RulesetVersion: "2026-12", Profile: "nist-2030", Findings: findings, At: t0,
	}
}

func (e *env) ingest(t *testing.T, in ScanInput) ScanRecord {
	t.Helper()
	rec, err := e.store.Ingest(context.Background(), in)
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	return rec
}

func (e *env) assets(t *testing.T, tenant string, retired bool) map[string]cryptoinventory.Asset {
	t.Helper()
	list, err := e.inv.List(context.Background(), cryptoinventory.Filter{
		Scope: cryptoinventory.Scope{Tenant: tenant}, Kind: cryptoinventory.KindCodeUsage, IncludeRetired: retired,
	})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]cryptoinventory.Asset{}
	for _, a := range list {
		out[a.NativeID] = a
	}
	return out
}

func (e *env) scanCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.db.QueryRow(`SELECT COUNT(*) FROM code_scans`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

const repoA = "github.com/acme/app"

func TestDefaultBranchUpsertsAndRetires(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		first := e.ingest(t, scan(repoA, finding("fp1", cryptoinventory.CodeBrokenHash), finding("fp2", cryptoinventory.CodeBrokenCipher)))
		if first.Outcome != OutcomeApplied || first.Stats.Added != 2 || first.Stats.Retired != 0 {
			t.Fatalf("first scan: %+v", first)
		}
		src, err := e.inv.GetSource(context.Background(), cryptoinventory.Scope{Tenant: "acme"}, first.SourceID)
		if err != nil {
			t.Fatal(err)
		}
		if src.Provider != cryptoinventory.ProviderRepository || src.Name != repoA || src.Enabled || src.ScheduleMinutes != 0 || src.CredentialRef != "" {
			t.Fatalf("repository source: %+v", src)
		}
		if cryptoinventory.Due(src, t0.Add(1000*time.Hour)) {
			t.Fatal("the scheduler must skip a repository source")
		}

		// The same finding again updates in place; the missing one retires.
		changed := finding("fp1", cryptoinventory.CodeBrokenHash)
		changed.Line = 99
		second := e.ingest(t, scan(repoA, changed))
		if second.SourceID != first.SourceID || second.Stats.Added != 0 || second.Stats.Retired != 1 {
			t.Fatalf("second scan: %+v", second)
		}
		active := e.assets(t, "acme", false)
		if len(active) != 1 || active["fp1"].Name != "src/fp1.go:99" {
			t.Fatalf("active assets: %+v", active)
		}
		if all := e.assets(t, "acme", true); len(all) != 2 || all["fp2"].CurrentlyActive {
			t.Fatalf("a retired finding must stay listed as retired: %+v", all)
		}

		// A finding that comes back is active again, not duplicated.
		third := e.ingest(t, scan(repoA, changed, finding("fp2", cryptoinventory.CodeBrokenCipher)))
		if third.Stats.Added != 0 || len(e.assets(t, "acme", false)) != 2 {
			t.Fatalf("third scan: %+v", third)
		}
		attrs := e.assets(t, "acme", false)["fp1"].Attributes
		for _, k := range []string{"finding_code", "rule_id", "severity", "confidence", "path", "line", "language", "mode", "curve",
			"spki_sha256", "suppressed", "suppression_reason"} {
			if _, ok := attrs[k]; !ok {
				t.Errorf("attribute %s missing", k)
			}
		}
	})
}

func TestPartialScanRetiresNothing(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		e.ingest(t, scan(repoA, finding("fp1", cryptoinventory.CodeBrokenHash), finding("fp2", cryptoinventory.CodeBrokenCipher)))
		in := scan(repoA, finding("fp1", cryptoinventory.CodeBrokenHash), finding("fp3", cryptoinventory.CodeStaticIV))
		in.Partial = true
		rec := e.ingest(t, in)
		if rec.Outcome != OutcomePartial || rec.Stats.Retired != 0 || !rec.Stats.Partial || rec.Stats.Added != 1 {
			t.Fatalf("partial scan: %+v", rec)
		}
		if got := e.assets(t, "acme", false); len(got) != 3 {
			t.Fatalf("a partial scan must retire nothing, got %d active", len(got))
		}
	})
}

func TestOtherRefOnlyAddsScanRecord(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		e.ingest(t, scan(repoA, finding("fp1", cryptoinventory.CodeBrokenHash)))
		in := scan(repoA, finding("fp9", cryptoinventory.CodeStaticIV), finding("fp1", cryptoinventory.CodeBrokenHash))
		in.DefaultBranch, in.Ref, in.At = false, "refs/heads/feature", t0.Add(time.Minute)
		in.Findings[1].New = false
		rec := e.ingest(t, in)
		if rec.Outcome != OutcomeRecorded || rec.Stats != (cryptoinventory.Stats{}) {
			t.Fatalf("feature scan: %+v", rec)
		}
		if got := e.assets(t, "acme", true); len(got) != 1 || got["fp1"].NativeID == "" || got["fp9"].NativeID != "" {
			t.Fatalf("a feature-branch scan must not touch assets: %+v", got)
		}
		scans, err := e.store.Scans(context.Background(), cryptoinventory.Scope{Tenant: "acme"}, rec.SourceID, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(scans) != 2 || scans[0].ID != rec.ID || scans[0].Outcome != OutcomeRecorded || scans[0].Ref != "refs/heads/feature" ||
			!slices.Equal(scans[0].NewFingerprints, []string{"fp9"}) || scans[0].FindingsTotal != 2 || scans[0].FindingsNew != 1 ||
			scans[0].Counts["high"] != 2 || scans[0].APIKeyID != "key-1" {
			t.Fatalf("scan records: %+v", scans)
		}
		if scans[1].Outcome != OutcomeApplied {
			t.Fatalf("the default-branch scan is second: %+v", scans[1])
		}
		repos, err := e.store.Repositories(context.Background(), cryptoinventory.Scope{Tenant: "acme"})
		if err != nil || len(repos) != 1 || repos[0].Name != repoA || repos[0].LastScan == nil || repos[0].LastScan.ID != rec.ID {
			t.Fatalf("repositories: %+v %v", repos, err)
		}
	})
}

func TestNewFingerprintsAreCapped(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		var fs []FindingInput
		for i := range maxNewFingerprints + 5 {
			fs = append(fs, finding("fp"+string(rune('a'+i%26))+strings.Repeat("x", i/26), cryptoinventory.CodeBrokenHash))
		}
		in := scan(repoA, fs...)
		in.DefaultBranch = false
		rec := e.ingest(t, in)
		if len(rec.NewFingerprints) != maxNewFingerprints || rec.FindingsNew != maxNewFingerprints+5 {
			t.Fatalf("cap: %d listed, %d new", len(rec.NewFingerprints), rec.FindingsNew)
		}
	})
}

func keyFinding(fp, hash string) FindingInput {
	f := finding(fp, cryptoinventory.CodePrivateKeyCommitted)
	f.Subtype, f.SPKISHA256, f.Algorithm, f.KeyBits = SubtypePrivateKey, hash, "ECDSA", 256
	return f
}

func TestCommittedKeyMatchesTenantCertificate(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		hash, _ := testKey(t)
		e.mapCA(t, caAcme, "acme")
		e.insertCert(t, certRow{fingerprint: "certacme00000001", caID: caAcme, spki: hash})
		e.insertCert(t, certRow{fingerprint: "certacme00000002", caID: caAcme, spki: hash, revoked: true})
		e.insertCert(t, certRow{fingerprint: "certacme00000003", caID: caAcme, spki: hash, validUntil: t0.Add(-time.Hour)})

		// The same key file also raises a quantum-vulnerable note carrying the
		// key hash; only the committed-key finding is raised and linked.
		qv := finding("keyqv", cryptoinventory.CodeQuantumVulnerable)
		qv.Severity, qv.SPKISHA256 = "info", hash
		rec := e.ingest(t, scan(repoA, keyFinding("keyfp", hash), finding("other", cryptoinventory.CodeBrokenHash), qv))
		if rec.KeyMatches != 1 {
			t.Fatalf("key matches: %d", rec.KeyMatches)
		}
		a := e.assets(t, "acme", false)["keyfp"]
		if a.Attributes["severity"] != "critical" || a.Attributes["key_match"] != cryptoinventory.KeyMatched {
			t.Fatalf("matched key attributes: %+v", a.Attributes)
		}
		ids, _ := a.Attributes["matched_certificate_ids"].([]any)
		if len(ids) != 1 || ids[0] != "certacme00000001" {
			t.Fatalf("a revoked or expired certificate must not match: %v", a.Attributes["matched_certificate_ids"])
		}
		rels, err := e.inv.Relations(context.Background(), cryptoinventory.Scope{Tenant: "acme"}, a.ID)
		if err != nil || len(rels) != 1 || rels[0].Relation != cryptoinventory.RelationSameKeyAs ||
			rels[0].ToType != cryptoinventory.TypeCertificate || rels[0].ToID != "certacme00000001" {
			t.Fatalf("same_key_as relation: %+v %v", rels, err)
		}
		found := cryptoinventory.Evaluate(a, cryptoinventory.EvalContext{Now: t0})
		if len(found) != 1 || found[0].Code != cryptoinventory.CodePrivateKeyCommitted || found[0].Severity != cryptoinventory.SeverityCritical || !found[0].Today {
			t.Fatalf("finding: %+v", found)
		}
		if other := e.assets(t, "acme", false)["other"]; other.Attributes["key_match"] != nil {
			t.Fatalf("a finding without a key must carry no key_match: %+v", other.Attributes)
		}
		if q := e.assets(t, "acme", false)["keyqv"]; q.Attributes["severity"] != "info" || q.Attributes["key_match"] != nil {
			t.Fatalf("only the committed-key finding is raised by a match: %+v", q.Attributes)
		}

		// The next full scan without the key retires the finding and its relation.
		e.ingest(t, scan(repoA, finding("other", cryptoinventory.CodeBrokenHash)))
		if rels, _ := e.inv.Relations(context.Background(), cryptoinventory.Scope{Tenant: "acme"}, ""); len(rels) != 0 {
			t.Fatalf("the relation must retire with the finding: %+v", rels)
		}
	})
}

func TestUnmatchedKeysSayNotMatched(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		hash, _ := testKey(t)
		e.mapCA(t, caAcme, "acme")
		// A certificate whose hash was never filled is not compared and cannot
		// make the key "matched" or prove there is "no match".
		e.insertCert(t, certRow{fingerprint: "certnull00000001", caID: caAcme})
		rec := e.ingest(t, scan(repoA, keyFinding("keyfp", hash)))
		a := e.assets(t, "acme", false)["keyfp"]
		if rec.KeyMatches != 0 || a.Attributes["key_match"] != cryptoinventory.KeyNotMatched || a.Attributes["severity"] != "high" {
			t.Fatalf("unmatched key: matches=%d %+v", rec.KeyMatches, a.Attributes)
		}
		if rels, _ := e.inv.Relations(context.Background(), cryptoinventory.Scope{All: true}, ""); len(rels) != 0 {
			t.Fatalf("unexpected relations: %+v", rels)
		}
		// A committed certificate (public) is never matched as a leaked key.
		cert := finding("certfp", cryptoinventory.CodeQuantumVulnerable)
		cert.Subtype, cert.SPKISHA256 = SubtypeCertificate, hash
		e.insertCert(t, certRow{fingerprint: "certfill0000001", caID: caAcme, spki: hash})
		e.ingest(t, scan(repoA, cert))
		if got := e.assets(t, "acme", false)["certfp"].Attributes; got["key_match"] != nil || got["severity"] != "high" {
			t.Fatalf("a certificate finding must not be matched: %+v", got)
		}
	})
}

func TestUnfilledCertificateFillsFromItsBody(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		hash, der := testKey(t)
		e.mapCA(t, caAcme, "acme")
		pemBody := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		e.insertCert(t, certRow{fingerprint: "certpem000000001", caID: caAcme, body: pemBody})
		e.insertCert(t, certRow{fingerprint: "certder000000001", caID: caAcme, body: base64.StdEncoding.EncodeToString(der)})
		e.insertCert(t, certRow{fingerprint: "certbad000000001", caID: caAcme, body: "not a certificate"})
		rec := e.ingest(t, scan(repoA, keyFinding("keyfp", hash)))
		if rec.KeyMatches != 1 {
			t.Fatalf("a pre-1.4 certificate must be matched after its hash is filled: %d", rec.KeyMatches)
		}
		a := e.assets(t, "acme", false)["keyfp"]
		ids, _ := a.Attributes["matched_certificate_ids"].([]any)
		if len(ids) != 2 {
			t.Fatalf("matched ids: %v", ids)
		}
		var bad sql.NullString
		if err := e.db.QueryRow(e.q(`SELECT spki_sha256 FROM certificates WHERE fingerprint_sha256 = ?`), "certbad000000001").Scan(&bad); err != nil || bad.String != "" || !bad.Valid {
			t.Fatalf("an unparseable body is marked, not left to be read again: %+v %v", bad, err)
		}
	})
}

func TestTenantsNeverMatchEachOther(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		hash, _ := testKey(t)
		e.mapCA(t, caAcme, "acme")
		e.mapCA(t, caGlobex, "globex")
		// Globex holds the certificate; acme uploads the key.
		e.insertCert(t, certRow{fingerprint: "certglobex000001", caID: caGlobex, spki: hash})
		// An unmapped CA is the default tenant's.
		e.insertCA(t, caNone)
		e.insertCert(t, certRow{fingerprint: "certdefault00001", caID: caNone, spki: hash})

		rec := e.ingest(t, scan(repoA, keyFinding("keyfp", hash)))
		a := e.assets(t, "acme", false)["keyfp"]
		if rec.KeyMatches != 0 || a.Attributes["key_match"] != cryptoinventory.KeyNotMatched {
			t.Fatalf("acme matched another tenant's certificate: %+v", a.Attributes)
		}
		if rels, _ := e.inv.Relations(context.Background(), cryptoinventory.Scope{All: true}, ""); len(rels) != 0 {
			t.Fatalf("unexpected relations: %+v", rels)
		}

		// Globex uploads the same key: it matches its own certificate only.
		in := scan("github.com/globex/app", keyFinding("keyfp", hash))
		in.Tenant = "globex"
		rec = e.ingest(t, in)
		ga := e.assets(t, "globex", false)["keyfp"]
		ids, _ := ga.Attributes["matched_certificate_ids"].([]any)
		if rec.KeyMatches != 1 || len(ids) != 1 || ids[0] != "certglobex000001" {
			t.Fatalf("globex matches: %d %v", rec.KeyMatches, ids)
		}

		// The default tenant ("default" or "") gets the unmapped CA's certificate.
		in = scan("github.com/default/app", keyFinding("keyfp", hash))
		in.Tenant = "default"
		rec = e.ingest(t, in)
		da := e.assets(t, "", false)["keyfp"]
		ids, _ = da.Attributes["matched_certificate_ids"].([]any)
		if rec.KeyMatches != 1 || len(ids) != 1 || ids[0] != "certdefault00001" {
			t.Fatalf("default matches: %d %v", rec.KeyMatches, ids)
		}

		// Isolation of the rows themselves: a second acme upload retires nothing of globex's.
		e.ingest(t, scan(repoA))
		if got := e.assets(t, "globex", false); len(got) != 1 {
			t.Fatalf("acme's upload touched globex: %+v", got)
		}
		if got := e.assets(t, "acme", false); len(got) != 0 {
			t.Fatalf("acme's finding must retire on its own scan: %+v", got)
		}
		repos, err := e.store.Repositories(context.Background(), cryptoinventory.Scope{Tenant: "globex"})
		if err != nil || len(repos) != 1 || repos[0].Name != "github.com/globex/app" {
			t.Fatalf("globex repositories: %+v %v", repos, err)
		}
		acmeScans, err := e.store.Scans(context.Background(), cryptoinventory.Scope{Tenant: "acme"}, repos[0].SourceID, 10)
		if err != nil || len(acmeScans) != 0 {
			t.Fatalf("acme read globex's scans: %+v %v", acmeScans, err)
		}
		if n := e.scanCount(t); n != 4 {
			t.Fatalf("scan records: %d", n)
		}
	})
}

func TestDiscoveredCertificateBelongsToItsEndpointTenant(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		hash, _ := testKey(t)
		e.insertCert(t, certRow{fingerprint: "certdisc00000001", spki: hash})
		epID := "10000000-0000-0000-0000-000000000001"
		if _, err := e.db.Exec(e.q(`INSERT INTO endpoints (id, ip_address, port, protocol, tenant) VALUES (?, '10.0.0.1', 443, 'tls', 'globex')`), epID); err != nil {
			t.Fatal(err)
		}
		if _, err := e.db.Exec(e.q(`INSERT INTO certificate_endpoints (certificate_fingerprint, endpoint_id) VALUES (?, ?)`), "certdisc00000001", epID); err != nil {
			t.Fatal(err)
		}
		if rec := e.ingest(t, scan(repoA, keyFinding("keyfp", hash))); rec.KeyMatches != 0 {
			t.Fatal("a certificate discovered on globex's endpoint matched acme")
		}
		in := scan("github.com/globex/app", keyFinding("keyfp", hash))
		in.Tenant = "globex"
		if rec := e.ingest(t, in); rec.KeyMatches != 1 {
			t.Fatal("globex must match the certificate on its own endpoint")
		}
	})
}

func TestIngestRefusesBadInput(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		bad := map[string]func(*ScanInput){
			"no repository":   func(in *ScanInput) { in.Repository = "" },
			"no commit":       func(in *ScanInput) { in.Commit = "" },
			"long ref":        func(in *ScanInput) { in.Ref = strings.Repeat("r", 301) },
			"no fingerprint":  func(in *ScanInput) { in.Findings[0].Fingerprint = "" },
			"bad spki":        func(in *ScanInput) { in.Findings[0].SPKISHA256 = "ABC" },
			"control in path": func(in *ScanInput) { in.Findings[0].Path = "a\x00b" },
			"negative line":   func(in *ScanInput) { in.Findings[0].Line = -1 },
			"unknown code":    func(in *ScanInput) { in.Findings[0].Code = "code.made_up" },
			"non-code code":   func(in *ScanInput) { in.Findings[0].Code = "kms.key_unrotated" },
		}
		for name, mut := range bad {
			in := scan(repoA, finding("fp1", cryptoinventory.CodeBrokenHash))
			mut(&in)
			if _, err := e.store.Ingest(context.Background(), in); !errors.Is(err, ErrInvalidScan) {
				t.Errorf("%s: want ErrInvalidScan, got %v", name, err)
			}
		}
		// Key material in a text field is refused by the inventory, before storage.
		in := scan(repoA, finding("fp1", cryptoinventory.CodeBrokenHash))
		in.Findings[0].SuppressionReason = "-----BEGIN PRIVATE KEY-----"
		if _, err := e.store.Ingest(context.Background(), in); err == nil {
			t.Error("a PEM header in a field must be refused")
		}
		if n := e.scanCount(t); n != 0 {
			t.Errorf("a refused upload left %d scan records", n)
		}
	})
}

func TestSuppressedFindingStaysListedAndRaisesNothing(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		f := finding("fp1", cryptoinventory.CodeBrokenHash)
		f.Suppressed, f.SuppressionReason = true, "legacy wire format"
		rec := e.ingest(t, scan(repoA, f))
		a := e.assets(t, "acme", false)["fp1"]
		if a.NativeID == "" || len(cryptoinventory.Evaluate(a, cryptoinventory.EvalContext{Now: t0})) != 0 {
			t.Fatalf("suppressed asset: %+v", a)
		}
		if rec.Counts["high"] != 0 {
			t.Fatalf("a suppressed finding is not counted: %+v", rec.Counts)
		}
	})
}

func TestPQCReadinessFollowsThePolicy(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		rsa := finding("fp-rsa", cryptoinventory.CodeQuantumVulnerable)
		rsa.Algorithm, rsa.KeyBits = "RSA", 2048
		unknown := finding("fp-unk", cryptoinventory.CodeHomemadeCrypto)
		unknown.Algorithm = "frobnicate"
		none := finding("fp-none", cryptoinventory.CodeWrapperBypass)
		none.Algorithm = ""
		e.ingest(t, scan(repoA, rsa, unknown, none))
		got := e.assets(t, "acme", false)
		if got["fp-rsa"].PQCReadiness != "vulnerable" || got["fp-unk"].PQCReadiness != "unknown" || got["fp-none"].PQCReadiness != "unknown" {
			t.Fatalf("readiness: %s %s %s", got["fp-rsa"].PQCReadiness, got["fp-unk"].PQCReadiness, got["fp-none"].PQCReadiness)
		}
		if got["fp-rsa"].StrengthBits != 2048 {
			t.Fatalf("strength: %d", got["fp-rsa"].StrengthBits)
		}
	})
}

func TestEnsureSchemaIsIdempotent(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		if err := e.store.EnsureSchema(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := e.inv.EnsureSchema(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}
