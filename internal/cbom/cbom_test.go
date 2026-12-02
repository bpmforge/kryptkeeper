// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func compile16(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	var main string
	for _, f := range []string{"spdx.schema.json", "jsf-0.82.schema.json", "bom-1.6.schema.json"} {
		raw, err := os.ReadFile(filepath.Join("testdata", f))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		url := "http://cyclonedx.org/schema/" + f
		if err := c.AddResource(url, doc); err != nil {
			t.Fatal(err)
		}
		main = url
	}
	sch, err := c.Compile(main)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return sch
}

func sampleUsages() []Usage {
	return []Usage{
		{Kind: "api_call", Algorithm: "AES", Mode: "GCM", KeyBits: 256, Library: "crypto/aes", Occ: Occurrence{"a/b.go", 10}},
		{Kind: "api_call", Algorithm: "AES", Mode: "GCM", KeyBits: 256, Library: "crypto/aes", Occ: Occurrence{"a/c.go", 4}},
		{Kind: "api_call", Algorithm: "RSA", KeyBits: 2048, Library: "golang.org/x/crypto/ssh", Occ: Occurrence{"d.go", 7}},
		{Kind: "api_call", Algorithm: "ECDSA", Curve: "P-256", Occ: Occurrence{"e.go", 1}},
		{Kind: "api_call", Algorithm: "FROBNICATE", Mode: "weird", Occ: Occurrence{"e.go", 2}},
		{Kind: "private_key", Algorithm: "RSA", KeyBits: 2048, Occ: Occurrence{"keys/id.pem", 1}},
		{Kind: "private_key", Occ: Occurrence{"store.p12", 1}},
		{Kind: "certificate", Algorithm: "ECDSA", Curve: "P-256", CertSHA256: strings.Repeat("ab", 32),
			NotAfter: "2030-01-01T00:00:00Z", Occ: Occurrence{"tls/cert.pem", 1}},
		{Kind: "certificate", Algorithm: "SHA-1", CertSHA256: strings.Repeat("ab", 32),
			NotAfter: "2030-01-01T00:00:00Z", Occ: Occurrence{"tls/cert.pem", 1}},
		{Kind: "dependency", Library: "golang.org/x/crypto", Version: "v0.59.0", Ecosystem: "go", Occ: Occurrence{"go.mod", 5}},
		{Kind: "dependency", Library: "@noble/curves", Version: "1.4.0", Ecosystem: "npm", Occ: Occurrence{"package-lock.json", 9}},
		{Kind: "dependency", Library: "PyJWT", Version: "2.8.0", Ecosystem: "pypi", Occ: Occurrence{"requirements.txt", 2}},
		{Kind: "dependency", Library: "org.bouncycastle:bcprov-jdk18on", Version: "1.78", Ecosystem: "maven", Occ: Occurrence{"pom.xml", 1}},
		{Kind: "dependency", Library: "BouncyCastle.Cryptography", Version: "2.4.0", Ecosystem: "nuget", Occ: Occurrence{"a.csproj", 3}},
		{Kind: "dependency", Library: "ring", Version: "0.17.8", Ecosystem: "cargo", Occ: Occurrence{"Cargo.lock", 8}},
	}
}

func fixedMeta() RepoMeta {
	return RepoMeta{Name: "demo", Commit: "abc123", Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Serial: "urn:uuid:00000000-0000-4000-8000-000000000002"}
}

func TestRepoCBOMValidatesAgainstCycloneDX16(t *testing.T) {
	sch := compile16(t)
	var buf bytes.Buffer
	if err := Write(&buf, FromUsages(fixedMeta(), sampleUsages())); err != nil {
		t.Fatal(err)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if err := sch.Validate(v); err != nil {
		t.Fatalf("not valid CycloneDX 1.6: %v\n%s", err, buf.String())
	}
	// The hub's own output validates against the vendored full schema too.
	hub := Document{BOMFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: NewSerialNumber(), Version: 1,
		Metadata: Metadata{Timestamp: "2026-01-01T00:00:00Z"}, Components: []Component{AlgorithmComponent("ML-DSA-65")}}
	buf.Reset()
	if err := Write(&buf, hub); err != nil {
		t.Fatal(err)
	}
	v, _ = jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
	if err := sch.Validate(v); err != nil {
		t.Fatalf("hub shape invalid: %v", err)
	}
}

func TestRepoCBOMShape(t *testing.T) {
	doc := FromUsages(fixedMeta(), sampleUsages())
	byRef := map[string]Component{}
	for _, c := range doc.Components {
		if _, dup := byRef[c.BOMRef]; dup {
			t.Fatalf("duplicate bom-ref %s", c.BOMRef)
		}
		byRef[c.BOMRef] = c
	}
	if m := doc.Metadata.Component; m == nil || m.Type != "application" || m.Name != "demo" || m.Version != "abc123" {
		t.Fatalf("metadata.component = %+v", m)
	}
	aes := byRef["algorithm:AES:256:gcm"]
	if aes.CryptoProperties == nil || aes.CryptoProperties.AlgorithmProperties.Mode != "gcm" ||
		aes.CryptoProperties.AlgorithmProperties.Primitive != "block-cipher" {
		t.Fatalf("aes = %+v", aes)
	}
	if n := len(aes.Evidence.Occurrences); n != 2 {
		t.Fatalf("aes occurrences = %d, want 2 (one component per distinct algorithm)", n)
	}
	if byRef["algorithm:FROBNICATE:weird"].CryptoProperties.AlgorithmProperties.Mode != "other" {
		t.Fatal("unknown mode must map to the enum value other")
	}
	cert := byRef["certificate:"+strings.Repeat("ab", 32)]
	cp := cert.CryptoProperties.CertificateProperties
	if cp.NotValidAfter != "2030-01-01T00:00:00Z" || cp.SubjectPublicKeyRef != "algorithm:ECDSA:P-256" || cp.SignatureAlgorithmRef != "algorithm:SHA-1" {
		t.Fatalf("certificate = %+v", cp)
	}
	if len(cert.Properties) != 1 || cert.Properties[0].Value != strings.Repeat("ab", 32) {
		t.Fatalf("cert properties = %+v", cert.Properties)
	}
	key := byRef["key:keys/id.pem:1"].CryptoProperties.RelatedCryptoMaterial
	if key.Type != "private-key" || key.Size != 2048 || key.AlgorithmRef != "algorithm:RSA:2048" {
		t.Fatalf("key = %+v", key)
	}
	wantPURL := map[string]string{
		"library:pkg:golang/golang.org/x/crypto@v0.59.0":         "golang.org/x/crypto",
		"library:pkg:npm/%40noble/curves@1.4.0":                  "@noble/curves",
		"library:pkg:pypi/pyjwt@2.8.0":                           "PyJWT",
		"library:pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78": "org.bouncycastle:bcprov-jdk18on",
		"library:pkg:nuget/BouncyCastle.Cryptography@2.4.0":      "BouncyCastle.Cryptography",
		"library:pkg:cargo/ring@0.17.8":                          "ring",
	}
	for ref, name := range wantPURL {
		c, ok := byRef[ref]
		if !ok || c.Type != "library" || c.Name != name || c.PURL != strings.TrimPrefix(ref, "library:") {
			t.Fatalf("library %s = %+v", ref, c)
		}
	}
	var x *Dependency
	for i := range doc.Dependencies {
		if doc.Dependencies[i].Ref == "library:pkg:golang/golang.org/x/crypto@v0.59.0" {
			x = &doc.Dependencies[i]
		}
	}
	if x == nil || len(x.DependsOn) != 1 || x.DependsOn[0] != "algorithm:RSA:2048" {
		t.Fatalf("x/crypto dependsOn = %+v", x)
	}
	for _, d := range doc.Dependencies {
		for _, r := range d.DependsOn {
			if _, ok := byRef[r]; !ok {
				t.Fatalf("dangling dependsOn %s", r)
			}
		}
	}
}

func TestRepoCBOMNeverCarriesValue(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, FromUsages(fixedMeta(), sampleUsages())); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), `"value"`) && strings.Contains(buf.String(), "relatedCryptoMaterialProperties") {
		var doc Document
		_ = json.Unmarshal(buf.Bytes(), &doc)
		// Only the kryptkeeper:cert_sha256 property may use "value".
		for _, c := range doc.Components {
			if c.CryptoProperties != nil && c.CryptoProperties.RelatedCryptoMaterial != nil {
				raw, _ := json.Marshal(c.CryptoProperties.RelatedCryptoMaterial)
				if strings.Contains(string(raw), `"value"`) {
					t.Fatalf("related crypto material carries value: %s", raw)
				}
			}
		}
	}
}

func TestPURLUnknownEcosystem(t *testing.T) {
	if PURL("cobol", "x", "1") != "" {
		t.Fatal("unknown ecosystem must give no purl")
	}
	if got := PURL("go", "m", ""); got != "pkg:golang/m" {
		t.Fatalf("got %q", got)
	}
}

func TestWriteMatchesMarshal(t *testing.T) {
	doc := FromUsages(fixedMeta(), sampleUsages())
	var buf bytes.Buffer
	if err := Write(&buf, doc); err != nil {
		t.Fatal(err)
	}
	var got Document
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Components) != len(doc.Components) || len(got.Dependencies) != len(doc.Dependencies) {
		t.Fatal("streamed output lost components or dependencies")
	}
	if !strings.HasPrefix(NewSerialNumber(), "urn:uuid:") {
		t.Fatal("serial shape")
	}
}
