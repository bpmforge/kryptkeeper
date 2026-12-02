// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Occurrence is where a scanner saw something. It carries no source text.
type Occurrence struct {
	Path string
	Line int
}

// Usage is one scanner inventory entry in cbom terms: this package cannot
// import the scanner, so the scanner maps its own type onto this one. There
// is deliberately no field that could hold key material.
type Usage struct {
	Kind       string // api_call | dependency | private_key | certificate
	Algorithm  string
	Mode       string
	Curve      string
	Library    string
	Version    string
	Ecosystem  string
	CertSHA256 string
	NotAfter   string
	KeyBits    int
	Occ        Occurrence
}

// RepoMeta describes the scanned repository. Time and Serial are seams for
// reproducible output; zero values mean now and a fresh UUID.
type RepoMeta struct {
	Name   string
	Commit string
	Time   time.Time
	Serial string
}

// brokenSignatureHashes are the names the scanner reports for a certificate's
// weak signature hash, as opposed to its public-key algorithm.
var brokenSignatureHashes = map[string]bool{"MD5": true, "MD2": true, "SHA-1": true}

var modeEnum = map[string]bool{"cbc": true, "ecb": true, "ccm": true, "gcm": true, "cfb": true, "ofb": true, "ctr": true}

type algKey struct {
	name, mode, curve string
	bits              int
}

type repoBuilder struct {
	comps    map[string]*Component // by bom-ref
	occSeen  map[string]bool
	libAlgos map[string]map[string]bool // library name -> algorithm refs
	libs     []string                   // library bom-refs
	libNames map[string]string          // library bom-ref -> name
}

// FromUsages builds a CycloneDX 1.6 CBOM for a repository. Components are
// ordered by bom-ref so the output is stable.
func FromUsages(meta RepoMeta, usages []Usage) Document {
	t := meta.Time
	if t.IsZero() {
		t = time.Now()
	}
	serial := meta.Serial
	if serial == "" {
		serial = NewSerialNumber()
	}
	app := &Component{Type: "application", BOMRef: "application:" + meta.Name, Name: meta.Name, Version: meta.Commit}
	b := &repoBuilder{comps: map[string]*Component{}, occSeen: map[string]bool{},
		libAlgos: map[string]map[string]bool{}, libNames: map[string]string{}}

	for _, u := range usages {
		switch u.Kind {
		case "dependency":
			b.library(u)
		case "certificate":
			b.certificate(u)
		case "private_key":
			b.privateKey(u)
		default:
			if ref := b.algorithm(u, true); ref != "" && u.Library != "" {
				b.noteLibrary(u.Library, ref)
			}
		}
	}

	refs := make([]string, 0, len(b.comps))
	for r := range b.comps {
		refs = append(refs, r)
	}
	sort.Strings(refs)
	doc := Document{
		BOMFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: serial, Version: 1,
		Metadata:   Metadata{Timestamp: t.UTC().Format(time.RFC3339), Component: app},
		Components: make([]Component, 0, len(refs)),
	}
	for _, r := range refs {
		c := b.comps[r]
		if c.Evidence != nil {
			sort.Slice(c.Evidence.Occurrences, func(i, j int) bool {
				a, o := c.Evidence.Occurrences[i], c.Evidence.Occurrences[j]
				return a.Location < o.Location || (a.Location == o.Location && a.Line < o.Line)
			})
		}
		doc.Components = append(doc.Components, *c)
	}
	sort.Strings(b.libs)
	for _, lib := range b.libs {
		dep := Dependency{Ref: lib}
		name := b.libNames[lib]
		seen := map[string]bool{}
		for used, algs := range b.libAlgos {
			// An import path names a package inside the module that the lock file lists.
			if used != name && !strings.HasPrefix(used, name+"/") {
				continue
			}
			for r := range algs {
				if !seen[r] {
					seen[r] = true
					dep.DependsOn = append(dep.DependsOn, r)
				}
			}
		}
		sort.Strings(dep.DependsOn)
		doc.Dependencies = append(doc.Dependencies, dep)
	}
	return doc
}

func (b *repoBuilder) get(ref string, mk func() Component) *Component {
	if c, ok := b.comps[ref]; ok {
		return c
	}
	c := mk()
	b.comps[ref] = &c
	return &c
}

func (b *repoBuilder) occur(c *Component, o Occurrence) {
	if o.Path == "" {
		return
	}
	k := c.BOMRef + "\x00" + o.Path + "\x00" + strconv.Itoa(o.Line)
	if b.occSeen[k] {
		return
	}
	b.occSeen[k] = true
	if c.Evidence == nil {
		c.Evidence = &Evidence{}
	}
	c.Evidence.Occurrences = append(c.Evidence.Occurrences, EvidenceOccurrence{Location: o.Path, Line: o.Line})
}

// algorithm registers the algorithm component for a usage and returns its
// bom-ref, or "" when the usage names none.
func (b *repoBuilder) algorithm(u Usage, occurrence bool) string {
	if u.Algorithm == "" || strings.EqualFold(u.Algorithm, "unknown") {
		return ""
	}
	k := algKey{name: u.Algorithm, mode: strings.ToLower(u.Mode), curve: u.Curve, bits: u.KeyBits}
	ref := "algorithm:" + k.name
	name := k.name
	if k.bits > 0 {
		ref += ":" + strconv.Itoa(k.bits)
		name += "-" + strconv.Itoa(k.bits)
	}
	if k.curve != "" {
		ref += ":" + k.curve
	}
	if k.mode != "" {
		ref += ":" + k.mode
		name += "-" + strings.ToUpper(k.mode)
	}
	c := b.get(ref, func() Component {
		props := &AlgorithmProperties{Primitive: primitiveOf(k.name), Curve: k.curve}
		if k.bits > 0 && k.curve == "" {
			props.ParameterSetIdentifier = strconv.Itoa(k.bits)
		}
		if k.mode != "" {
			props.Mode = "other"
			if modeEnum[k.mode] {
				props.Mode = k.mode
			}
		}
		return Component{Type: "cryptographic-asset", BOMRef: ref, Name: name,
			CryptoProperties: &CryptoProperties{AssetType: "algorithm", AlgorithmProperties: props}}
	})
	if occurrence {
		b.occur(c, u.Occ)
	}
	return ref
}

func (b *repoBuilder) noteLibrary(lib, algRef string) {
	if b.libAlgos[lib] == nil {
		b.libAlgos[lib] = map[string]bool{}
	}
	b.libAlgos[lib][algRef] = true
}

func (b *repoBuilder) certificate(u Usage) {
	id := u.CertSHA256
	if id == "" {
		id = u.Occ.Path + ":" + strconv.Itoa(u.Occ.Line)
	}
	ref := "certificate:" + id
	c := b.get(ref, func() Component {
		name := "certificate " + id
		if len(u.CertSHA256) >= 12 {
			name = "certificate " + u.CertSHA256[:12]
		}
		comp := Component{Type: "cryptographic-asset", BOMRef: ref, Name: name,
			CryptoProperties: &CryptoProperties{AssetType: "certificate",
				CertificateProperties: &CertificateProperties{NotValidAfter: u.NotAfter, CertificateFormat: "X.509"}}}
		if u.CertSHA256 != "" {
			comp.Properties = []Property{{Name: "kryptkeeper:cert_sha256", Value: u.CertSHA256}}
		}
		return comp
	})
	b.occur(c, u.Occ)
	cp := c.CryptoProperties.CertificateProperties
	if cp.NotValidAfter == "" {
		cp.NotValidAfter = u.NotAfter
	}
	algRef := b.algorithm(u, false)
	switch {
	case algRef == "":
	case brokenSignatureHashes[u.Algorithm]:
		cp.SignatureAlgorithmRef = algRef
	default:
		cp.SubjectPublicKeyRef = algRef
	}
}

// privateKey records that a private key is committed. Only metadata: size and
// algorithm. CycloneDX relatedCryptoMaterialProperties.value is never set.
func (b *repoBuilder) privateKey(u Usage) {
	ref := "key:" + u.Occ.Path + ":" + strconv.Itoa(u.Occ.Line)
	c := b.get(ref, func() Component {
		return Component{Type: "cryptographic-asset", BOMRef: ref, Name: "private key " + u.Occ.Path,
			CryptoProperties: &CryptoProperties{AssetType: "related-crypto-material",
				RelatedCryptoMaterial: &RelatedCryptoMaterial{Type: "private-key", Size: u.KeyBits}}}
	})
	b.occur(c, u.Occ)
	c.CryptoProperties.RelatedCryptoMaterial.AlgorithmRef = b.algorithm(u, true)
}

func (b *repoBuilder) library(u Usage) {
	purl := PURL(u.Ecosystem, u.Library, u.Version)
	ref := "library:" + purl
	if purl == "" {
		ref = "library:" + u.Ecosystem + ":" + u.Library + "@" + u.Version
	}
	c := b.get(ref, func() Component {
		b.libs = append(b.libs, ref)
		b.libNames[ref] = u.Library
		return Component{Type: "library", BOMRef: ref, Name: u.Library, Version: u.Version, PURL: purl}
	})
	b.occur(c, u.Occ)
}

// PURL builds a package URL for the ecosystems the scanner reads, or "" when
// the ecosystem is unknown.
func PURL(ecosystem, name, version string) string {
	var t, n string
	switch ecosystem {
	case "go":
		t, n = "golang", name
	case "npm":
		t, n = "npm", strings.Replace(name, "@", "%40", 1)
	case "pypi":
		t, n = "pypi", strings.ToLower(strings.ReplaceAll(name, "_", "-"))
	case "maven":
		t, n = "maven", strings.Replace(name, ":", "/", 1)
	case "nuget":
		t, n = "nuget", name
	case "cargo":
		t, n = "cargo", name
	default:
		return ""
	}
	p := "pkg:" + t + "/" + n
	if version != "" {
		p += "@" + url.PathEscape(version)
	}
	return p
}

// primitiveOf maps an algorithm name to the CycloneDX primitive enum.
func primitiveOf(name string) string {
	n := strings.ToUpper(strings.NewReplacer("-", "", "_", "", " ", "").Replace(name))
	has := func(parts ...string) bool {
		for _, p := range parts {
			if strings.Contains(n, p) {
				return true
			}
		}
		return false
	}
	switch {
	case has("CHACHA20POLY1305"):
		return "ae"
	case has("MLKEM", "KYBER"):
		return "kem"
	case has("MLDSA", "SLHDSA", "DILITHIUM", "ECDSA", "ED25519", "ED448", "DSA"):
		return "signature"
	case has("ECDH", "X25519", "X448", "DH"):
		return "key-agree"
	case has("RSA"):
		return "pke"
	case has("HMAC"):
		return "mac"
	case has("PBKDF2", "SCRYPT", "BCRYPT", "ARGON", "HKDF"):
		return "kdf"
	case has("RC4", "CHACHA"):
		return "stream-cipher"
	case has("AES", "3DES", "DES", "BLOWFISH", "CAMELLIA", "RC2", "TWOFISH"):
		return "block-cipher"
	case has("MD5", "MD2", "SHA"):
		return "hash"
	}
	return "unknown"
}
