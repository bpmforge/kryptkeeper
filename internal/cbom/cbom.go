// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package cbom holds the CycloneDX 1.6 cryptographic bill of materials
// document model and its streaming writer, shared by the hub export and the
// repository code scanner. Field names follow the official CycloneDX
// bom-1.6.schema.json. It imports nothing from the hub or the scanner.
package cbom

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

type Document struct {
	BOMFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber"`
	Version      int         `json:"version"`
	Metadata     Metadata    `json:"metadata"`
	Components   []Component `json:"components"`
	// Dependencies lists what each protected resource depends on: its key
	// (W41-10).
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

type Metadata struct {
	Timestamp string `json:"timestamp"`
	// Component describes the subject of the BOM; the repository CBOM sets it.
	Component *Component `json:"component,omitempty"`
}

type Component struct {
	Type             string            `json:"type"` // always "cryptographic-asset"
	BOMRef           string            `json:"bom-ref"`
	Name             string            `json:"name"`
	Version          string            `json:"version,omitempty"`
	PURL             string            `json:"purl,omitempty"`
	Evidence         *Evidence         `json:"evidence,omitempty"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties,omitempty"`
	Properties       []Property        `json:"properties,omitempty"`
}

// Evidence records where a component was observed.
type Evidence struct {
	Occurrences []EvidenceOccurrence `json:"occurrences,omitempty"`
}

// EvidenceOccurrence is one location. It has no field for source text.
type EvidenceOccurrence struct {
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
}

// Property is a CycloneDX name/value property (Kryptkeeper-namespaced).
type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type CryptoProperties struct {
	AssetType             string                 `json:"assetType"`
	CertificateProperties *CertificateProperties `json:"certificateProperties,omitempty"`
	RelatedCryptoMaterial *RelatedCryptoMaterial `json:"relatedCryptoMaterialProperties,omitempty"`
	AlgorithmProperties   *AlgorithmProperties   `json:"algorithmProperties,omitempty"`
	ProtocolProperties    *ProtocolProperties    `json:"protocolProperties,omitempty"`
}

type CertificateProperties struct {
	SubjectName       string `json:"subjectName,omitempty"`
	IssuerName        string `json:"issuerName,omitempty"`
	NotValidBefore    string `json:"notValidBefore,omitempty"`
	NotValidAfter     string `json:"notValidAfter,omitempty"`
	CertificateFormat string `json:"certificateFormat,omitempty"`
	// SignatureAlgorithmRef points at the algorithm component's bom-ref.
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	// SubjectPublicKeyRef points at the key algorithm component's bom-ref.
	SubjectPublicKeyRef string `json:"subjectPublicKeyRef,omitempty"`
}

type RelatedCryptoMaterial struct {
	Type         string `json:"type"` // "private-key"
	ID           string `json:"id,omitempty"`
	State        string `json:"state,omitempty"`
	Size         int    `json:"size,omitempty"`
	CreationDate string `json:"creationDate,omitempty"`
	// ExpirationDate and AlgorithmRef describe a stored cloud key (W41-10).
	ExpirationDate string `json:"expirationDate,omitempty"`
	AlgorithmRef   string `json:"algorithmRef,omitempty"`
}

type AlgorithmProperties struct {
	Primitive                string `json:"primitive,omitempty"`
	Curve                    string `json:"curve,omitempty"`
	Mode                     string `json:"mode,omitempty"`
	ParameterSetIdentifier   string `json:"parameterSetIdentifier,omitempty"`
	NISTQuantumSecurityLevel int    `json:"nistQuantumSecurityLevel,omitempty"`
}

type ProtocolProperties struct {
	Type    string `json:"type"` // tls | ssh | ...
	Version string `json:"version,omitempty"`
}

func NewSerialNumber() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "urn:uuid:00000000-0000-4000-8000-000000000000"
	}
	// RFC 4122 v4 shape.
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// AlgorithmComponent maps an observed algorithm name to its CBOM algorithm
// component. ML-DSA parameter sets carry their FIPS 204 NIST quantum
// security levels (44→2, 65→3, 87→5).
func AlgorithmComponent(name string) Component {
	props := &AlgorithmProperties{Primitive: "signature"}
	switch {
	case strings.HasPrefix(name, "ML-DSA"):
		props.ParameterSetIdentifier = name
		switch name {
		case "ML-DSA-44":
			props.NISTQuantumSecurityLevel = 2
		case "ML-DSA-65":
			props.NISTQuantumSecurityLevel = 3
		case "ML-DSA-87":
			props.NISTQuantumSecurityLevel = 5
		}
	case strings.HasPrefix(name, "ECDSA-P256") || name == "ECDSA":
		props.Curve = "P-256"
	case strings.HasPrefix(name, "ECDSA-P384"):
		props.Curve = "P-384"
	}
	return Component{
		Type:   "cryptographic-asset",
		BOMRef: "algorithm:" + name,
		Name:   name,
		CryptoProperties: &CryptoProperties{
			AssetType:           "algorithm",
			AlgorithmProperties: props,
		},
	}
}

// ProtocolType maps a discovery protocol string onto the CBOM
// protocolProperties.type enum (tls, ssh, ipsec, ike, sstp, wpa, other,
// unknown). STARTTLS-style protocols are TLS-carrying.
func ProtocolType(protocol string) string {
	switch protocol {
	case "tls", "ldaps", "imaps", "smtps", "pop3s", "https":
		return "tls"
	case "ssh":
		return "ssh"
	case "":
		return "unknown"
	default:
		return "other"
	}
}

// Write encodes doc to w one component at a time (json.Marshal per element,
// comma-separated, 64 KiB buffer, flush every 500 components when w is an
// http.Flusher) so a 10k-cert export never builds one giant buffer. Output is
// semantically equal to json.Marshal(doc).
func Write(w io.Writer, doc Document) error {
	bw := bufio.NewWriterSize(w, 64*1024)
	flusher, _ := w.(http.Flusher)
	head := func(v any) ([]byte, error) { return json.Marshal(v) }
	writeField := func(prefix, key string, v any) error {
		b, err := head(v)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(bw, "%s%q:%s", prefix, key, b)
		return err
	}
	if _, err := bw.WriteString("{"); err != nil {
		return err
	}
	fields := []struct {
		key string
		val any
	}{
		{"bomFormat", doc.BOMFormat}, {"specVersion", doc.SpecVersion},
		{"serialNumber", doc.SerialNumber}, {"version", doc.Version}, {"metadata", doc.Metadata},
	}
	for i, f := range fields {
		prefix := ","
		if i == 0 {
			prefix = ""
		}
		if err := writeField(prefix, f.key, f.val); err != nil {
			return err
		}
	}
	if _, err := bw.WriteString(`,"components":[`); err != nil {
		return err
	}
	for i := range doc.Components {
		b, err := json.Marshal(doc.Components[i])
		if err != nil {
			return err
		}
		if i > 0 {
			if err := bw.WriteByte(','); err != nil {
				return err
			}
		}
		if _, err := bw.Write(b); err != nil {
			return err
		}
		if (i+1)%500 == 0 {
			if err := bw.Flush(); err != nil {
				return err
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
	if _, err := bw.WriteString("]"); err != nil {
		return err
	}
	if len(doc.Dependencies) > 0 {
		if err := writeField(",", "dependencies", doc.Dependencies); err != nil {
			return err
		}
	}
	if _, err := bw.WriteString("}\n"); err != nil {
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	if flusher != nil {
		flusher.Flush()
	}
	return nil
}
