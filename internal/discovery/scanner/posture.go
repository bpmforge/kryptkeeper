// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"
)

// W14-04: the crypto-posture probe. Cert inventory says what you
// ISSUED; this says what an endpoint actually negotiates AND offers on
// the wire — including post-quantum key exchange, the ML-KEM-on-the-
// wire signal cert-side pqc_readiness cannot provide. This is the
// crypto inventory the CBOM story claims.

// PQCPosture captures post-quantum key-exchange facts.
type PQCPosture struct {
	HybridNegotiated bool   `json:"hybrid_negotiated"`
	HybridOffered    bool   `json:"hybrid_offered"`
	Group            string `json:"group,omitempty"` // negotiated key-exchange group name
}

// CryptoPosture is one endpoint's on-the-wire cryptographic facts.
type CryptoPosture struct {
	Host              string     `json:"host"`
	Port              int        `json:"port"`
	NegotiatedVersion string     `json:"negotiated_version"`
	NegotiatedCipher  string     `json:"negotiated_cipher"`
	NegotiatedGroup   string     `json:"negotiated_group"`
	OfferedVersions   []string   `json:"offered_versions"`
	WeakFindings      []string   `json:"weak_findings"`
	// KeyExchanges are an SSH server's advertised kex algorithms, in its
	// order of preference. TLS endpoints leave it empty.
	KeyExchanges []string `json:"key_exchanges,omitempty"`
	PQC               PQCPosture `json:"pqc"`
	Error             string     `json:"error,omitempty"`
}

// PostureProber probes endpoint crypto posture.
type PostureProber struct {
	dialer  *net.Dialer
	timeout time.Duration
}

func NewPostureProber(timeout time.Duration) *PostureProber {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &PostureProber{dialer: guardedDialer(timeout), timeout: timeout}
}

var probeVersions = []uint16{
	tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13,
}

// pqcGroups are the post-quantum TLS 1.3 groups Go's client can offer: the
// three RFC 10024 hybrids and pure ML-KEM-1024, the only group the CNSA 2.0
// TLS profile allows.
var pqcGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}

// probeGroups is Go's default list plus MLKEM1024, which the default leaves
// out: without it the first handshake to a CNSA 2.0-only server fails and the
// probe records nothing.
var probeGroups = append(slices.Clone(pqcGroups), tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521)

// curveName renders a CurveID, naming every ML-KEM group explicitly: an
// unnamed hybrid would read as "CurveID(0x11eb)" and not count as ML-KEM.
func curveName(id tls.CurveID) string {
	switch id {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case tls.MLKEM1024:
		return "MLKEM1024"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	case 0:
		return ""
	}
	return fmt.Sprintf("CurveID(0x%04x)", uint16(id))
}

func isPQCGroup(name string) bool {
	u := strings.ToUpper(name)
	return strings.Contains(u, "MLKEM") || strings.Contains(u, "KYBER")
}

// PostureFromState extracts the NEGOTIATED crypto posture from a handshake
// that already happened — free, no extra connection. This is the headline
// signal (was ML-KEM actually negotiated on the wire?) that the capture
// path can record for every TLS endpoint. The OFFERED-version enumeration
// (ProbeEndpoint) needs extra handshakes and is reserved for deep scans.
func PostureFromState(host string, port int, state tls.ConnectionState) CryptoPosture {
	cp := CryptoPosture{
		Host:              host,
		Port:              port,
		NegotiatedVersion: tlsVersionString(state.Version),
		NegotiatedCipher:  tls.CipherSuiteName(state.CipherSuite),
		NegotiatedGroup:   curveName(state.CurveID),
	}
	cp.PQC.Group = cp.NegotiatedGroup
	if isPQCGroup(cp.NegotiatedGroup) {
		cp.PQC.HybridNegotiated = true
	}
	if state.Version < tls.VersionTLS12 {
		cp.WeakFindings = append(cp.WeakFindings, "negotiated "+cp.NegotiatedVersion+" below TLS 1.2")
	}
	for _, weak := range []string{"RC4", "3DES", "_CBC_", "NULL", "EXPORT"} {
		if strings.Contains(strings.ToUpper(cp.NegotiatedCipher), weak) {
			cp.WeakFindings = append(cp.WeakFindings, "weak cipher: "+cp.NegotiatedCipher)
			break
		}
	}
	return cp
}

// ProbeEndpoint captures negotiated and offered crypto posture.
func (p *PostureProber) ProbeEndpoint(ctx context.Context, host string, port int) CryptoPosture {
	cp := CryptoPosture{Host: host, Port: port}
	target := net.JoinHostPort(host, fmt.Sprint(port))

	// Default handshake for the negotiated facts.
	// kryptkeeper:ignore code.tls_verify_disabled reason="posture probe records what the server offers, valid chain or not; no data is exchanged"
	state, err := p.handshake(ctx, target, &tls.Config{ServerName: host, InsecureSkipVerify: true, CurvePreferences: probeGroups})
	if err != nil {
		cp.Error = err.Error()
		return cp
	}
	cp.NegotiatedVersion = tlsVersionString(state.Version)
	cp.NegotiatedCipher = tls.CipherSuiteName(state.CipherSuite)
	cp.NegotiatedGroup = curveName(state.CurveID)
	cp.PQC.Group = cp.NegotiatedGroup
	if isPQCGroup(cp.NegotiatedGroup) {
		cp.PQC.HybridNegotiated = true
	}

	// Offered versions: one handshake per version, pinned Min=Max.
	for _, ver := range probeVersions {
		st, err := p.handshake(ctx, target, &tls.Config{
			// kryptkeeper:ignore code.tls_verify_disabled reason="posture probe records what the server offers, valid chain or not; no data is exchanged"
			ServerName: host, InsecureSkipVerify: true,
			MinVersion: ver, MaxVersion: ver,
		})
		if err != nil {
			continue
		}
		name := tlsVersionString(st.Version)
		cp.OfferedVersions = append(cp.OfferedVersions, name)
		if st.Version <= tls.VersionTLS11 {
			cp.WeakFindings = append(cp.WeakFindings, "offers "+name+" (deprecated)")
		}
	}

	// PQC offer probe: offer ONLY the ML-KEM groups, so a server that would
	// otherwise pick a classical group must either take one or fail. A
	// CNSA 2.0 server may accept MLKEM1024 alone.
	if st, err := p.handshake(ctx, target, &tls.Config{
		// kryptkeeper:ignore code.tls_verify_disabled reason="posture probe records what the server offers, valid chain or not; no data is exchanged"
		ServerName: host, InsecureSkipVerify: true,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: pqcGroups,
	}); err == nil && isPQCGroup(curveName(st.CurveID)) {
		cp.PQC.HybridOffered = true
	}

	// Weak cipher findings on the negotiated suite.
	if state.Version < tls.VersionTLS12 {
		cp.WeakFindings = append(cp.WeakFindings, "negotiated "+cp.NegotiatedVersion+" below TLS 1.2")
	}
	for _, weak := range []string{"RC4", "3DES", "_CBC_", "NULL", "EXPORT"} {
		if strings.Contains(strings.ToUpper(cp.NegotiatedCipher), weak) {
			cp.WeakFindings = append(cp.WeakFindings, "weak cipher: "+cp.NegotiatedCipher)
			break
		}
	}
	return cp
}

func (p *PostureProber) handshake(ctx context.Context, target string, cfg *tls.Config) (tls.ConnectionState, error) {
	conn, err := p.dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(p.timeout)) // best-effort bound; dialer timeout still applies
	tconn := tls.Client(conn, cfg)
	if err := tconn.HandshakeContext(ctx); err != nil {
		return tls.ConnectionState{}, err
	}
	return tconn.ConnectionState(), nil
}

// sshMLKEMKex are the ML-KEM hybrid SSH key exchanges: OpenSSH 9.9's
// mlkem768x25519-sha256 (its default from 10.0) and the NIST-curve pair from
// the IETF SSH ML-KEM hybrid draft.
var sshMLKEMKex = []string{"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"}

// sshWeakKex use SHA-1 or a 1024-bit group (RFC 9142 says MUST NOT or SHOULD NOT).
var sshWeakKex = []string{"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"}

// SSHPosture turns an SSH server's advertised key exchanges into the same
// posture record a TLS endpoint gets, so ML-KEM support on SSH shows up next
// to ML-KEM on TLS. Nothing is negotiated: the scan stops after KEXINIT.
func SSHPosture(host string, port int, kex []string) *CryptoPosture {
	if len(kex) == 0 {
		return nil
	}
	cp := &CryptoPosture{Host: host, Port: port, KeyExchanges: kex}
	for _, k := range kex {
		name := strings.TrimSuffix(k, "@openssh.com")
		if slices.Contains(sshMLKEMKex, name) {
			cp.PQC.HybridOffered = true
		}
		if slices.Contains(sshWeakKex, name) {
			cp.WeakFindings = append(cp.WeakFindings, "weak key exchange: "+k)
		}
	}
	return cp
}
