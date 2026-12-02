// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package keymaterial

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"strings"
)

// sshString reads one SSH wire string (uint32 length + bytes).
func sshString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	b = b[4:]
	if uint64(n) > uint64(len(b)) {
		return nil, nil, false
	}
	return b[:n], b[n:], true
}

// sshPublic describes an SSH public key blob.
type sshPublic struct {
	alg, curve string
	bits       int
	spki       string
}

// parseSSHPublicBlob reads the public half of an SSH key: ssh-rsa,
// ecdsa-sha2-nistp256/384/521, ssh-ed25519 and ssh-dss. Anything else returns
// ok=false.
func parseSSHPublicBlob(blob []byte) (sshPublic, bool) {
	kt, rest, ok := sshString(blob)
	if !ok {
		return sshPublic{}, false
	}
	switch string(kt) {
	case "ssh-rsa":
		e, rest, ok := sshString(rest)
		if !ok {
			return sshPublic{}, false
		}
		n, _, ok := sshString(rest)
		if !ok {
			return sshPublic{}, false
		}
		N := new(big.Int).SetBytes(n)
		E := new(big.Int).SetBytes(e)
		p := sshPublic{alg: "RSA", bits: N.BitLen()}
		if N.Sign() > 0 && E.IsInt64() && E.Int64() > 1 && E.Int64() < 1<<31 {
			p.spki = spkiHash(&rsa.PublicKey{N: N, E: int(E.Int64())})
		}
		return p, true
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		_, rest, ok := sshString(rest)
		if !ok {
			return sshPublic{}, false
		}
		q, _, ok := sshString(rest)
		if !ok {
			return sshPublic{}, false
		}
		var c ecdh.Curve
		p := sshPublic{alg: "ECDSA"}
		switch string(kt) {
		case "ecdsa-sha2-nistp256":
			c, p.curve, p.bits = ecdh.P256(), "P-256", 256
		case "ecdsa-sha2-nistp384":
			c, p.curve, p.bits = ecdh.P384(), "P-384", 384
		default:
			c, p.curve, p.bits = ecdh.P521(), "P-521", 521
		}
		if pk, err := c.NewPublicKey(q); err == nil {
			p.spki = spkiHash(pk)
		}
		return p, true
	case "ssh-ed25519":
		k, _, ok := sshString(rest)
		if !ok {
			return sshPublic{}, false
		}
		p := sshPublic{alg: "Ed25519", bits: 256}
		if len(k) == ed25519.PublicKeySize {
			p.spki = spkiHash(ed25519.PublicKey(k))
		}
		return p, true
	case "ssh-dss":
		pp, _, ok := sshString(rest)
		if !ok {
			return sshPublic{}, false
		}
		return sshPublic{alg: "DSA", bits: new(big.Int).SetBytes(pp).BitLen()}, true
	}
	return sshPublic{}, false
}

const opensshMagic = "openssh-key-v1\x00"

// parseOpenSSH reads the unencrypted header of an openssh-key-v1 file. The
// private section is never read.
func parseOpenSSH(b []byte) (it item, ok bool) {
	if len(b) < len(opensshMagic) || string(b[:len(opensshMagic)]) != opensshMagic {
		return item{}, false
	}
	rest := b[len(opensshMagic):]
	cipher, rest, ok := sshString(rest)
	if !ok {
		return item{}, false
	}
	if _, rest, ok = sshString(rest); !ok { // kdfname
		return item{}, false
	}
	if _, rest, ok = sshString(rest); !ok { // kdf options
		return item{}, false
	}
	if len(rest) < 4 || binary.BigEndian.Uint32(rest) < 1 {
		return item{}, false
	}
	blob, _, ok := sshString(rest[4:])
	if !ok {
		return item{}, false
	}
	it = item{kind: kindPrivateKey, format: "OpenSSH", encrypted: string(cipher) != "none"}
	if p, ok := parseSSHPublicBlob(blob); ok {
		it.algorithm, it.curve, it.bits, it.spki = p.alg, p.curve, p.bits, p.spki
	} else {
		it.algorithm = "unknown"
	}
	return it, true
}

// parsePuTTY reads a .ppk header. Private-Lines are skipped, never decoded.
// line is the 1-based line of the PuTTY-User-Key-File header; text starts at
// that header.
func parsePuTTY(text string) (it item, ok bool) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "PuTTY-User-Key-File-") {
		return item{}, false
	}
	it = item{kind: kindPrivateKey, format: "PuTTY", algorithm: "unknown"}
	var pub strings.Builder
	for i := 1; i < len(lines); i++ {
		k, v, found := strings.Cut(lines[i], ":")
		if !found {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Encryption":
			it.encrypted = v != "none"
		case "Public-Lines":
			var n int
			for _, c := range v {
				if c < '0' || c > '9' || n > 1000 {
					return it, true
				}
				n = n*10 + int(c-'0')
			}
			for j := 1; j <= n && i+j < len(lines); j++ {
				pub.WriteString(strings.TrimSpace(lines[i+j]))
			}
			i += n
		case "Private-Lines":
			i = len(lines) // stop: nothing past here is read
		}
	}
	if blob, err := base64.StdEncoding.DecodeString(pub.String()); err == nil {
		if p, ok := parseSSHPublicBlob(blob); ok {
			it.algorithm, it.curve, it.bits, it.spki = p.alg, p.curve, p.bits, p.spki
		}
	}
	return it, true
}
