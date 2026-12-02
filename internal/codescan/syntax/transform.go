// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"strconv"
	"strings"
)

// algInfo is what a transform reads out of an algorithm string.
type algInfo struct {
	Algorithm, Mode string
	// DefaultMode is the mode a name with none implies (JCA: ECB).
	DefaultMode string
	Bits        int
}

// blockCiphers use ECB when a JCA transformation names no mode.
var blockCiphers = map[string]bool{"AES": true, "DES": true, "3DES": true, "Blowfish": true, "RC2": true}

var jcaNames = map[string]string{
	"SHA1": "SHA-1", "SHA-1": "SHA-1", "SHA": "SHA-1",
	"DESEDE": "3DES", "TRIPLEDES": "3DES", "DES3": "3DES", "3DES": "3DES",
	"ARCFOUR": "RC4", "RC4": "RC4", "ARC4": "RC4", "BLOWFISH": "Blowfish", "RC2": "RC2", "AES": "AES", "DES": "DES",
	"MD5": "MD5", "MD2": "MD2", "MD4": "MD4", "RSA": "RSA",
}

// parseTransform reads arg with the named transform. ok is false when the
// argument is not the kind of value the transform reads (a variable, say).
func parseTransform(kind string, a Arg) (algInfo, bool) {
	switch kind {
	case "jca":
		return parseJCA(a)
	case "openssl":
		return parseOpenSSL(a)
	case "dotnet":
		return parseDotNet(a)
	case "python_mode":
		if a.Kind != KindIdent || !strings.Contains(a.Text, "MODE_") {
			return algInfo{}, false
		}
		return algInfo{Mode: strings.ToUpper(a.Text[strings.LastIndex(a.Text, "MODE_")+5:])}, true
	}
	return algInfo{}, false
}

func parseJCA(a Arg) (algInfo, bool) {
	if a.Kind != KindString || a.Text == "" {
		return algInfo{}, false
	}
	parts := strings.Split(a.Text, "/")
	alg, bits := strings.TrimSpace(parts[0]), 0
	if i := strings.LastIndexByte(alg, '_'); i > 0 { // AES_128
		if n, err := strconv.Atoi(alg[i+1:]); err == nil && strings.EqualFold(alg[:i], "AES") {
			alg, bits = "AES", n
		}
	}
	if n, ok := jcaNames[strings.ToUpper(alg)]; ok {
		alg = n
	}
	out := algInfo{Algorithm: alg, Bits: bits}
	switch {
	case len(parts) > 1 && strings.TrimSpace(parts[1]) != "":
		out.Mode = strings.ToUpper(strings.TrimSpace(parts[1]))
	case len(parts) == 1 && blockCiphers[alg]:
		out.DefaultMode = "ECB" // the JCA default
	}
	return out, true
}

var openSSLModes = map[string]bool{"ecb": true, "cbc": true, "cfb": true, "cfb1": true, "cfb8": true, "ofb": true, "ctr": true, "gcm": true, "ccm": true, "xts": true, "ocb": true, "wrap": true}

func parseOpenSSL(a Arg) (algInfo, bool) {
	if a.Kind != KindString || a.Text == "" {
		return algInfo{}, false
	}
	s := strings.ToLower(strings.TrimSpace(a.Text))
	toks := strings.Split(s, "-")
	out := algInfo{}
	for _, t := range toks[1:] {
		if openSSLModes[t] {
			out.Mode = strings.ToUpper(t)
		} else if n, err := strconv.Atoi(t); err == nil && out.Bits == 0 {
			out.Bits = n
		}
	}
	head := toks[0]
	switch {
	case head == "md5" || head == "md4" || head == "md2":
		out.Algorithm = strings.ToUpper(head)
	case strings.HasPrefix(head, "sha"):
		out.Bits = 0
		switch num := strings.TrimPrefix(head, "sha"); {
		case num == "1" || num == "" && len(toks) > 1 && toks[1] == "1":
			out.Algorithm = "SHA-1"
		case num == "3" && len(toks) > 1:
			out.Algorithm = "SHA3-" + toks[1]
		case num == "" && len(toks) > 1:
			out.Algorithm = "SHA-" + toks[1]
		case num != "":
			out.Algorithm = "SHA-" + num
		default:
			out.Algorithm = "SHA"
		}
	case strings.HasPrefix(head, "aes"):
		out.Algorithm = "AES"
		if n, err := strconv.Atoi(head[3:]); err == nil {
			out.Bits = n
		}
	case head == "des3" || head == "des" && len(toks) > 1 && strings.HasPrefix(toks[1], "ede"):
		out.Algorithm = "3DES"
		if out.Mode == "" {
			out.Mode = "ECB" // des-ede and des-ede3 name the ECB forms
			if head == "des3" {
				out.Mode = "CBC"
			}
		}
	case head == "des":
		out.Algorithm = "DES"
		if out.Mode == "" {
			out.Mode = "CBC"
		}
	case head == "bf" || head == "blowfish":
		out.Algorithm = "Blowfish"
		if out.Mode == "" {
			out.Mode = "CBC"
		}
	case strings.HasPrefix(head, "rc4"):
		out.Algorithm = "RC4"
	case strings.HasPrefix(head, "rc2"):
		out.Algorithm = "RC2"
	default:
		out.Algorithm = strings.ToUpper(head)
	}
	return out, true
}

var dotnetNames = map[string]string{
	"MD5": "MD5", "SHA1": "SHA-1", "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512",
	"TRIPLEDES": "3DES", "3DES": "3DES", "DES": "DES", "RC2": "RC2", "AES": "AES", "RIJNDAEL": "AES", "RSA": "RSA",
}

func parseDotNet(a Arg) (algInfo, bool) {
	if (a.Kind != KindString && a.Kind != KindIdent) || a.Text == "" {
		return algInfo{}, false
	}
	n := lastSeg(a.Text) // HashAlgorithmName.MD5, System.Security.Cryptography.MD5
	if a.Kind == KindString {
		n = strings.TrimPrefix(a.Text, "System.Security.Cryptography.")
	}
	u := strings.ToUpper(n)
	if m, ok := dotnetNames[u]; ok {
		return algInfo{Algorithm: m}, true
	}
	return algInfo{Algorithm: n}, true
}
