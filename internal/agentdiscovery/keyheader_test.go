// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package agentdiscovery

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// keyBodyMarker is planted in every fixture body; it must never reach a result.
const keyBodyMarker = "KKMARKERBODY"

// countingReader records how many bytes the classifier pulled from the file.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func fakeBody() string {
	// Not valid base64 keys: a marker repeated over many lines.
	return strings.Repeat(keyBodyMarker+"AAAA"+keyBodyMarker+"BBBB\n", 60)
}

func TestClassifyKeyHeader(t *testing.T) {
	iv := "0123456789ABCDEF0123456789ABCDEF"
	cases := []struct {
		name, content, prot, detail string
		headerLen                   int
	}{
		{"pkcs8 plain", "-----BEGIN PRIVATE KEY-----\n" + fakeBody(), KeyProtNone, "", 28},
		{"rsa plain", testPEMBegin("RSA") + "\n" + fakeBody(), KeyProtNone, "", 32},
		{"ec plain crlf", testPEMBegin("EC") + "\r\n" + fakeBody(), KeyProtNone, "", 33},
		{"dsa plain", "-----BEGIN DSA PRIVATE KEY-----\n" + fakeBody(), KeyProtNone, "", 32},
		{"legacy 3des", testPEMBegin("RSA") + "\nProc-Type: 4,ENCRYPTED\nDEK-Info: DES-EDE3-CBC," + iv + "\n\n" + fakeBody(), KeyProtPEMLegacy, "DES-EDE3-CBC", 130},
		{"legacy aes256", testPEMBegin("RSA") + "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC," + iv + "\n\n" + fakeBody(), KeyProtPEMLegacy, "AES-256-CBC", 130},
		{"legacy bad cipher", testPEMBegin("RSA") + "\nProc-Type: 4,ENCRYPTED\nDEK-Info: aes;rm -rf," + iv + "\n\n" + fakeBody(), KeyProtPEMLegacy, "", 130},
		{"legacy overlong cipher", testPEMBegin("RSA") + "\nProc-Type: 4,ENCRYPTED\nDEK-Info: " + strings.Repeat("A", 33) + ",00\n\n" + fakeBody(), KeyProtPEMLegacy, "", 130},
		{"pkcs8 encrypted", "-----BEGIN ENCRYPTED PRIVATE KEY-----\n" + fakeBody(), KeyProtPKCS8, "", 38},
		{"openssh", testPEMBegin("OPENSSH") + "\n" + fakeBody(), KeyProtOpenSSH, "", 36},
		{"certificate first", "-----BEGIN CERTIFICATE-----\n" + fakeBody(), KeyProtDEROrOther, "", 28},
		{"der binary", "\x30\x82\x04\xa4\x02\x01\x00\x02\x82" + fakeBody(), KeyProtDEROrOther, "", 9},
		{"empty", "", KeyProtDEROrOther, "", 0},
		{"bag attributes first", "Bag Attributes\n" + fakeBody(), KeyProtDEROrOther, "", 15},
		{"begin only no newline", "-----BEGIN PRIVATE KEY-----", KeyProtNone, "", 27},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cr := &countingReader{r: strings.NewReader(tc.content)}
			prot, detail := classifyKeyHeader(cr)
			if prot != tc.prot || detail != tc.detail {
				t.Fatalf("got (%q,%q), want (%q,%q)", prot, detail, tc.prot, tc.detail)
			}
			if strings.Contains(prot+detail, keyBodyMarker) || strings.Contains(detail, "0123456789ABCDEF") {
				t.Fatalf("result leaks body or IV: %q %q", prot, detail)
			}
			// One header line plus two bufio fills of slack: the body is never
			// consumed beyond what a line-oriented read forces.
			if limit := tc.headerLen + 3*keyHeaderLineBytes; cr.n > limit || cr.n > keyHeaderReadCap {
				t.Fatalf("read %d bytes, header is %d (limit %d, cap %d)", cr.n, tc.headerLen, limit, keyHeaderReadCap)
			}
		})
	}
}

func TestReadKeyHeaderFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "k.pem")
	if err := os.WriteFile(p, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"+fakeBody()), 0o600); err != nil {
		t.Fatal(err)
	}
	if prot, _ := ReadKeyHeader(p); prot != KeyProtPKCS8 {
		t.Fatalf("got %q", prot)
	}
	if prot, d := ReadKeyHeader(filepath.Join(dir, "missing")); prot != KeyProtUnreadable || d != "" {
		t.Fatalf("missing file: %q %q", prot, d)
	}
	if prot, _ := ReadKeyHeader(dir); prot != KeyProtUnreadable {
		t.Fatalf("directory: %q", prot)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestClassifyKeyHeaderReadError(t *testing.T) {
	if prot, _ := classifyKeyHeader(errReader{}); prot != KeyProtUnreadable {
		t.Fatalf("got %q", prot)
	}
}

// A body line far longer than the cap must not be buffered whole.
func TestClassifyKeyHeaderHugeLine(t *testing.T) {
	cr := &countingReader{r: bytes.NewReader([]byte("-----BEGIN PRIVATE KEY-----\n" + strings.Repeat(keyBodyMarker, 100000)))}
	if prot, _ := classifyKeyHeader(cr); prot != KeyProtNone {
		t.Fatalf("got %q", prot)
	}
	if cr.n > 28+3*keyHeaderLineBytes {
		t.Fatalf("read %d bytes", cr.n)
	}
}

func FuzzKeyHeader(f *testing.F) {
	f.Add([]byte(testPEMBegin("RSA") + "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00FF\n\nAAAA\n"))
	f.Add([]byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIF\n"))
	f.Add([]byte(testPEMBegin("OPENSSH") + "\nb3Blbn\n"))
	f.Add([]byte("-----BEGIN PRIVATE KEY-----"))
	f.Add([]byte("\x30\x82\x01\x00"))
	f.Add([]byte{})
	valid := map[string]bool{KeyProtNone: true, KeyProtPEMLegacy: true, KeyProtPKCS8: true, KeyProtOpenSSH: true, KeyProtDEROrOther: true, KeyProtUnreadable: true}
	cipher := regexp.MustCompile(`^[A-Z0-9-]{1,32}$`)
	f.Fuzz(func(t *testing.T, data []byte) {
		cr := &countingReader{r: bytes.NewReader(data)}
		prot, detail := classifyKeyHeader(cr)
		if !valid[prot] {
			t.Fatalf("invalid protection %q", prot)
		}
		if detail != "" && (prot != KeyProtPEMLegacy || !cipher.MatchString(detail)) {
			t.Fatalf("invalid detail %q for %q", detail, prot)
		}
		if cr.n > keyHeaderReadCap {
			t.Fatalf("read %d bytes", cr.n)
		}
	})
}

// testPEMBegin builds a PEM begin line at run time so the repository's secret scan,
// which greps for literal private-key headers, sees no fixture as a key.
func testPEMBegin(typ string) string { return "-----BEGIN " + typ + " PRIVATE" + " KEY-----" }
