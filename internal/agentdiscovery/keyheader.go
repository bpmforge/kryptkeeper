// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package agentdiscovery

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"regexp"
)

// W44-06 (D-360): how a private key file is protected, read from its PEM
// header lines and nothing after them. The reader stops at the first line
// that is not the BEGIN line or an RFC 1421 header, so no base64 line is ever
// buffered beyond one small read, kept, decoded or parsed.

// KeyProtection values; they are the HostFile.KeyProtection wire values.
const (
	KeyProtNone        = "none"
	KeyProtPEMLegacy   = "pem_legacy"
	KeyProtPKCS8       = "pkcs8"
	KeyProtOpenSSH     = "openssh"
	KeyProtDEROrOther  = "der_or_other"
	KeyProtUnreadable  = "unreadable"
	keyHeaderReadCap   = 1024
	keyHeaderLineBytes = 128 // a header line is under ~70 bytes; a longer one is not a header
)

// reKeyCipher bounds what is copied from DEK-Info so a hostile file cannot
// put arbitrary text on the wire.
var reKeyCipher = regexp.MustCompile(`^[A-Z0-9-]{1,32}$`)

var (
	pemBegin     = []byte("-----BEGIN ")
	pemDashes    = []byte("-----")
	procTypePfx  = []byte("Proc-Type:")
	dekInfoPfx   = []byte("DEK-Info:")
	encryptedTok = []byte("ENCRYPTED")
)

// ReadKeyHeader returns the protection of the key file at path and, for a
// legacy encrypted PEM, the DEK-Info cipher name. It reads at most 1 KiB.
func ReadKeyHeader(path string) (protection, detail string) {
	f, err := os.Open(path)
	if err != nil {
		return KeyProtUnreadable, ""
	}
	defer f.Close()
	return classifyKeyHeader(f)
}

// classifyKeyHeader is ReadKeyHeader over any reader, so tests can count the
// bytes pulled from the file.
func classifyKeyHeader(r io.Reader) (protection, detail string) {
	br := bufio.NewReaderSize(io.LimitReader(r, keyHeaderReadCap), keyHeaderLineBytes)

	line, err := br.ReadSlice('\n')
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
		return KeyProtUnreadable, ""
	}
	line = bytes.TrimRight(line, "\r\n")
	if !bytes.HasPrefix(line, pemBegin) || !bytes.HasSuffix(line, pemDashes) || len(line) < len(pemBegin)+len(pemDashes) {
		return KeyProtDEROrOther, ""
	}
	label := string(line[len(pemBegin) : len(line)-len(pemDashes)])

	encrypted := false
	cipher := ""
	for err == nil {
		line, err = br.ReadSlice('\n')
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
			return KeyProtUnreadable, ""
		}
		line = bytes.TrimRight(line, "\r\n")
		switch {
		case bytes.HasPrefix(line, procTypePfx):
			encrypted = encrypted || bytes.Contains(line, encryptedTok)
		case bytes.HasPrefix(line, dekInfoPfx):
			rest := bytes.TrimSpace(line[len(dekInfoPfx):])
			if i := bytes.IndexByte(rest, ','); i >= 0 {
				rest = rest[:i] // the IV after the comma is dropped here
			}
			if reKeyCipher.Match(rest) {
				cipher = string(rest)
			}
		default:
			err = io.EOF // first non-header line (including the blank one): stop
		}
	}

	switch label {
	case "ENCRYPTED PRIVATE KEY":
		return KeyProtPKCS8, ""
	case "OPENSSH PRIVATE KEY":
		return KeyProtOpenSSH, ""
	case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY":
		if encrypted {
			return KeyProtPEMLegacy, cipher
		}
		return KeyProtNone, ""
	}
	return KeyProtDEROrOther, ""
}
