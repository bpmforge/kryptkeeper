// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package btposture

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
)

const saltSize = 32

var reAddress = regexp.MustCompile(`^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$`)

func parseAddress(s string) ([6]byte, error) {
	var out [6]byte
	if !reAddress.MatchString(s) {
		return out, errors.New("not a Bluetooth address")
	}
	for i := range out {
		b, err := hex.DecodeString(s[i*3 : i*3+2])
		if err != nil {
			return out, err
		}
		out[i] = b[0]
	}
	return out, nil
}

// DeviceRef is the D-359 device reference: HMAC-SHA256 keyed with the host
// salt over adapter||device (6 bytes each), truncated to 16 bytes. The 48-bit
// address space is brute-forceable without the salt, which never leaves the host.
func DeviceRef(salt []byte, adapter, device string) (string, error) {
	if len(salt) == 0 {
		return "", errors.New("empty salt")
	}
	a, err := parseAddress(adapter)
	if err != nil {
		return "", fmt.Errorf("adapter address: %w", err)
	}
	d, err := parseAddress(device)
	if err != nil {
		return "", fmt.Errorf("device address: %w", err)
	}
	m := hmac.New(sha256.New, salt)
	m.Write(a[:])
	m.Write(d[:])
	return hex.EncodeToString(m.Sum(nil)[:16]), nil
}

// LoadOrCreateSalt returns the host salt, creating it on first use. A file
// that is the wrong size or readable by group/world is refused rather than
// repaired: a salt someone else could have read no longer protects the refs.
func LoadOrCreateSalt(path string) ([]byte, error) {
	salt, err := readSalt(path)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return salt, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create salt directory: %w", err)
	}
	fresh := make([]byte, saltSize)
	if _, err := rand.Read(fresh); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	// Temp file plus link gives an atomic no-overwrite create, so two racing
	// starts agree on one salt and a crash never leaves a short file at path.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".salt-*")
	if err != nil {
		return nil, fmt.Errorf("create salt: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(fresh); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("write salt: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("write salt: %w", err)
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return nil, fmt.Errorf("chmod salt: %w", err)
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return readSalt(path)
		}
		return nil, fmt.Errorf("install salt: %w", err)
	}
	return fresh, nil
}

func readSalt(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("salt file is not a regular file")
	}
	if fi.Size() != saltSize {
		return nil, fmt.Errorf("salt file is %d bytes, want %d", fi.Size(), saltSize)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("salt file is accessible to group or others")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) != saltSize {
		return nil, errors.New("salt file changed while reading")
	}
	return b, nil
}
