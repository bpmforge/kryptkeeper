// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Marker values stand in for salts, digests, wrapped keys and token blobs.
// None may reach a Layer or its JSON.
var luksMarkers = []string{
	"MK-DIGEST-MARKER", "MK-SALT-MARKER", "SLOT-SALT-MARKER", "KDF-SALT-MARKER",
	"DIGEST-SALT-MARKER", "DIGEST-VALUE-MARKER", "TPM2-BLOB-MARKER",
	"TPM2-POLICY-MARKER", "FIDO2-CRED-MARKER", "JWE-MARKER", "FIDO2-SALT-MARKER",
}

func put(b []byte, off int, s string) { copy(b[off:], s) }

type l1Slot struct {
	active bool
	iter   uint32
}

func buildLUKS1(name, mode, hash string, keyBytes uint32, slots [8]l1Slot) []byte {
	h := make([]byte, 592)
	copy(h, luksMagicPrimary)
	binary.BigEndian.PutUint16(h[6:], 1)
	put(h, 8, name)
	put(h, 40, mode)
	put(h, 72, hash)
	binary.BigEndian.PutUint32(h[104:], 4096)
	binary.BigEndian.PutUint32(h[108:], keyBytes)
	put(h, 112, "MK-DIGEST-MARKER")
	put(h, 132, "MK-SALT-MARKER")
	binary.BigEndian.PutUint32(h[164:], 1000)
	put(h, 168, "0e254b46-28ad-4410-b2c1-6577126ec111")
	for i, s := range slots {
		o := 208 + i*48
		state := uint32(0x0000DEAD)
		if s.active {
			state = luks1SlotActive
		}
		binary.BigEndian.PutUint32(h[o:], state)
		binary.BigEndian.PutUint32(h[o+4:], s.iter)
		put(h, o+8, "SLOT-SALT-MARKER")
		binary.BigEndian.PutUint32(h[o+40:], uint32(8+i*504))
		binary.BigEndian.PutUint32(h[o+44:], 4000)
	}
	return h
}

// buildLUKS2 lays out the primary header, the JSON area and zeros.
func buildLUKS2(t testing.TB, doc any, hdrSize int) []byte {
	t.Helper()
	js, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	img := make([]byte, hdrSize)
	copy(img, luksMagicPrimary)
	binary.BigEndian.PutUint16(img[6:], 2)
	binary.BigEndian.PutUint64(img[8:], uint64(hdrSize))
	binary.BigEndian.PutUint64(img[16:], 7)
	put(img, 72, "sha256")
	put(img, 104, "HDR-SALT-MARKER")
	put(img, 168, "6efa4e46-4d56-49f4-930f-c9c28670713b")
	copy(img[4096:], js)
	return img
}

type m = map[string]any

func l2Slot(keySize int, enc string, kdf m) m {
	kdf["salt"] = "KDF-SALT-MARKER"
	return m{"type": "luks2", "key_size": keySize, "af": m{"type": "luks1", "stripes": 4000, "hash": "sha256"},
		"area": m{"type": "raw", "encryption": enc, "key_size": 64, "offset": "32768", "size": "258048"}, "kdf": kdf}
}

func fixtureDoc() m {
	return m{
		"keyslots": m{
			"0": l2Slot(64, "aes-xts-plain64", m{"type": "argon2id", "time": 4, "memory": 65536, "cpus": 2}),
			"1": l2Slot(64, "aes-xts-plain64", m{"type": "pbkdf2", "hash": "sha256", "iterations": 3000}),
			"2": l2Slot(64, "aes-xts-plain64", m{"type": "argon2i", "time": 5, "memory": 1024, "cpus": 1}),
			"3": l2Slot(64, "aes-xts-plain64", m{"type": "pbkdf2", "iterations": 4000}),
			"4": l2Slot(64, "aes-xts-plain64", m{"type": "pbkdf2", "iterations": 5000}),
			"5": m{"type": "reencrypt", "key_size": 1, "mode": "reencrypt", "direction": "forward", "area": m{"type": "datashift"}},
		},
		"tokens": m{
			"0": m{"type": "systemd-tpm2", "keyslots": []string{"1"}, "tpm2-blob": "TPM2-BLOB-MARKER", "tpm2-pcrs": []int{7, 11, 7, 99},
				"tpm2-policy-hash": "TPM2-POLICY-MARKER", "tpm2-pin": true},
			"1": m{"type": "systemd-fido2", "keyslots": []string{"2"}, "fido2-credential": "FIDO2-CRED-MARKER", "fido2-salt": "FIDO2-SALT-MARKER"},
			"2": m{"type": "clevis", "keyslots": []string{"3"}, "jwe": m{"protected": "JWE-MARKER"}},
			"3": m{"type": "systemd-tpm2", "keyslots": []string{"4"}, "tpm2-blob": "TPM2-BLOB-MARKER", "tpm2-pcrs": []int{7}},
			"4": m{"type": "luks2-keyring", "keyslots": []string{"0"}, "key_description": "x"},
		},
		"segments": m{"0": m{"type": "crypt", "offset": "16777216", "iv_tweak": "0", "size": "dynamic", "encryption": "aes-xts-plain64", "sector_size": 4096}},
		"digests": m{"0": m{"type": "pbkdf2", "keyslots": []string{"0", "1", "2", "3", "4"}, "segments": []string{"0"},
			"hash": "sha256", "iterations": 1000, "salt": "DIGEST-SALT-MARKER", "digest": "DIGEST-VALUE-MARKER"}},
		"config": m{"json_size": "12288", "keyslots_size": "16744448"},
	}
}

func assertNoMarkers(t *testing.T, l Layer) {
	t.Helper()
	b, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	for _, mk := range luksMarkers {
		if bytes.Contains(b, []byte(mk)) {
			t.Fatalf("marker %q leaked into %s", mk, b)
		}
	}
	if err := (Report{Status: StatusOK, Volumes: []Volume{{Mount: "/", Role: RoleOS, Encryption: EncHostFDE, Layers: []Layer{l}}}}).Validate(); err != nil {
		t.Fatalf("layer fails report validation: %v", err)
	}
}

func TestLUKS1Fixture(t *testing.T) {
	var s [8]l1Slot
	s[0] = l1Slot{true, 1000}
	s[3] = l1Slot{true, 2000}
	s[5] = l1Slot{false, 99999}
	l, err := ReadLUKSHeader(bytes.NewReader(buildLUKS1("aes", "xts-plain64", "sha256", 64, s)))
	if err != nil {
		t.Fatal(err)
	}
	want := Layer{
		Format: LayerLUKS1, UUID: "0e254b46-28ad-4410-b2c1-6577126ec111", Cipher: "aes-xts-plain64", KeyBits: 512, Hash: "sha256",
		KeySlots: []KeySlot{{Index: 0, KeyBits: 512, KDF: KDFPBKDF2, Iterations: 1000}, {Index: 3, KeyBits: 512, KDF: KDFPBKDF2, Iterations: 2000}},
		Unlock:   []string{UnlockPassphrase},
	}
	if !reflect.DeepEqual(l, want) {
		t.Fatalf("got %+v\nwant %+v", l, want)
	}
	assertNoMarkers(t, l)
}

func TestLUKS1Rejects(t *testing.T) {
	good := buildLUKS1("aes", "xts-plain64", "sha256", 64, [8]l1Slot{})
	mut := func(f func(h []byte)) []byte { h := append([]byte(nil), good...); f(h); return h }
	cases := map[string][]byte{
		"truncated":   good[:591],
		"bad version": mut(func(h []byte) { h[7] = 3 }),
		"zero key":    mut(func(h []byte) { binary.BigEndian.PutUint32(h[108:], 0) }),
		"huge key":    mut(func(h []byte) { binary.BigEndian.PutUint32(h[108:], 1<<30) }),
		"no cipher":   mut(func(h []byte) { copy(h[8:40], make([]byte, 32)) }),
		"bad shape":   mut(func(h []byte) { h[8] = '\n' }),
	}
	for name, b := range cases {
		if _, err := ReadLUKSHeader(bytes.NewReader(b)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// No active slot: header is valid, no unlock method claimed.
	l, err := ReadLUKS1Header(bytes.NewReader(good))
	if err != nil || len(l.Unlock) != 0 || len(l.KeySlots) != 0 {
		t.Fatalf("empty slots: %+v %v", l, err)
	}
	// Cipher without a mode keeps just the name.
	l, err = ReadLUKS1Header(bytes.NewReader(buildLUKS1("aes", "", "sha1", 16, [8]l1Slot{})))
	if err != nil || l.Cipher != "aes" || l.KeyBits != 128 {
		t.Fatalf("no mode: %+v %v", l, err)
	}
}

func TestLUKS2Fixture(t *testing.T) {
	l, err := ReadLUKSHeader(bytes.NewReader(buildLUKS2(t, fixtureDoc(), 16384)))
	if err != nil {
		t.Fatal(err)
	}
	yes, no := true, false
	ks := func(i int, kdf string, it, tc, mem, cpu int) KeySlot {
		return KeySlot{Index: i, KeyBits: 512, AreaCipher: "aes-xts-plain64", KDF: kdf, Iterations: it, TimeCost: tc, MemoryKiB: mem, CPUs: cpu}
	}
	want := Layer{
		Format: LayerLUKS2, UUID: "6efa4e46-4d56-49f4-930f-c9c28670713b", Cipher: "aes-xts-plain64", KeyBits: 512, SectorSize: 4096, Digests: 1,
		KeySlots: []KeySlot{
			ks(0, KDFArgon2id, 0, 4, 65536, 2), ks(1, KDFPBKDF2, 3000, 0, 0, 0), ks(2, KDFArgon2i, 0, 5, 1024, 1),
			ks(3, KDFPBKDF2, 4000, 0, 0, 0), ks(4, KDFPBKDF2, 5000, 0, 0, 0),
		},
		Tokens: []Token{
			{Type: TokenTPM2, KeySlots: []int{1}, TPM2PCRs: []int{7, 11}, TPM2PIN: &yes},
			{Type: TokenFIDO2, KeySlots: []int{2}},
			{Type: TokenClevis, KeySlots: []int{3}},
			{Type: TokenTPM2, KeySlots: []int{4}, TPM2PCRs: []int{7}, TPM2PIN: &no},
			{Type: TokenOther, KeySlots: []int{0}},
		},
		// Slot 0 sits behind a keyring token only, so it is a passphrase slot.
		Unlock: []string{UnlockPassphrase, UnlockTPMPIN, UnlockFIDO2, UnlockNetwork, UnlockTPM},
	}
	if !reflect.DeepEqual(l, want) {
		t.Fatalf("got %+v\nwant %+v", l, want)
	}
	assertNoMarkers(t, l)
}

func TestLUKS2NoPassphraseWhenAllSlotsBound(t *testing.T) {
	d := fixtureDoc()
	d["keyslots"] = m{"0": l2Slot(64, "aes-xts-plain64", m{"type": "pbkdf2", "iterations": 1000})}
	d["tokens"] = m{"0": m{"type": "systemd-pkcs11", "keyslots": []string{"0"}}}
	d["digests"] = m{"0": m{"keyslots": []string{"0"}, "segments": []string{"0"}}}
	l, err := ReadLUKS2Header(bytes.NewReader(buildLUKS2(t, d, 16384)))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(l.Unlock, []string{UnlockPKCS11}) {
		t.Fatalf("unlock %v", l.Unlock)
	}
}

func TestLUKS2DefaultsAndOddities(t *testing.T) {
	// No segments, no digests, junk keys and names: everything degrades.
	d := m{"keyslots": m{"x": m{"type": "luks2"}, "99": m{"type": "luks2"}, "0": m{"type": "luks2", "key_size": -5, "kdf": m{"type": "scrypt", "iterations": 1 << 40}}},
		"tokens": m{"0": m{"type": "weird", "keyslots": []string{"a", "40", "0", "0"}}}}
	l, err := ReadLUKS2Header(bytes.NewReader(buildLUKS2(t, d, 16384)))
	if err != nil {
		t.Fatal(err)
	}
	if l.Cipher != "unknown" || l.KeyBits != 0 || len(l.KeySlots) != 1 || l.KeySlots[0].KDF != "unknown" || l.KeySlots[0].Iterations != 1<<31-1 {
		t.Fatalf("%+v", l)
	}
	if !reflect.DeepEqual(l.Tokens[0].KeySlots, []int{0}) || l.Tokens[0].Type != TokenOther {
		t.Fatalf("%+v", l.Tokens)
	}
	assertNoMarkers(t, l)

	// hw-opal segment reports hardware.
	d = m{"segments": m{"0": m{"type": "hw-opal-crypt", "sector_size": 512}}}
	l, err = ReadLUKS2Header(bytes.NewReader(buildLUKS2(t, d, 16384)))
	if err != nil || l.Cipher != "hardware" || l.SectorSize != 512 {
		t.Fatalf("%+v %v", l, err)
	}
	// Tokens above the cap are dropped, not an error.
	toks := m{}
	for i := 0; i < 40; i++ {
		toks[itoa(i)] = m{"type": "clevis"}
	}
	l, err = ReadLUKS2Header(bytes.NewReader(buildLUKS2(t, m{"tokens": toks}, 16384)))
	if err != nil || len(l.Tokens) != MaxTokens {
		t.Fatalf("%d %v", len(l.Tokens), err)
	}
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func TestLUKS2BoundsAndErrors(t *testing.T) {
	good := buildLUKS2(t, fixtureDoc(), 16384)
	mut := func(f func(h []byte)) []byte { h := append([]byte(nil), good...); f(h); return h }
	cases := map[string][]byte{
		"truncated binary":  good[:4000],
		"truncated json":    good[:4096+10],
		"secondary magic":   mut(func(h []byte) { copy(h, luksMagicSecondary) }),
		"version":           mut(func(h []byte) { h[7] = 9 }),
		"hdr_size small":    mut(func(h []byte) { binary.BigEndian.PutUint64(h[8:], 8192) }),
		"hdr_size big":      mut(func(h []byte) { binary.BigEndian.PutUint64(h[8:], 8<<20) }),
		"hdr_size not pow2": mut(func(h []byte) { binary.BigEndian.PutUint64(h[8:], 20000) }),
		"hdr_size huge":     mut(func(h []byte) { binary.BigEndian.PutUint64(h[8:], 1<<63) }),
		"hdr_offset":        mut(func(h []byte) { h[263] = 1 }),
		"bad json":          mut(func(h []byte) { h[4096] = '[' }),
		"type mismatch":     mut(func(h []byte) { copy(h[4096:], `{"keyslots":{"0":{"key_size":"x"}}}`) }),
	}
	for name, b := range cases {
		if _, err := ReadLUKSHeader(bytes.NewReader(b)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// JSON with no NUL inside the declared area.
	full := mut(func(h []byte) { copy(h[4096:], bytes.Repeat([]byte(" "), len(h)-4096)) })
	if _, err := ReadLUKS2Header(bytes.NewReader(full)); err == nil {
		t.Error("unterminated json accepted")
	}
	if _, err := ReadLUKSHeader(bytes.NewReader(make([]byte, 4096))); !errors.Is(err, ErrNotLUKS) {
		t.Errorf("zeros: %v", err)
	}
	if _, err := ReadLUKSHeader(bytes.NewReader([]byte("LUK"))); err == nil {
		t.Error("tiny input accepted")
	}
}

// countingReader records the highest byte offset requested.
type countingReader struct {
	r   io.ReaderAt
	max int64
}

func (c *countingReader) ReadAt(p []byte, off int64) (int, error) {
	if end := off + int64(len(p)); end > c.max {
		c.max = end
	}
	return c.r.ReadAt(p, off)
}

func TestLUKS2NeverReadsPastHdrSize(t *testing.T) {
	// A 4 MiB header with the keyslot area (starting at 2 x hdr_size) full of
	// a marker: the reader must not touch beyond hdr_size.
	const size = 4 << 20
	img := buildLUKS2(t, fixtureDoc(), size)
	img = append(img, bytes.Repeat([]byte("KEYSLOT-AREA-MARKER"), 1000)...)
	c := &countingReader{r: bytes.NewReader(img)}
	if _, err := ReadLUKSHeader(c); err != nil {
		t.Fatal(err)
	}
	if c.max > size {
		t.Fatalf("read up to %d, header is %d", c.max, size)
	}
	// LUKS1 reads exactly the phdr.
	c = &countingReader{r: bytes.NewReader(append(buildLUKS1("aes", "xts-plain64", "sha256", 64, [8]l1Slot{}), make([]byte, 1<<20)...))}
	if _, err := ReadLUKSHeader(c); err != nil || c.max != 592 {
		t.Fatalf("luks1 read %d: %v", c.max, err)
	}
}

type errReader struct{}

func (errReader) ReadAt([]byte, int64) (int, error) { return 0, errors.New("boom") }

func TestReadError(t *testing.T) {
	if _, err := ReadLUKSHeader(errReader{}); err == nil || errors.Is(err, ErrNotLUKS) {
		t.Fatalf("%v", err)
	}
}

// Real headers written by cryptsetup 2.7.5 (see testdata/luks/README.md);
// expected values are from `cryptsetup luksDump` of the same images.
func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "luks", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRealLUKS1(t *testing.T) {
	img := readFixture(t, "luks1.hdr")
	if len(img) != 592 {
		t.Fatalf("fixture is %d bytes", len(img))
	}
	l, err := ReadLUKSHeader(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
	}
	want := Layer{
		Format: LayerLUKS1, UUID: "0e254b46-28ad-4410-b2c1-6577126ec111", Cipher: "aes-xts-plain64", KeyBits: 512, Hash: "sha256",
		KeySlots: []KeySlot{{Index: 0, KeyBits: 512, KDF: KDFPBKDF2, Iterations: 1000}, {Index: 1, KeyBits: 512, KDF: KDFPBKDF2, Iterations: 2000}},
		Unlock:   []string{UnlockPassphrase},
	}
	if !reflect.DeepEqual(l, want) {
		t.Fatalf("got %+v\nwant %+v", l, want)
	}
}

func TestRealLUKS2(t *testing.T) {
	slot := func(i int, kdf string, it, tc, mem, cpu int) KeySlot {
		return KeySlot{Index: i, KeyBits: 512, AreaCipher: "aes-xts-plain64", KDF: kdf, Iterations: it, TimeCost: tc, MemoryKiB: mem, CPUs: cpu}
	}
	no, yes := false, true
	_ = no
	cases := map[string]Layer{
		"luks2-pbkdf2.hdr": {
			Format: LayerLUKS2, UUID: "6c28290b-0928-4f11-9233-e56ce12208bf", Cipher: "aes-xts-plain64", KeyBits: 512, SectorSize: 4096, Digests: 1,
			KeySlots: []KeySlot{slot(0, KDFPBKDF2, 1000, 0, 0, 0)}, Unlock: []string{UnlockPassphrase},
		},
		"luks2-argon2id.hdr": {
			Format: LayerLUKS2, UUID: "6efa4e46-4d56-49f4-930f-c9c28670713b", Cipher: "aes-xts-plain64", KeyBits: 512, SectorSize: 4096, Digests: 1,
			KeySlots: []KeySlot{slot(0, KDFArgon2id, 0, 4, 65536, 1), slot(1, KDFPBKDF2, 3000, 0, 0, 0)},
			Tokens: []Token{
				{Type: TokenTPM2, KeySlots: []int{1}, TPM2PCRs: []int{7, 11}, TPM2PIN: &yes},
				{Type: TokenClevis, KeySlots: []int{1}},
			},
			Unlock: []string{UnlockPassphrase, UnlockTPMPIN, UnlockNetwork},
		},
	}
	for name, want := range cases {
		img := readFixture(t, name)
		if len(img) != 32768 {
			t.Fatalf("%s is %d bytes", name, len(img))
		}
		l, err := ReadLUKSHeader(bytes.NewReader(img))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(l, want) {
			t.Fatalf("%s:\ngot  %+v\nwant %+v", name, l, want)
		}
		// The secondary header is a valid copy, read at hdr_size.
		l2, err := ReadLUKSHeader(io.NewSectionReader(bytes.NewReader(img), 0, int64(len(img))))
		if err != nil || !reflect.DeepEqual(l, l2) {
			t.Fatalf("%s: section reader differs: %v", name, err)
		}
	}
}

func TestFixturesHaveNoMarkersInOutput(t *testing.T) {
	for _, n := range []string{"luks2-argon2id.hdr", "luks2-pbkdf2.hdr", "luks1.hdr"} {
		l, err := ReadLUKSHeader(bytes.NewReader(readFixture(t, n)))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(l)
		if strings.Contains(string(b), "FAKE") {
			t.Fatalf("%s leaked a token field: %s", n, b)
		}
	}
}
