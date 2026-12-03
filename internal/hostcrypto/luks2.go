// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
)

// The structs below declare only the fields the report keeps. encoding/json
// parses past every other member (salt, digest, tpm2-blob, tpm2-policy-hash,
// fido2-credential, jwe, ...) without storing it, so those values never land
// in memory this package keeps.
type luks2JSON struct {
	Keyslots map[string]luks2Keyslot `json:"keyslots"`
	Segments map[string]luks2Segment `json:"segments"`
	Digests  map[string]luks2Digest  `json:"digests"`
	Tokens   map[string]luks2Token   `json:"tokens"`
}

type luks2Keyslot struct {
	Type    string `json:"type"`
	KeySize int64  `json:"key_size"`
	Area    struct {
		Encryption string `json:"encryption"`
	} `json:"area"`
	KDF struct {
		Type       string `json:"type"`
		Iterations int64  `json:"iterations"`
		Time       int64  `json:"time"`
		Memory     int64  `json:"memory"`
		CPUs       int64  `json:"cpus"`
	} `json:"kdf"`
}

type luks2Segment struct {
	Type       string `json:"type"`
	Encryption string `json:"encryption"`
	SectorSize int64  `json:"sector_size"`
}

// luks2Digest keeps only the bindings: the digest and its salt are not
// declared, so they are skipped.
type luks2Digest struct {
	Keyslots []string `json:"keyslots"`
	Segments []string `json:"segments"`
}

type luks2Token struct {
	Type     string   `json:"type"`
	Keyslots []string `json:"keyslots"`
	PCRs     []int    `json:"tpm2-pcrs"`
	PIN      *bool    `json:"tpm2-pin"`
}

// ReadLUKS2Header reads the primary binary header and the JSON area that
// follows it, up to the declared hdr_size and never past it. The key slot
// area starts at or after the secondary header (2 x hdr_size) and is not read.
func ReadLUKS2Header(r io.ReaderAt) (Layer, error) {
	var bin [luks2BinHdrLen]byte
	if err := readFullAt(r, bin[:], 0); err != nil {
		return Layer{}, err
	}
	hdrSize, uuid, err := parseLUKS2Binary(bin[:])
	if err != nil {
		return Layer{}, err
	}
	jsonLen := int(hdrSize) - luks2BinHdrLen
	// The area is a NUL-terminated C string followed by zeros, so stop at the
	// first sector holding a NUL instead of allocating the whole area.
	var area []byte
	chunk := make([]byte, luks2BinHdrLen)
	for off := 0; off < jsonLen; off += luks2BinHdrLen {
		n := luks2BinHdrLen
		if jsonLen-off < n {
			n = jsonLen - off
		}
		if err := readFullAt(r, chunk[:n], int64(luks2BinHdrLen+off)); err != nil {
			return Layer{}, err
		}
		if i := bytes.IndexByte(chunk[:n], 0); i >= 0 {
			area = append(area, chunk[:i]...)
			return parseLUKS2JSON(area, uuid)
		}
		area = append(area, chunk[:n]...)
	}
	return Layer{}, errors.New("LUKS2 JSON area is not NUL terminated")
}

func parseLUKS2Binary(bin []byte) (hdrSize uint64, uuid string, err error) {
	if len(bin) < luks2BinHdrLen {
		return 0, "", errors.New("LUKS2 binary header is truncated")
	}
	if !bytes.Equal(bin[:luksMagicLen], luksMagicPrimary) {
		if bytes.Equal(bin[:luksMagicLen], luksMagicSecondary) {
			return 0, "", errors.New("LUKS2 header at offset 0 is a secondary header")
		}
		return 0, "", ErrNotLUKS
	}
	if v := binary.BigEndian.Uint16(bin[6:8]); v != 2 {
		return 0, "", fmt.Errorf("not a LUKS2 header: version %d", v)
	}
	hdrSize = binary.BigEndian.Uint64(bin[8:16])
	// Table 1 of the spec: powers of two from 16 KiB to 4 MiB.
	if hdrSize < luks2MinHdrSize || hdrSize > luks2MaxHdrSize || hdrSize&(hdrSize-1) != 0 {
		return 0, "", fmt.Errorf("LUKS2 hdr_size %d is not an allowed value", hdrSize)
	}
	// hdr_offset (offset 256) must equal the physical offset, 0 for the primary.
	if binary.BigEndian.Uint64(bin[256:264]) != 0 {
		return 0, "", errors.New("LUKS2 hdr_offset does not match the primary header position")
	}
	return hdrSize, uuidOrEmpty(cString(bin[168:208])), nil
}

// byIndex keys a JSON object whose names are decimal numbers (spec section 3)
// by that number. Names that are not numbers, or above max, are dropped; for
// two names with one value ("1", "01") the lexically first wins.
func byIndex[V any](m map[string]V, max int) (map[int]V, []int) {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make(map[int]V, len(m))
	for _, k := range names {
		n, err := strconv.Atoi(k)
		if err != nil || n < 0 || n > max {
			continue
		}
		if _, dup := out[n]; !dup {
			out[n] = m[k]
		}
	}
	ids := make([]int, 0, len(out))
	for n := range out {
		ids = append(ids, n)
	}
	sort.Ints(ids)
	return out, ids
}

// refs converts a JSON array of decimal names to keyslot indexes in range.
func refs(names []string) []int {
	var out []int
	seen := map[int]bool{}
	for _, s := range names {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > luks2MaxSlotIndex || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Ints(out)
	return out
}

func tokenType(t string) string {
	switch t {
	case TokenTPM2, TokenFIDO2, TokenPKCS11, TokenClevis:
		return t
	}
	return TokenOther
}

func kdfType(t string) string {
	switch t {
	case KDFPBKDF2, KDFArgon2i, KDFArgon2id:
		return t
	}
	return "unknown"
}

func parseLUKS2JSON(doc []byte, uuid string) (Layer, error) {
	var j luks2JSON
	if err := json.Unmarshal(doc, &j); err != nil {
		return Layer{}, errors.New("LUKS2 JSON area is not valid metadata")
	}
	l := Layer{Format: LayerLUKS2, UUID: uuid, Cipher: "unknown"}

	segs, segIDs := byIndex(j.Segments, math.MaxInt32)
	segID := -1
	if len(segIDs) > 0 {
		segID = segIDs[0]
		seg := segs[segID]
		switch {
		case seg.Encryption != "" && shapeOK(seg.Encryption):
			l.Cipher = seg.Encryption
		case strings.HasPrefix(seg.Type, "hw-opal"):
			l.Cipher = "hardware"
		}
		if seg.SectorSize > 0 && seg.SectorSize <= 65536 {
			l.SectorSize = int(seg.SectorSize)
		}
	}

	slots, slotIDs := byIndex(j.Keyslots, luks2MaxSlotIndex)
	active := map[int]bool{}
	for _, id := range slotIDs {
		k := slots[id]
		// "reencrypt" slots hold recovery data, not a key anyone unlocks with.
		if k.Type != "luks2" {
			continue
		}
		active[id] = true
		ks := KeySlot{
			Index:   id,
			KeyBits: clampCost(k.KeySize) * 8,
			KDF:     kdfType(k.KDF.Type),
		}
		if ks.KeyBits > 1024 {
			ks.KeyBits = 0
		}
		if shapeOK(k.Area.Encryption) {
			ks.AreaCipher = k.Area.Encryption
		}
		ks.Iterations = clampCost(k.KDF.Iterations)
		ks.TimeCost = clampCost(k.KDF.Time)
		ks.MemoryKiB = clampCost(k.KDF.Memory)
		ks.CPUs = clampCost(k.KDF.CPUs)
		l.KeySlots = append(l.KeySlots, ks)
	}

	// Key size of the volume key: the keyslot behind the digest that covers
	// the data segment.
	digests, digestIDs := byIndex(j.Digests, math.MaxInt32)
	l.Digests = len(digestIDs)
	if l.Digests > 64 {
		l.Digests = 64
	}
	if segID >= 0 {
		for _, id := range digestIDs {
			d := digests[id]
			covers := false
			for _, s := range d.Segments {
				if n, err := strconv.Atoi(s); err == nil && n == segID {
					covers = true
				}
			}
			if !covers {
				continue
			}
			for _, s := range refs(d.Keyslots) {
				if active[s] {
					l.KeyBits = clampCost(slots[s].KeySize) * 8
					break
				}
			}
			if l.KeyBits != 0 {
				break
			}
		}
		if l.KeyBits > 1024 {
			l.KeyBits = 0
		}
	}

	toks, tokIDs := byIndex(j.Tokens, math.MaxInt32)
	bound := map[int]bool{}
	var unlock []string
	add := func(m string) {
		for _, u := range unlock {
			if u == m {
				return
			}
		}
		unlock = append(unlock, m)
	}
	for _, id := range tokIDs {
		t := toks[id]
		typ := tokenType(t.Type)
		out := Token{Type: typ, KeySlots: refs(t.Keyslots)}
		method := ""
		switch typ {
		case TokenTPM2:
			pin := t.PIN != nil && *t.PIN
			out.TPM2PIN = &pin
			out.TPM2PCRs = pcrList(t.PCRs)
			method = UnlockTPM
			if pin {
				method = UnlockTPMPIN
			}
		case TokenFIDO2:
			method = UnlockFIDO2
		case TokenPKCS11:
			method = UnlockPKCS11
		case TokenClevis:
			method = UnlockNetwork
		}
		if method != "" {
			add(method)
			// Only a recognised secret-holding token binds a slot: a keyring
			// token still hands the slot a typed passphrase.
			for _, s := range out.KeySlots {
				bound[s] = true
			}
		}
		if len(l.Tokens) < MaxTokens {
			l.Tokens = append(l.Tokens, out)
		}
	}

	for _, id := range slotIDs {
		if active[id] && !bound[id] {
			unlock = append([]string{UnlockPassphrase}, unlock...)
			break
		}
	}
	l.Unlock = unlock
	return l, nil
}

func pcrList(in []int) []int {
	var out []int
	seen := map[int]bool{}
	for _, p := range in {
		if p < 0 || p > 23 || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}
