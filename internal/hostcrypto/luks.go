// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

// On-disk layouts, verified against the primary specifications:
//
//   - LUKS1: "LUKS On-Disk Format Specification Version 1.2.3", section 3
//     (Figure 1: PHDR layout, Figure 2: key slot layout) and the appendix
//     constants LUKS_KEY_ENABLED 0x00AC71F3 / LUKS_KEY_DISABLED 0x0000DEAD.
//     gitlab.com/cryptsetup/cryptsetup docs/on-disk-format.pdf.
//   - LUKS2: "LUKS2 On-Disk Format Specification", section 2 (Figure 2: binary
//     header, Table 1: secondary header offsets), 2.2 (JSON area size is
//     hdr_size - 4096) and section 3 (JSON metadata objects).
//     gitlab.com/cryptsetup/LUKS2-docs.
//
// All integers are big-endian.
const (
	luksMagicLen = 6

	luks1HeaderLen   = 592
	luks1SlotCount   = 8
	luks1SlotsOffset = 208
	luks1SlotLen     = 48
	luks1SlotActive  = 0x00AC71F3

	luks2BinHdrLen = 4096
	// Table 1 of the LUKS2 spec: the secondary header sits at hdr_size, and
	// the allowed values run from 16 KiB to 4 MiB in powers of two. The upper
	// bound is also this package's read cap.
	luks2MinHdrSize = 16 << 10
	luks2MaxHdrSize = 4 << 20

	luks2MaxSlotIndex = MaxKeySlots - 1
	luksMaxCostValue  = math.MaxInt32
)

var (
	luksMagicPrimary   = []byte{'L', 'U', 'K', 'S', 0xba, 0xbe}
	luksMagicSecondary = []byte{'S', 'K', 'U', 'L', 0xba, 0xbe}
)

// ErrNotLUKS means the data does not start with a LUKS primary header magic.
// The root half treats it as "no LUKS header here", not as a failure.
var ErrNotLUKS = errors.New("not a LUKS device")

// ReadLUKSHeader detects LUKS1 or LUKS2 from the first sector and returns the
// allowlisted Layer. It reads at most the LUKS1 phdr (592 bytes) or, for
// LUKS2, the binary header plus the JSON area up to the header's declared
// hdr_size (4 MiB at most): never a key slot area. r must start at the
// device's first byte.
func ReadLUKSHeader(r io.ReaderAt) (Layer, error) {
	var first [luksMagicLen + 2]byte
	if err := readFullAt(r, first[:], 0); err != nil {
		return Layer{}, err
	}
	if !bytes.Equal(first[:luksMagicLen], luksMagicPrimary) {
		return Layer{}, ErrNotLUKS
	}
	switch v := binary.BigEndian.Uint16(first[luksMagicLen:]); v {
	case 1:
		return ReadLUKS1Header(r)
	case 2:
		return ReadLUKS2Header(r)
	default:
		return Layer{}, fmt.Errorf("unsupported LUKS version %d", v)
	}
}

// readFullAt fills buf from off. A short read is an error even when the
// reader reports io.EOF together with the final bytes.
func readFullAt(r io.ReaderAt, buf []byte, off int64) error {
	n, err := r.ReadAt(buf, off)
	if n == len(buf) {
		return nil
	}
	if err == nil || errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return fmt.Errorf("read LUKS header: %w", err)
}

// cString returns the bytes up to the first NUL.
func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// shapeOK reports whether s is safe to carry in a Layer string field.
func shapeOK(s string) bool { return reShort.MatchString(s) }

// uuidOrEmpty drops an UUID that would not pass Layer validation instead of
// failing the whole header: the UUID names the key asset but is not needed to
// judge the cipher.
func uuidOrEmpty(s string) string {
	if reUUID.MatchString(s) {
		return s
	}
	return ""
}

func clampCost(v int64) int {
	if v < 0 {
		return 0
	}
	if v > luksMaxCostValue {
		return luksMaxCostValue
	}
	return int(v)
}

// ReadLUKS1Header parses the 592-byte LUKS1 phdr. mk-digest, mk-digest-salt,
// the per-slot salts and the key material offsets are read into the buffer
// and never copied out: the Layer has nowhere to hold them.
func ReadLUKS1Header(r io.ReaderAt) (Layer, error) {
	var hdr [luks1HeaderLen]byte
	if err := readFullAt(r, hdr[:], 0); err != nil {
		return Layer{}, err
	}
	return parseLUKS1(hdr[:])
}

func parseLUKS1(hdr []byte) (Layer, error) {
	if len(hdr) < luks1HeaderLen {
		return Layer{}, errors.New("LUKS1 header is truncated")
	}
	if !bytes.Equal(hdr[:luksMagicLen], luksMagicPrimary) {
		return Layer{}, ErrNotLUKS
	}
	if v := binary.BigEndian.Uint16(hdr[6:8]); v != 1 {
		return Layer{}, fmt.Errorf("not a LUKS1 header: version %d", v)
	}
	name, mode, hash := cString(hdr[8:40]), cString(hdr[40:72]), cString(hdr[72:104])
	keyBytes := binary.BigEndian.Uint32(hdr[108:112])
	if keyBytes == 0 || keyBytes > 128 {
		return Layer{}, errors.New("LUKS1 key size out of range")
	}
	cipher := name
	if mode != "" {
		cipher = name + "-" + mode
	}
	if name == "" || !shapeOK(cipher) || !shapeOK(hash) {
		return Layer{}, errors.New("LUKS1 cipher or hash has an unexpected shape")
	}
	l := Layer{
		Format:  LayerLUKS1,
		UUID:    uuidOrEmpty(cString(hdr[168:208])),
		Cipher:  cipher,
		KeyBits: int(keyBytes) * 8,
		Hash:    hash,
	}
	for i := 0; i < luks1SlotCount; i++ {
		s := hdr[luks1SlotsOffset+i*luks1SlotLen:][:luks1SlotLen]
		if binary.BigEndian.Uint32(s[0:4]) != luks1SlotActive {
			continue
		}
		l.KeySlots = append(l.KeySlots, KeySlot{
			Index:      i,
			KeyBits:    l.KeyBits,
			KDF:        KDFPBKDF2,
			Iterations: clampCost(int64(binary.BigEndian.Uint32(s[4:8]))),
		})
	}
	if len(l.KeySlots) > 0 {
		l.Unlock = []string{UnlockPassphrase}
	}
	return l, nil
}
