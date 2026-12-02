// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package btposture

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
)

const (
	maxInfoBytes = 1 << 20
	maxLineBytes = 64 << 10
)

// bondFields is everything ParseInfo keeps from an info file. It has no field
// for a key, name, alias or address, so none of them can leak by accident.
type bondFields struct {
	technologies []string
	addressType  string
	class        *uint32

	hasLinkKey     bool
	classicKeyType *int
	pinLength      *int

	hasLTK      bool
	leKeyType   *int
	leEncSize   *int
	periKeyType *int
	periEncSize *int

	hasIRK, hasLocalSig, hasRemoteSig bool

	// partial: a value was present but out of range or unparsable.
	partial bool
}

func (f bondFields) hasAnyKey() bool {
	return f.hasLinkKey || f.hasLTK || f.periKeyType != nil || f.periEncSize != nil ||
		f.hasIRK || f.hasLocalSig || f.hasRemoteSig
}

func atoiRange(v string, lo, hi int) (*int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < lo || n > hi {
		return nil, false
	}
	return &n, true
}

// parseAuthenticated reads [*LongTermKey] Authenticated. BlueZ documents a
// Boolean but writes the mgmt LTK type 0..4 (design rule 2).
func parseAuthenticated(v string) (*int, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "false":
		zero := 0
		return &zero, true
	}
	return atoiRange(v, 0, 4)
}

// ParseInfo reads one BlueZ device info file. Only the allowlisted
// (section, key) pairs are interpreted; every other line, Key= above all, is
// dropped before the next line is read.
func ParseInfo(r io.Reader) (bondFields, error) {
	var f bondFields
	var slaveType, slaveSize *int
	var sawPeripheral bool

	set := func(dst **int, v string, parse func(string) (*int, bool)) {
		p, ok := parse(v)
		if !ok {
			f.partial = true
			return
		}
		*dst = p
	}
	rng := func(lo, hi int) func(string) (*int, bool) {
		return func(v string) (*int, bool) { return atoiRange(v, lo, hi) }
	}

	sc := bufio.NewScanner(io.LimitReader(r, maxInfoBytes))
	sc.Buffer(make([]byte, 0, 4096), maxLineBytes)
	section := ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] == '[' && line[len(line)-1] == ']' {
			section = line[1 : len(line)-1]
			switch section {
			case "LinkKey":
				f.hasLinkKey = true
			case "LongTermKey":
				f.hasLTK = true
			case "PeripheralLongTermKey":
				sawPeripheral = true
			case "IdentityResolvingKey":
				f.hasIRK = true
			case "LocalSignatureKey":
				f.hasLocalSig = true
			case "RemoteSignatureKey":
				f.hasRemoteSig = true
			}
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch section {
		case "General":
			switch key {
			case "SupportedTechnologies":
				f.technologies = parseTechnologies(val)
			case "AddressType":
				switch strings.TrimSpace(val) {
				case "public":
					f.addressType = AddrPublic
				case "static":
					f.addressType = AddrStatic
				default:
					f.partial = true
				}
			case "Class":
				c, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(val), "0x"), 16, 32)
				if err != nil {
					f.partial = true
				} else {
					c32 := uint32(c)
					f.class = &c32
				}
			}
		case "LinkKey":
			switch key {
			case "Type":
				set(&f.classicKeyType, val, rng(0, 8))
			case "PINLength":
				set(&f.pinLength, val, rng(0, 16))
			}
		case "LongTermKey":
			switch key {
			case "Authenticated":
				set(&f.leKeyType, val, parseAuthenticated)
			case "EncSize":
				set(&f.leEncSize, val, rng(1, 16))
			}
		case "PeripheralLongTermKey":
			switch key {
			case "Authenticated":
				set(&f.periKeyType, val, parseAuthenticated)
			case "EncSize":
				set(&f.periEncSize, val, rng(1, 16))
			}
		case "SlaveLongTermKey":
			switch key {
			case "Authenticated":
				set(&slaveType, val, parseAuthenticated)
			case "EncSize":
				set(&slaveSize, val, rng(1, 16))
			}
		}
	}
	// Rule 3: the Peripheral section wins whenever it exists, whatever the order.
	if !sawPeripheral {
		f.periKeyType, f.periEncSize = slaveType, slaveSize
	}
	if err := sc.Err(); err != nil {
		return f, fmt.Errorf("read info: %w", err)
	}
	return f, nil
}

func parseTechnologies(v string) []string {
	var bredr, le bool
	for _, t := range strings.Split(v, ";") {
		switch strings.TrimSpace(t) {
		case "BR/EDR":
			bredr = true
		case "LE":
			le = true
		}
	}
	var out []string
	if bredr {
		out = append(out, TechBREDR)
	}
	if le {
		out = append(out, TechLE)
	}
	return out
}

func majorClass(c *uint32) string {
	if c == nil {
		return ""
	}
	switch (*c >> 8) & 0x1f {
	case 1:
		return ClassComputer
	case 2:
		return ClassPhone
	case 4:
		return ClassAudio
	case 5:
		return ClassPeripheral
	case 6:
		return ClassImaging
	case 7:
		return ClassWearable
	case 9:
		return ClassHealth
	}
	return ClassOther
}

// ReadBonds walks <root>/<adapterAddr>/<deviceAddr>/info. Adapter indexes are
// the adapters' order by address; Collect supplies the real hciN indexes.
func ReadBonds(root string, salt []byte, now func() time.Time) ([]Bond, bool, error) {
	return readBonds(os.DirFS(root), salt, now, nil)
}

type indexLookup func(adapterAddr string) (int, bool)

func readBonds(fsys fs.FS, salt []byte, now func() time.Time, lookup indexLookup) ([]Bond, bool, error) {
	if len(salt) == 0 {
		return nil, false, errors.New("empty salt")
	}
	adapters, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, false, fmt.Errorf("read state directory: %w", err)
	}
	limit := now()
	var bonds []Bond
	partial := false
	ordinal := 0
	for _, a := range adapters {
		if !a.IsDir() || !reAddress.MatchString(a.Name()) {
			continue
		}
		adapterAddr := strings.ToUpper(a.Name())
		idx, ok := ordinal, true
		ordinal++
		if lookup != nil {
			if idx, ok = lookup(adapterAddr); !ok {
				continue
			}
		}
		devices, err := fs.ReadDir(fsys, a.Name())
		if err != nil {
			partial = true
			continue
		}
		for _, d := range devices {
			if !d.IsDir() || !reAddress.MatchString(d.Name()) {
				continue
			}
			b, ok, bad, err := readBond(fsys, a.Name(), d, adapterAddr, idx, salt, limit)
			if err != nil {
				return nil, false, err
			}
			partial = partial || bad
			if !ok {
				continue
			}
			if len(bonds) >= MaxBonds {
				return bonds, true, nil
			}
			bonds = append(bonds, b)
		}
	}
	return bonds, partial, nil
}

// readBond returns ok=false for a directory that holds no bond. Only the info
// file under the device directory is ever opened.
func readBond(fsys fs.FS, adapterDir string, d fs.DirEntry, adapterAddr string, idx int, salt []byte, limit time.Time) (b Bond, ok, partial bool, err error) {
	devAddr := strings.ToUpper(d.Name())
	infoPath := path.Join(adapterDir, d.Name(), "info")
	f, err := fsys.Open(infoPath)
	if err != nil {
		return b, false, !errors.Is(err, fs.ErrNotExist), nil
	}
	defer f.Close()
	fields, perr := ParseInfo(f)
	if perr != nil {
		return b, false, true, nil
	}
	if !fields.hasAnyKey() {
		return b, false, fields.partial, nil
	}
	ref, err := DeviceRef(salt, adapterAddr, devAddr)
	if err != nil {
		return b, false, false, err
	}
	b = Bond{
		DeviceRef:         ref,
		AdapterIndex:      idx,
		Technologies:      fields.technologies,
		AddressType:       fields.addressType,
		MajorClass:        majorClass(fields.class),
		ClassicKeyType:    fields.classicKeyType,
		PINLength:         fields.pinLength,
		LEKeyType:         fields.leKeyType,
		LEEncSize:         fields.leEncSize,
		PeripheralKeyType: fields.periKeyType,
		PeripheralEncSize: fields.periEncSize,
		HasIRK:            fields.hasIRK,
		HasLocalSignature: fields.hasLocalSig, HasRemoteSignature: fields.hasRemoteSig,
	}
	if b.AddressType == "" && containsTech(b.Technologies, TechBREDR) {
		b.AddressType = AddrPublic
	}
	if b.AddressType == AddrPublic {
		b.VendorPrefix = devAddr[:8]
	}
	if di, err := d.Info(); err == nil {
		b.FirstBondedAt = fmtTime(di.ModTime(), limit)
	}
	if fi, err := f.Stat(); err == nil {
		b.LastChangedAt = fmtTime(fi.ModTime(), limit)
	}
	return b, true, fields.partial, nil
}

func containsTech(ts []string, t string) bool {
	for _, x := range ts {
		if x == t {
			return true
		}
	}
	return false
}

// fmtTime clamps to limit so a skewed clock cannot report a bond from the future.
func fmtTime(t, limit time.Time) string {
	if t.After(limit) {
		t = limit
	}
	return t.UTC().Format(time.RFC3339)
}
