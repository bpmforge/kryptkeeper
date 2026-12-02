// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package btposture

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
)

// mgmt opcodes and events used. Only these two read-only commands are ever
// sent (BlueZ doc/mgmt.rst).
const (
	mgmtOpReadIndexList  = 0x0003
	mgmtOpReadInfo       = 0x0004
	mgmtEvCommandCmplt   = 0x0001
	mgmtEvCommandStatus  = 0x0002
	mgmtIndexNone        = 0xFFFF
	mgmtHeaderSize       = 6
	controllerInfoMinLen = 17 // address, version, manufacturer, supported, current
)

// mgmt settings bits (mgmt.rst, "Read Controller Information").
const (
	settingSSP       = 1 << 6
	settingBREDR     = 1 << 7
	settingLE        = 1 << 9
	settingSecureCon = 1 << 11
	settingDebugKeys = 1 << 12
)

// ControllerInfo is the decoded Read Controller Information reply. Address is
// used only to match the BlueZ state directory and for DeviceRef.
type ControllerInfo struct {
	Address   string
	Version   int
	Supported uint32
	Current   uint32
}

// DecodeControllerInfo decodes the return parameters of Read Controller
// Information. The name fields after the settings are ignored.
func DecodeControllerInfo(b []byte) (ControllerInfo, error) {
	if len(b) < controllerInfoMinLen {
		return ControllerInfo{}, fmt.Errorf("controller information is %d bytes, want at least %d", len(b), controllerInfoMinLen)
	}
	// bdaddr_t is stored least significant octet first.
	addr := fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", b[5], b[4], b[3], b[2], b[1], b[0])
	return ControllerInfo{
		Address:   addr,
		Version:   int(b[6]),
		Supported: binary.LittleEndian.Uint32(b[9:13]),
		Current:   binary.LittleEndian.Uint32(b[13:17]),
	}, nil
}

// decodeIndexList decodes the return parameters of Read Controller Index List.
func decodeIndexList(b []byte) ([]uint16, error) {
	if len(b) < 2 {
		return nil, errors.New("index list is too short")
	}
	n := int(binary.LittleEndian.Uint16(b))
	if len(b) < 2+2*n {
		return nil, errors.New("index list is truncated")
	}
	out := make([]uint16, n)
	for i := range out {
		out[i] = binary.LittleEndian.Uint16(b[2+2*i:])
	}
	return out, nil
}

// mgmtReply inspects one received mgmt packet. matched is false for any packet
// that is not the final answer to (opcode, index), such as an Index Added event.
func mgmtReply(pkt []byte, opcode, index uint16) (params []byte, matched bool, err error) {
	if len(pkt) < mgmtHeaderSize {
		return nil, false, nil
	}
	ev := binary.LittleEndian.Uint16(pkt[0:])
	idx := binary.LittleEndian.Uint16(pkt[2:])
	plen := int(binary.LittleEndian.Uint16(pkt[4:]))
	if len(pkt) < mgmtHeaderSize+plen || plen < 3 || idx != index || (ev != mgmtEvCommandCmplt && ev != mgmtEvCommandStatus) {
		return nil, false, nil
	}
	body := pkt[mgmtHeaderSize : mgmtHeaderSize+plen]
	if binary.LittleEndian.Uint16(body) != opcode {
		return nil, false, nil
	}
	status := body[2]
	if status != 0 {
		return nil, true, fmt.Errorf("mgmt command 0x%04x failed with status 0x%02x", opcode, status)
	}
	if ev == mgmtEvCommandStatus {
		return nil, false, nil
	}
	return body[3:], true, nil
}

func boolp(v bool) *bool { return &v }
func intp(v int) *int    { return &v }

func applySettings(a *Adapter, ci ControllerInfo) {
	a.HCIVersion = intp(ci.Version)
	a.SCSupported = boolp(ci.Supported&settingSecureCon != 0)
	a.SCEnabled = boolp(ci.Current&settingSecureCon != 0)
	a.SSPEnabled = boolp(ci.Current&settingSSP != 0)
	a.LEEnabled = boolp(ci.Current&settingLE != 0)
	a.BREDREnabled = boolp(ci.Current&settingBREDR != 0)
	a.DebugKeys = boolp(ci.Current&settingDebugKeys != 0)
}

// debugfsFields holds the allowlisted debugfs values; nil means not readable.
type debugfsFields struct {
	SCOnly            *bool
	UseDebugKeys      *bool
	MinEncryptKeySize *int
	MinKeySize        *int
	MaxKeySize        *int
}

// ReadDebugfs opens exactly five files under hciN. It never opens link_keys,
// long_term_keys or identity_resolving_keys.
func ReadDebugfs(root string, index int) debugfsFields {
	return readDebugfs(os.DirFS(root), index)
}

func readDebugfs(fsys fs.FS, index int) debugfsFields {
	dir := "hci" + strconv.Itoa(index) + "/"
	var f debugfsFields
	f.SCOnly = readYN(fsys, dir+"sc_only_mode")
	f.UseDebugKeys = readYN(fsys, dir+"use_debug_keys")
	f.MinEncryptKeySize = readSize(fsys, dir+"min_encrypt_key_size")
	f.MinKeySize = readSize(fsys, dir+"min_key_size")
	f.MaxKeySize = readSize(fsys, dir+"max_key_size")
	return f
}

func readSmall(fsys fs.FS, name string) (string, bool) {
	f, err := fsys.Open(name)
	if err != nil {
		return "", false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64))
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

func readYN(fsys fs.FS, name string) *bool {
	v, ok := readSmall(fsys, name)
	if !ok {
		return nil
	}
	switch v {
	case "Y":
		return boolp(true)
	case "N":
		return boolp(false)
	}
	return nil
}

func readSize(fsys fs.FS, name string) *int {
	v, ok := readSmall(fsys, name)
	if !ok {
		return nil
	}
	p, _ := atoiRange(v, 0, 16)
	return p
}

// ReadMainConf returns main.conf's [General] SecureConnections value (off, on,
// only) or "" when absent, unreadable or unrecognised.
func ReadMainConf(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, maxInfoBytes))
	sc.Buffer(make([]byte, 0, 4096), maxLineBytes)
	inGeneral := false
	val := ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] == '[' {
			inGeneral = line == "[General]"
			continue
		}
		if !inGeneral {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(k) == "SecureConnections" {
			val = strings.ToLower(strings.TrimSpace(v))
		}
	}
	switch val {
	case "off", "on", "only":
		return val
	}
	return ""
}

func mergeDebugfs(a *Adapter, d debugfsFields, configured string) {
	a.UseDebugKeys = d.UseDebugKeys
	a.MinEncryptKeySize = d.MinEncryptKeySize
	a.MinKeySize = d.MinKeySize
	a.MaxKeySize = d.MaxKeySize
	a.ConfiguredSC = configured
	switch {
	case d.SCOnly != nil:
		a.SCOnly, a.SCOnlySource = d.SCOnly, SCOnlyConfirmed
	case configured == "only":
		a.SCOnly, a.SCOnlySource = boolp(true), SCOnlyConfigured
	}
}
