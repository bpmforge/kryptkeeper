// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

// W44-05 (D-363): macOS FileVault and Apple hardware encryption. The agent
// runs three read-only commands, none of which needs root (checked on an
// Apple silicon Mac, 2026-12-02; `fdesetup haspersonalrecoverykey` does need
// root, exit 11, so a personal recovery key is never reported):
//
//	fdesetup status                 "FileVault is On." / "FileVault is Off."
//	diskutil apfs list -plist       containers, volumes, UUIDs, roles, and the
//	                                per-volume Encryption and FileVault flags.
//	                                It carries no mount point and no Internal
//	                                flag, so:
//	diskutil info -plist <disk>     MountPoint, Internal, AESHardware, size
//
// `diskutil info` is run per listed volume plus once for "/", because the
// sealed System volume is mounted at "/" through its snapshot (disk3s1s1), not
// through its own node. Nothing else is ever run on the host.
//
// Cipher. Apple's Platform Security guide says FileVault uses AES-XTS and does
// not state a key size; Apple's own System Settings text calls it "XTS-AES-128
// with a 256-bit key", which is AES-128. Neither source supports claiming
// AES-256, and the volume key size on Apple silicon is not documented, so the
// cipher is "aes-xts" and KeyBits stays 0 (unknown) rather than a guess.

// Fixed phrases (Report.Detail and Volume.UnknownReason are never host data).
const (
	fvDetailFdesetup   = "fdesetup status could not be read"
	fvDetailInfo       = "diskutil info failed for some volumes"
	fvDetailNoVolumes  = "diskutil listed no mounted APFS volumes"
	fvDetailList       = "diskutil apfs list could not be read"
	fvDetailMacOnly    = "FileVault is read on macOS only"
	fvReasonHardware   = "hardware encryption of this Mac could not be determined"
	fvReasonLocation   = "diskutil did not say whether the disk is internal"
	fvReasonSwap       = "swap encryption is not reported on this Mac"
	fvCipher           = "aes-xts"
	fvMaxOutput        = 4 << 20
	fvMaxPlistDepth    = 32
	fvCommandTimeout   = 20 * time.Second
	fvSwapPathFallback = "/System/Volumes/VM"
)

var errFVOutputTooLarge = errors.New("command output too large")

var reFVDisk = regexp.MustCompile(`^disk[0-9]{1,4}s[0-9]{1,4}$`)

// fvSkipRoles are the volumes macOS keeps for itself. They are not data a
// tenant protects, so they become neither Volumes nor findings.
var fvSkipRoles = map[string]bool{
	"Preboot": true, "Recovery": true, "Update": true, "xART": true,
	"Hardware": true, "ISC": true, "iSCPreboot": true, "Baseband": true,
}

// ---- plist ----

// fvPlist decodes the subset of Apple's XML property list format that diskutil
// prints: dict, array, string, integer, real, true, false, date and data.
// There is no plist parser in the repository and no new module is allowed.
// Go's encoding/xml does not resolve external entities, so the DOCTYPE line is
// inert. A binary plist is refused, not guessed at.
func fvPlist(data []byte) (map[string]any, error) {
	if len(data) > fvMaxOutput {
		return nil, errors.New("plist is too large")
	}
	if bytes.HasPrefix(data, []byte("bplist")) {
		return nil, errors.New("binary plist")
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, errors.New("no plist element")
		}
		if se, ok := tok.(xml.StartElement); ok {
			if se.Name.Local != "plist" {
				return nil, errors.New("not a plist")
			}
			break
		}
	}
	v, err := fvPlistValue(dec, 0)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("plist root is not a dict")
	}
	return m, nil
}

func fvNextStart(dec *xml.Decoder) (xml.StartElement, error) {
	for {
		tok, err := dec.Token()
		if err != nil {
			return xml.StartElement{}, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return t, nil
		case xml.EndElement:
			return xml.StartElement{}, io.EOF // closes the container
		}
	}
}

func fvPlistValue(dec *xml.Decoder, depth int) (any, error) {
	se, err := fvNextStart(dec)
	if err != nil {
		return nil, err
	}
	return fvPlistElement(dec, se, depth)
}

func fvPlistElement(dec *xml.Decoder, se xml.StartElement, depth int) (any, error) {
	if depth > fvMaxPlistDepth {
		return nil, errors.New("plist nests too deeply")
	}
	switch se.Name.Local {
	case "dict":
		m := map[string]any{}
		for {
			k, err := fvNextStart(dec)
			if err == io.EOF {
				return m, nil
			}
			if err != nil || k.Name.Local != "key" {
				return nil, errors.New("malformed dict")
			}
			var key string
			if err := dec.DecodeElement(&key, &k); err != nil {
				return nil, err
			}
			vse, err := fvNextStart(dec)
			if err != nil {
				return nil, errors.New("dict key without a value")
			}
			v, err := fvPlistElement(dec, vse, depth+1)
			if err != nil {
				return nil, err
			}
			m[key] = v
		}
	case "array":
		a := []any{}
		for {
			vse, err := fvNextStart(dec)
			if err == io.EOF {
				return a, nil
			}
			if err != nil {
				return nil, err
			}
			v, err := fvPlistElement(dec, vse, depth+1)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
	case "true", "false":
		if err := dec.Skip(); err != nil {
			return nil, err
		}
		return se.Name.Local == "true", nil
	case "string", "integer", "real", "date", "data":
		var s string
		if err := dec.DecodeElement(&s, &se); err != nil {
			return nil, err
		}
		if se.Name.Local == "integer" {
			var n int64
			if _, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &n); err != nil {
				return nil, errors.New("bad integer")
			}
			return n, nil
		}
		return s, nil
	}
	return nil, fmt.Errorf("unsupported plist element %q", se.Name.Local)
}

func fvStr(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

// fvBool is tri-state: nil when the key is absent or not a boolean.
func fvBool(m map[string]any, k string) *bool {
	b, ok := m[k].(bool)
	if !ok {
		return nil
	}
	return &b
}

func fvInt(m map[string]any, k string) int64 {
	n, _ := m[k].(int64)
	return n
}

func fvTrue(b *bool) bool { return b != nil && *b }

func fvPtr(b bool) *bool { return &b }

// ---- parse ----

type fvVolume struct {
	device, uuid, store string
	roles               []string
	encryption          bool
	fileVault           bool
	locked              bool
	container           int
}

type fvContainer struct {
	size int64
	boot bool
}

type fvInfo struct {
	device   string
	snapshot bool
	mount    string
	internal *bool
	aesHW    *bool
}

func hasRole(roles []string, want string) bool {
	for _, r := range roles {
		if r == want {
			return true
		}
	}
	return false
}

func fvSkipped(roles []string) bool {
	for _, r := range roles {
		if fvSkipRoles[r] {
			return true
		}
	}
	return false
}

func fvVolumes(apfs []byte) ([]fvVolume, []fvContainer, error) {
	root, err := fvPlist(apfs)
	if err != nil {
		return nil, nil, err
	}
	cs, _ := root["Containers"].([]any)
	var vols []fvVolume
	var conts []fvContainer
	for _, c := range cs {
		cm, ok := c.(map[string]any)
		if !ok {
			continue
		}
		ci := len(conts)
		cont := fvContainer{size: fvInt(cm, "CapacityCeiling")}
		store := fvStr(cm, "DesignatedPhysicalStore")
		vs, _ := cm["Volumes"].([]any)
		for _, v := range vs {
			vm, ok := v.(map[string]any)
			if !ok {
				continue
			}
			fv := fvVolume{
				device: fvStr(vm, "DeviceIdentifier"), uuid: fvStr(vm, "APFSVolumeUUID"), store: store,
				encryption: fvTrue(fvBool(vm, "Encryption")),
				// CryptoMigrationOn: encryption or decryption is in flight, so
				// a user key already exists.
				fileVault: fvTrue(fvBool(vm, "FileVault")) || fvTrue(fvBool(vm, "CryptoMigrationOn")),
				locked:    fvTrue(fvBool(vm, "Locked")),
				container: ci,
			}
			rs, _ := vm["Roles"].([]any)
			for _, r := range rs {
				if s, ok := r.(string); ok {
					fv.roles = append(fv.roles, s)
				}
			}
			if hasRole(fv.roles, "System") {
				cont.boot = true
			}
			if !reFVDisk.MatchString(fv.device) {
				continue
			}
			vols = append(vols, fv)
		}
		conts = append(conts, cont)
	}
	return vols, conts, nil
}

func fvParseInfos(infos [][]byte) ([]fvInfo, int) {
	var out []fvInfo
	bad := 0
	for _, raw := range infos {
		m, err := fvPlist(raw)
		if err != nil {
			bad++
			continue
		}
		out = append(out, fvInfo{
			device: fvStr(m, "DeviceIdentifier"), snapshot: fvTrue(fvBool(m, "APFSSnapshot")),
			mount: fvStr(m, "MountPoint"), internal: fvBool(m, "Internal"), aesHW: fvBool(m, "AESHardware"),
		})
	}
	return out, bad
}

// fvFind returns the info that carries the volume's mount point: its own, or
// that of its mounted snapshot (disk3s1 is mounted as disk3s1s1).
func fvFind(infos []fvInfo, device string) (fvInfo, bool) {
	var snap *fvInfo
	for i := range infos {
		in := infos[i]
		if in.device == device && in.mount != "" {
			return in, true
		}
		if in.snapshot && in.mount != "" && strings.HasPrefix(in.device, device+"s") {
			snap = &infos[i]
		}
	}
	if snap != nil {
		return *snap, true
	}
	for _, in := range infos {
		if in.device == device {
			return in, true
		}
	}
	return fvInfo{}, false
}

// fvFileVaultOn reads `fdesetup status`. known is false for output this code
// does not recognise; the per-volume flags then decide alone.
func fvFileVaultOn(out []byte) (on, known bool) {
	text := string(out)
	switch {
	case strings.Contains(text, "FileVault is On"), strings.Contains(text, "Encryption in progress"), strings.Contains(text, "Decryption in progress"):
		return true, true
	case strings.Contains(text, "FileVault is Off"):
		return false, true
	}
	return false, false
}

// fvHardware decides whether the volume sits on hardware-encrypted storage:
// true on Apple silicon (every internal volume) and when diskutil says
// AESHardware (T2); false only when diskutil says so explicitly; nil on an
// Intel Mac that does not say, which is never reported as "none".
func fvHardware(in fvInfo, appleSilicon bool) *bool {
	if appleSilicon && fvTrue(in.internal) {
		return fvPtr(true)
	}
	if in.aesHW != nil && fvTrue(in.internal) {
		return in.aesHW
	}
	return nil
}

func fvLayerBase(v fvVolume, fileVault bool, hw *bool, uuid string) Layer {
	l := Layer{UUID: uuid, Device: v.store, Cipher: fvCipher, FileVaultOn: fvPtr(fileVault), HardwareEncrypted: hw}
	if fileVault {
		l.Format = LayerFileVault
		l.Unlock = []string{UnlockUserPassword}
	} else {
		l.Format = LayerAppleHardware
	}
	return l
}

// ParseFileVault maps `fdesetup status`, `diskutil apfs list -plist` and the
// `diskutil info -plist` documents (one per listed volume, plus one for "/")
// to a Report. infos is the fourth argument because the APFS list alone has
// no mount point or Internal flag. A volume with no mount point (locked, or
// not mounted) is not reported. appleSilicon is runtime.GOARCH == "arm64".
func ParseFileVault(fdesetupOut, apfsPlist []byte, appleSilicon bool, infos [][]byte) (Report, error) {
	vols, conts, err := fvVolumes(apfsPlist)
	if err != nil {
		return Report{}, fmt.Errorf("apfs list: %w", err)
	}
	parsed, badInfos := fvParseInfos(infos)
	fdeOn, fdeKnown := fvFileVaultOn(fdesetupOut)
	rep := Report{Status: StatusOK, CollectedAt: time.Now().UTC().Format(time.RFC3339)}
	if !fdeKnown {
		rep.Status, rep.Detail = StatusPartial, fvDetailFdesetup
	}
	if badInfos > 0 {
		rep.Status, rep.Detail = StatusPartial, fvDetailInfo
	}
	seen := map[string]bool{}
	for _, v := range vols {
		if fvSkipped(v.roles) || v.locked {
			continue
		}
		in, ok := fvFind(parsed, v.device)
		if !ok || in.mount == "" || !validPath(in.mount, false) {
			continue
		}
		if hasRole(v.roles, "VM") {
			if len(rep.Swaps) == 0 {
				rep.Swaps = append(rep.Swaps, fvSwap(v, in, appleSilicon, fdeOn && conts[v.container].boot))
			}
			continue
		}
		if seen[in.mount] || len(rep.Volumes) >= MaxVolumes {
			continue
		}
		seen[in.mount] = true
		rep.Volumes = append(rep.Volumes, fvVolumeOf(v, in, conts[v.container], appleSilicon, fdeOn))
	}
	if len(rep.Volumes) == 0 && len(rep.Swaps) == 0 {
		rep.Status, rep.Detail = StatusPartial, fvDetailNoVolumes
	}
	return rep, nil
}

func fvVolumeOf(v fvVolume, in fvInfo, c fvContainer, appleSilicon, fdeOn bool) Volume {
	out := Volume{Mount: in.mount, FSType: "apfs", Device: v.device, SizeBytes: c.size, Internal: in.internal}
	isOS := hasRole(v.roles, "System") || (hasRole(v.roles, "Data") && c.boot)
	switch {
	case in.internal != nil && !*in.internal:
		out.Role = RoleRemovable
	case isOS:
		out.Role = RoleOS
	default:
		out.Role = RoleData
	}
	// The boot volume group shares one FileVault state, which fdesetup reports.
	fileVault := v.fileVault || (fdeOn && c.boot)
	encrypted := fileVault || v.encryption

	if in.internal != nil && !*in.internal {
		// An external disk has no hardware key: APFS software encryption with a
		// password is the only protection, and it is on or off per volume.
		if encrypted {
			out.Encryption = EncHostFDE
			l := fvLayerBase(v, fileVault, nil, v.uuid)
			l.Format = LayerFileVault
			l.Unlock = []string{UnlockPassphrase}
			out.Layers = []Layer{l}
		} else {
			out.Encryption = EncNone
		}
		return out
	}
	if in.internal == nil {
		if encrypted {
			out.Encryption = EncHostFDE
			out.Layers = []Layer{fvLayerBase(v, fileVault, nil, v.uuid)}
		} else {
			out.Encryption, out.UnknownReason = EncUnknown, fvReasonLocation
		}
		return out
	}
	hw := fvHardware(in, appleSilicon)
	switch {
	case encrypted || fvTrue(hw):
		out.Encryption = EncHostFDE
		out.Layers = []Layer{fvLayerBase(v, fileVault, hw, v.uuid)}
	case hw != nil:
		out.Encryption = EncNone
	default:
		out.Encryption, out.UnknownReason = EncUnknown, fvReasonHardware
	}
	return out
}

// fvSwap: macOS keeps swap in the VM volume of the boot container. On
// hardware-encrypted storage it is covered by the same storage key, so it
// follows that layer (and FileVault state of the boot group). `diskutil` shows
// Encryption false for the VM volume itself, which only means it has no
// per-volume key; where hardware encryption is not established the swap is
// unknown, not none, because Intel swap encryption is not exposed.
func fvSwap(v fvVolume, in fvInfo, appleSilicon, fileVaultOn bool) Swap {
	path := in.mount
	if !validPath(path, false) {
		path = fvSwapPathFallback
	}
	s := Swap{Index: 0, Kind: SwapFile, Path: path, Device: v.device}
	if hw := fvHardware(in, appleSilicon); fvTrue(hw) {
		s.Encryption = EncHostFDE
		l := fvLayerBase(v, fileVaultOn, hw, v.uuid)
		s.Layers = []Layer{l}
		return s
	}
	s.Encryption, s.UnknownReason = EncUnknown, fvReasonSwap
	return s
}

// ---- collect ----

// fvRunner runs one fixed command and returns its stdout.
type fvRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// collectFileVault is the whole read: it asks only for the three commands in
// the header comment, and device names go through reFVDisk before they reach
// an argument list.
func collectFileVault(ctx context.Context, run fvRunner, appleSilicon bool) Report {
	failed := func(detail string) Report {
		return Report{Status: StatusFailed, Detail: detail, CollectedAt: time.Now().UTC().Format(time.RFC3339)}
	}
	fde, fdeErr := run(ctx, "fdesetup", "status")
	list, err := run(ctx, "diskutil", "apfs", "list", "-plist")
	if err != nil {
		return failed(fvDetailList)
	}
	vols, _, err := fvVolumes(list)
	if err != nil {
		return failed(fvDetailList)
	}
	var infos [][]byte
	failedInfo := false
	for _, v := range vols {
		if fvSkipped(v.roles) || v.locked {
			continue
		}
		b, err := run(ctx, "diskutil", "info", "-plist", v.device)
		if err != nil {
			failedInfo = true
			continue
		}
		infos = append(infos, b)
	}
	if b, err := run(ctx, "diskutil", "info", "-plist", "/"); err == nil {
		infos = append(infos, b)
	}
	rep, err := ParseFileVault(fde, list, appleSilicon, infos)
	if err != nil {
		return failed(fvDetailList)
	}
	if fdeErr != nil || failedInfo {
		rep.Status = StatusPartial
		if rep.Detail == "" {
			rep.Detail = fvDetailFdesetup
			if failedInfo {
				rep.Detail = fvDetailInfo
			}
		}
	}
	return rep
}
