// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Fixed phrases for Volume/Swap.UnknownReason and Report.Detail: they never
// carry host data, so a hostile mount name or sysfs value cannot reach the hub
// through them.
const (
	reasonStack    = "device stack could not be read"
	reasonNoDevice = "block device could not be resolved"
	reasonNetwork  = "network file system, not judged"
	reasonSwapFile = "swap file backing volume not found"

	detailMountinfo = "mountinfo could not be read"
	detailPartial   = "some volumes or swap areas could not be fully read"
	detailTooMany   = "volume list was truncated"
)

// maxStackDepth bounds the walk down slaves/ so a cyclic or absurd sysfs tree
// cannot loop; real stacks are 3 or 4 deep.
const maxStackDepth = 16

var reDevName = regexp.MustCompile(`^[A-Za-z0-9._:+@-]{1,64}$`)

// virtualFS are file systems with no device behind them that are never
// listed; squashfs is here because snap/loop images are read-only system
// plumbing, not host data.
var virtualFS = map[string]bool{
	"proc": true, "sysfs": true, "tmpfs": true, "devtmpfs": true, "devpts": true,
	"cgroup": true, "cgroup2": true, "securityfs": true, "debugfs": true, "tracefs": true,
	"bpf": true, "autofs": true, "squashfs": true, "configfs": true, "mqueue": true,
	"hugetlbfs": true, "pstore": true, "efivarfs": true, "binfmt_misc": true, "nsfs": true,
	"fusectl": true, "ramfs": true, "rpc_pipefs": true, "overlay": true, "selinuxfs": true,
	"fuse": true, "fuse.portal": true, "fuse.gvfsd-fuse": true, "devfs": true,
}

// networkFS are listed as not_local and never judged.
var networkFS = map[string]bool{
	"nfs": true, "nfs4": true, "cifs": true, "smb3": true, "smbfs": true, "ceph": true,
	"glusterfs": true, "afs": true, "9p": true, "lustre": true, "beegfs": true,
	"fuse.sshfs": true, "fuse.glusterfs": true, "fuse.rclone": true, "fuse.s3fs": true,
	"fuse.davfs2": true, "fuse.ceph": true,
}

// osMounts are separate volumes that still hold the operating system.
var osMounts = map[string]bool{"/usr": true, "/var": true, "/etc": true, "/opt": true, "/lib": true, "/bin": true, "/sbin": true}

type mountEntry struct {
	majMin, root, mount, fsType, source string
}

// stack is what one device resolves to: the encryption layers on the way down
// (outermost first), the physical leaf devices, and whether any part of the
// stack could not be read.
type stack struct {
	layers    []Layer
	leaves    []string
	unknown   bool
	removable bool
}

type volumeEntry struct {
	vol Volume
	st  stack
}

type linuxReader struct {
	fsys    fs.FS
	devs    map[string]bool
	byMaj   map[string]string
	byDM    map[string]string
	cache   map[string]*stack
	sysOK   bool
	partial bool
}

// ReadLinuxVolumes builds the volume and swap report from /proc/self/mountinfo,
// /proc/swaps and /sys/class/block read through root (os.DirFS("/") on a
// host, an in-memory tree for agentless SSH and tests). CollectedAt is left
// to the caller. It reads no LUKS header: Layer.Cipher and the rest are the
// root half's to fill, so HeadersStatus stays "".
func ReadLinuxVolumes(root fs.FS) Report {
	raw, err := fs.ReadFile(root, "proc/self/mountinfo")
	if err != nil {
		return Report{Status: StatusFailed, Detail: detailMountinfo}
	}
	r := &linuxReader{fsys: root, devs: map[string]bool{}, byMaj: map[string]string{}, byDM: map[string]string{}, cache: map[string]*stack{}}
	r.indexBlock()

	rep := Report{Status: StatusOK}
	entries := r.volumes(parseMountinfo(string(raw)))
	if len(entries) > MaxVolumes {
		entries = entries[:MaxVolumes]
		r.partial = true
		rep.Detail = detailTooMany
	}
	for _, e := range entries {
		rep.Volumes = append(rep.Volumes, e.vol)
		if e.vol.Encryption == EncUnknown && e.vol.Role != RoleNotLocal {
			r.partial = true
		}
	}
	if swaps, serr := fs.ReadFile(root, "proc/swaps"); serr == nil {
		rep.Swaps = r.swaps(string(swaps), entries)
	} else if !errors.Is(serr, fs.ErrNotExist) {
		r.partial = true
	}
	for _, s := range rep.Swaps {
		if s.Encryption == EncUnknown {
			r.partial = true
		}
	}
	if r.partial {
		rep.Status = StatusPartial
		if rep.Detail == "" {
			rep.Detail = detailPartial
		}
	}
	return rep
}

// CollectLinuxVolumes is the agent entry point: the live host, stamped.
func CollectLinuxVolumes() Report {
	if runtime.GOOS != "linux" {
		return Report{Status: StatusUnsupported, Detail: "volume reader is Linux only"}
	}
	rep := ReadLinuxVolumes(os.DirFS("/"))
	rep.CollectedAt = time.Now().UTC().Format(time.RFC3339)
	return rep
}

// indexBlock lists /sys/class/block once: kernel names, major:minor to name,
// and dm/name to kernel name (for /dev/mapper/<name> sources).
func (r *linuxReader) indexBlock() {
	ents, err := fs.ReadDir(r.fsys, "sys/class/block")
	if err != nil {
		return
	}
	r.sysOK = true
	for _, e := range ents {
		n := e.Name()
		if !reDevName.MatchString(n) {
			continue
		}
		r.devs[n] = true
		if v, ok := r.sysRead(n, "dev"); ok {
			r.byMaj[v] = n
		}
		if v, ok := r.sysRead(n, "dm/name"); ok {
			r.byDM[v] = n
		}
	}
}

// sysRead returns a trimmed sysfs attribute; ok is false for a missing or
// unreadable file (callers that care use sysReadState).
func (r *linuxReader) sysRead(dev, attr string) (string, bool) {
	v, st := r.sysReadState(dev, attr)
	return v, st == readOK
}

type readState int

const (
	readOK readState = iota
	readAbsent
	readFailed
)

func (r *linuxReader) sysReadState(dev, attr string) (string, readState) {
	b, err := fs.ReadFile(r.fsys, path.Join("sys/class/block", dev, attr))
	switch {
	case err == nil:
		return strings.TrimSpace(string(b)), readOK
	case errors.Is(err, fs.ErrNotExist):
		return "", readAbsent
	default:
		return "", readFailed
	}
}

// parseMountinfo reads proc(5) mountinfo: "id parent maj:min root mount opts
// [optional...] - fstype source superopts". Paths use \NNN octal escapes.
func parseMountinfo(data string) []mountEntry {
	var out []mountEntry
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		sep := -1
		for i := 6; i < len(f); i++ {
			if f[i] == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || len(f) < sep+3 || len(f) < 6 {
			continue
		}
		out = append(out, mountEntry{
			majMin: f[2], root: unescapeOctal(f[3]), mount: unescapeOctal(f[4]),
			fsType: f[sep+1], source: unescapeOctal(f[sep+2]),
		})
	}
	return out
}

// unescapeOctal decodes the kernel's \040 style escapes (space, tab, newline,
// backslash) in mountinfo and /proc/swaps paths.
func unescapeOctal(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func validMountPath(p string) bool {
	if !strings.HasPrefix(p, "/") || len(p) > maxPathLen {
		return false
	}
	return validPath(p, false)
}

func (r *linuxReader) volumes(mounts []mountEntry) []volumeEntry {
	hasRootMount := map[string]bool{}
	for _, m := range mounts {
		if m.root == "/" {
			hasRootMount[m.majMin] = true
		}
	}
	byMount := map[string]volumeEntry{}
	for _, m := range mounts {
		if virtualFS[m.fsType] || strings.HasPrefix(m.fsType, "cgroup") {
			continue
		}
		// A bind of a sub-directory repeats a device already listed under its
		// own root; a btrfs subvolume has no "/" mount, so it stays.
		if m.root != "/" && hasRootMount[m.majMin] {
			continue
		}
		if !validMountPath(m.mount) {
			r.partial = true
			continue
		}
		v := Volume{Mount: m.mount, FSType: m.fsType}
		if networkFS[m.fsType] {
			v.Role, v.Encryption, v.UnknownReason = RoleNotLocal, EncUnknown, reasonNetwork
			byMount[m.mount] = volumeEntry{vol: v, st: stack{unknown: true}}
			continue
		}
		dev, ok := r.resolve(m)
		if !ok && !strings.HasPrefix(m.source, "/dev/") && m.fsType != "zfs" {
			continue
		}
		v.Role = RoleData
		if !ok {
			v.Encryption, v.UnknownReason = EncUnknown, reasonNoDevice
			v.Role = roleFor(m.mount, m.fsType, false)
			byMount[m.mount] = volumeEntry{vol: v, st: stack{unknown: true}}
			continue
		}
		st := r.stackOf(dev)
		v.Device, v.SizeBytes, v.Layers = dev, r.sizeBytes(dev), st.layers
		v.Encryption, v.UnknownReason = encryptionOf(st)
		v.Role = roleFor(m.mount, m.fsType, st.removable)
		byMount[m.mount] = volumeEntry{vol: v, st: *st}
	}
	out := make([]volumeEntry, 0, len(byMount))
	for _, e := range byMount {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].vol.Mount < out[j].vol.Mount })
	return out
}

// resolve maps a mount to its top block device: by major:minor, then, for file
// systems with an anonymous device number (btrfs), by the /dev source.
func (r *linuxReader) resolve(m mountEntry) (string, bool) {
	if n, ok := r.byMaj[m.majMin]; ok {
		return n, true
	}
	return r.fromDevPath(m.source)
}

func (r *linuxReader) fromDevPath(p string) (string, bool) {
	if !strings.HasPrefix(p, "/dev/") {
		return "", false
	}
	if n, ok := strings.CutPrefix(p, "/dev/mapper/"); ok {
		d, ok := r.byDM[n]
		return d, ok
	}
	n := strings.TrimPrefix(p, "/dev/")
	if r.devs[n] {
		return n, true
	}
	return "", false
}

func roleFor(mount, fsType string, removable bool) string {
	switch {
	case mount == "/":
		return RoleOS
	case mount == "/boot" || mount == "/boot/efi" || mount == "/efi" || strings.HasPrefix(mount, "/boot/"):
		return RoleBoot
	case fsType == "vfat" && strings.HasPrefix(mount, "/boot"):
		return RoleBoot
	case removable || strings.HasPrefix(mount, "/media/") || strings.HasPrefix(mount, "/run/media/") || mount == "/media":
		return RoleRemovable
	case osMounts[mount]:
		return RoleOS
	}
	return RoleData
}

func encryptionOf(st *stack) (enc, reason string) {
	switch {
	case len(st.layers) > 0:
		return EncHostFDE, ""
	case st.unknown:
		return EncUnknown, reasonStack
	}
	return EncNone, ""
}

func (r *linuxReader) sizeBytes(dev string) int64 {
	v, ok := r.sysRead(dev, "size")
	if !ok {
		return 0
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 || n > (1<<62)/512 {
		return 0
	}
	return n * 512
}

func (r *linuxReader) stackOf(dev string) *stack {
	if st, ok := r.cache[dev]; ok {
		return st
	}
	st := &stack{}
	r.walk(dev, st, map[string]bool{}, 0)
	r.cache[dev] = st
	return st
}

// walk follows slaves/ from dev to the physical disks, recording dm-crypt
// layers outermost first. Anything unreadable marks the stack unknown rather
// than letting it look unencrypted.
func (r *linuxReader) walk(dev string, st *stack, seen map[string]bool, depth int) {
	if seen[dev] {
		return
	}
	seen[dev] = true
	if depth > maxStackDepth || !r.devs[dev] {
		st.unknown = true
		return
	}
	slaves, serr := fs.ReadDir(r.fsys, path.Join("sys/class/block", dev, "slaves"))
	if serr != nil && !errors.Is(serr, fs.ErrNotExist) {
		st.unknown = true
	}
	var lower []string
	for _, s := range slaves {
		if reDevName.MatchString(s.Name()) {
			lower = append(lower, s.Name())
		}
	}
	sort.Strings(lower)

	if format, uuid, known := r.cryptLayer(dev); !known {
		st.unknown = true
	} else if format != "" {
		l := Layer{Format: format, UUID: uuid}
		if len(lower) > 0 {
			l.Device = lower[0]
		}
		st.layers = append(st.layers, l)
	}

	if len(lower) == 0 {
		// A partition's parent is not in slaves/; the partition's own
		// removable flag is not set, the disk's is.
		if _, ok := r.sysRead(dev, "partition"); ok {
			if parent := partitionParent(dev); parent != "" && r.devs[parent] {
				r.walk(parent, st, seen, depth+1)
				return
			}
			st.unknown = true
			return
		}
		st.leaves = append(st.leaves, dev)
		if v, ok := r.sysRead(dev, "removable"); ok && v == "1" {
			st.removable = true
		}
		return
	}
	for _, s := range lower {
		r.walk(s, st, seen, depth+1)
	}
}

// partitionParent strips the partition number: sda1 -> sda, nvme0n1p2 ->
// nvme0n1, mmcblk0p1 -> mmcblk0.
func partitionParent(name string) string {
	t := strings.TrimRight(name, "0123456789")
	if t == name || t == "" {
		return ""
	}
	if strings.HasSuffix(t, "p") && len(t) > 1 && t[len(t)-2] >= '0' && t[len(t)-2] <= '9' {
		t = t[:len(t)-1]
	}
	return t
}

// Prefixes of dm/uuid for dm-crypt devices. cryptsetup writes
// CRYPT-<type>-[<uuid without dashes>-]<name> (lib/libdevmapper.c
// dm_prepare_uuid: "CRYPT-PLAIN-name", "CRYPT-LUKS1-<32 hex>-name").
var cryptPrefixes = []struct{ prefix, format string }{
	{"CRYPT-LUKS1-", LayerLUKS1},
	{"CRYPT-LUKS2-", LayerLUKS2},
	{"CRYPT-PLAIN-", LayerPlain},
	{"CRYPT-BITLK-", LayerBitLockerLin},
	{"CRYPT-TCRYPT-", LayerTCrypt},
}

var reHex32 = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// cryptLayer reports the dm-crypt format of dev. known is false when the
// device is a dm device whose uuid could not be read.
func (r *linuxReader) cryptLayer(dev string) (format, uuid string, known bool) {
	if _, err := fs.Stat(r.fsys, path.Join("sys/class/block", dev, "dm")); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", "", !strings.HasPrefix(dev, "dm-")
		}
		return "", "", false
	}
	raw, st := r.sysReadState(dev, "dm/uuid")
	if st != readOK {
		return "", "", false
	}
	for _, p := range cryptPrefixes {
		rest, ok := strings.CutPrefix(raw, p.prefix)
		if !ok {
			continue
		}
		if p.format != LayerPlain && len(rest) >= 32 && reHex32.MatchString(rest[:32]) && (len(rest) == 32 || rest[32] == '-') {
			uuid = dashUUID(strings.ToLower(rest[:32]))
		}
		return p.format, uuid, true
	}
	return "", "", true
}

// dashUUID restores the canonical form the LUKS header carries, so the layer
// joins to the header read by the root half.
func dashUUID(h string) string {
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// swaps parses /proc/swaps: "Filename Type Size Used Priority".
func (r *linuxReader) swaps(data string, vols []volumeEntry) []Swap {
	var out []Swap
	lines := strings.Split(data, "\n")
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] == "Filename" {
			continue
		}
		if len(out) >= MaxSwaps {
			r.partial = true
			break
		}
		name, kind := unescapeOctal(f[0]), f[1]
		s := Swap{Index: len(out)}
		switch {
		case strings.HasPrefix(name, "/dev/zram"):
			s.Kind, s.Device, s.Encryption = SwapZram, strings.TrimPrefix(name, "/dev/"), EncNone
			if !reDevName.MatchString(s.Device) {
				s.Device = ""
			}
		case kind == "file":
			s.Kind = SwapFile
			if !validMountPath(name) {
				r.partial = true
				continue
			}
			s.Path = name
			r.swapFile(&s, vols)
		default:
			s.Kind = SwapPartition
			dev, ok := r.fromDevPath(name)
			if !ok {
				s.Encryption, s.UnknownReason = EncUnknown, reasonNoDevice
				break
			}
			st := r.stackOf(dev)
			s.Device, s.Layers = dev, st.layers
			s.Encryption, s.UnknownReason = encryptionOf(st)
		}
		out = append(out, s)
	}
	return out
}

// swapFile joins a swap file to the stack of the mount it lives on.
func (r *linuxReader) swapFile(s *Swap, vols []volumeEntry) {
	var best *volumeEntry
	for i := range vols {
		m := vols[i].vol.Mount
		if s.Path != m && !strings.HasPrefix(s.Path, strings.TrimSuffix(m, "/")+"/") {
			continue
		}
		if best == nil || len(m) > len(best.vol.Mount) {
			best = &vols[i]
		}
	}
	if best == nil || best.vol.Role == RoleNotLocal || best.vol.Device == "" {
		s.Encryption, s.UnknownReason = EncUnknown, reasonSwapFile
		return
	}
	s.Device, s.Layers = best.vol.Device, best.st.layers
	s.Encryption, s.UnknownReason = encryptionOf(&best.st)
}
