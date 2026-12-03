// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// sum renders a volume as "mount role enc [format/uuid/lowerdev ...]" so a
// whole expected report reads as a table.
func sum(v Volume) string {
	s := fmt.Sprintf("%s %s %s", v.Mount, v.Role, v.Encryption)
	for _, l := range v.Layers {
		s += fmt.Sprintf(" [%s/%s/%s]", l.Format, l.UUID, l.Device)
	}
	return s
}

func swapSum(w Swap) string {
	s := fmt.Sprintf("%s %s %s", w.Kind, w.Device+w.Path, w.Encryption)
	for _, l := range w.Layers {
		s += fmt.Sprintf(" [%s/%s/%s]", l.Format, l.UUID, l.Device)
	}
	return s
}

func TestReadLinuxVolumesFixtures(t *testing.T) {
	cases := []struct {
		dir     string
		status  string
		volumes []string
		swaps   []string
	}{
		{"lvm-on-luks", StatusOK,
			[]string{
				"/ os host_fde [luks2/0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9/nvme0n1p3]",
				"/boot boot none",
				"/boot/efi boot none",
				"/home data host_fde [luks2/0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9/nvme0n1p3]",
			},
			[]string{"partition dm-2 host_fde [luks2/0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9/nvme0n1p3]"}},
		{"luks-on-lvm", StatusOK,
			[]string{
				"/ os none",
				"/boot/efi boot none",
				"/data data host_fde [luks1/ffeeddcc-bbaa-9988-7766-554433221100/dm-0]",
			}, nil},
		{"plain-swap", StatusOK,
			[]string{"/ os none"},
			[]string{"partition dm-0 host_fde [plain//sda2]"}},
		{"clear-root-enc-home", StatusOK,
			[]string{
				"/ os none",
				"/home data host_fde [luks2/99887766-5544-3322-1100-aabbccddeeff/sda2]",
			}, nil},
		{"enc-root-clear-swap", StatusOK,
			[]string{
				"/ os host_fde [luks2/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/sda2]",
				"/boot boot none",
			},
			[]string{"partition sda3 none"}},
		{"nfs", StatusOK,
			[]string{"/ os none", "/mnt/share not_local unknown"}, nil},
		{"removable-usb", StatusOK,
			[]string{"/ os none", "/run/media/user/USB STICK removable none"}, nil},
		// zfs has no block device the reader can resolve, so it is unknown
		// and the report is partial rather than claiming "none".
		{"md-swapfile-zram", StatusPartial,
			[]string{"/ os none", "/backup data none", "/pool data unknown", "/srv data none"},
			[]string{"file vda1/var/swapfile none", "zram zram0 none"}},
	}
	for _, c := range cases {
		t.Run(c.dir, func(t *testing.T) {
			rep := ReadLinuxVolumes(os.DirFS(filepath.Join("testdata", "volumes", c.dir)))
			if err := rep.Validate(); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if rep.Status != c.status {
				t.Fatalf("status = %s (%s), want %s", rep.Status, rep.Detail, c.status)
			}
			if rep.HeadersStatus != "" {
				t.Errorf("HeadersStatus = %q, want empty", rep.HeadersStatus)
			}
			var got []string
			for _, v := range rep.Volumes {
				got = append(got, sum(v))
			}
			if strings.Join(got, "\n") != strings.Join(c.volumes, "\n") {
				t.Errorf("volumes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(c.volumes, "\n"))
			}
			var gs []string
			for _, w := range rep.Swaps {
				gs = append(gs, swapSum(w))
			}
			if strings.Join(gs, "\n") != strings.Join(c.swaps, "\n") {
				t.Errorf("swaps:\n%s\nwant:\n%s", strings.Join(gs, "\n"), strings.Join(c.swaps, "\n"))
			}
		})
	}
}

func TestReadLinuxVolumesDevices(t *testing.T) {
	rep := ReadLinuxVolumes(os.DirFS("testdata/volumes/lvm-on-luks"))
	root := rep.Volumes[0]
	if root.Device != "dm-1" || root.SizeBytes != 200000000*512 {
		t.Errorf("root device/size = %s/%d", root.Device, root.SizeBytes)
	}
	if len(rep.Swaps) != 1 || rep.Swaps[0].Kind != SwapPartition {
		t.Fatalf("swaps = %+v", rep.Swaps)
	}
	// The bind of /srv/bind from the same device is not a second volume.
	for _, v := range rep.Volumes {
		if v.Mount == "/mnt/bind" {
			t.Error("bind sub-mount was listed")
		}
	}
}

func TestOnlyMountOfDeviceKeepsBindRoot(t *testing.T) {
	fsys := NewMemFS(map[string]string{
		"proc/self/mountinfo":         "30 1 8:1 /data /srv rw - ext4 /dev/sda1 rw\n",
		"sys/class/block/sda1/dev":    "8:1\n",
		"sys/class/block/sda1/size":   "100\n",
		"sys/class/block/sda1/slaves": "",
	}, nil)
	rep := ReadLinuxVolumes(fsys)
	if len(rep.Volumes) != 1 || rep.Volumes[0].Mount != "/srv" {
		t.Fatalf("volumes = %+v", rep.Volumes)
	}
}

// denyFS makes chosen paths unreadable on top of a real fixture tree.
type denyFS struct {
	fs.FS
	deny map[string]bool
}

func (d denyFS) Open(n string) (fs.File, error) {
	if d.deny[n] {
		return nil, &fs.PathError{Op: "open", Path: n, Err: fs.ErrPermission}
	}
	return d.FS.Open(n)
}

func (d denyFS) ReadFile(n string) ([]byte, error) {
	if d.deny[n] {
		return nil, &fs.PathError{Op: "open", Path: n, Err: fs.ErrPermission}
	}
	return fs.ReadFile(d.FS, n)
}

func TestUnreadableDMUUIDIsUnknownNeverNone(t *testing.T) {
	base := os.DirFS("testdata/volumes/lvm-on-luks")
	rep := ReadLinuxVolumes(denyFS{base, map[string]bool{"sys/class/block/dm-0/dm/uuid": true}})
	if err := rep.Validate(); err != nil {
		t.Fatal(err)
	}
	if rep.Status != StatusPartial {
		t.Errorf("status = %s", rep.Status)
	}
	for _, v := range rep.Volumes {
		switch v.Mount {
		case "/", "/home":
			if v.Encryption != EncUnknown || v.UnknownReason != reasonStack {
				t.Errorf("%s: %s %q", v.Mount, v.Encryption, v.UnknownReason)
			}
		default:
			if v.Encryption != EncNone {
				t.Errorf("%s: %s", v.Mount, v.Encryption)
			}
		}
	}
	if len(rep.Swaps) != 1 || rep.Swaps[0].Encryption != EncUnknown {
		t.Errorf("swap = %+v", rep.Swaps)
	}
}

func TestUnreadableSlavesIsUnknown(t *testing.T) {
	base := os.DirFS("testdata/volumes/enc-root-clear-swap")
	rep := ReadLinuxVolumes(denyFS{base, map[string]bool{"sys/class/block/sda3/slaves": true}})
	if rep.Swaps[0].Encryption != EncUnknown {
		t.Errorf("an unreadable slaves dir must not look unencrypted: %+v", rep.Swaps[0])
	}
	rep = ReadLinuxVolumes(denyFS{base, map[string]bool{"sys/class/block/dm-0/slaves": true}})
	if rep.Volumes[0].Encryption != EncHostFDE {
		t.Errorf("a found layer stays host_fde even when the lower read fails: %+v", rep.Volumes[0])
	}
}

func TestNoSysfsIsUnknown(t *testing.T) {
	fsys := NewMemFS(map[string]string{"proc/self/mountinfo": "30 1 8:1 / / rw - ext4 /dev/sda1 rw\n"}, nil)
	rep := ReadLinuxVolumes(fsys)
	if rep.Status != StatusPartial || len(rep.Volumes) != 1 || rep.Volumes[0].Encryption != EncUnknown {
		t.Fatalf("%+v", rep)
	}
	if err := rep.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestMountinfoUnreadableFails(t *testing.T) {
	rep := ReadLinuxVolumes(NewMemFS(map[string]string{}, nil))
	if rep.Status != StatusFailed {
		t.Fatalf("status = %s", rep.Status)
	}
	rep = ReadLinuxVolumes(NewMemFS(nil, []string{"proc/self/mountinfo"}))
	if rep.Status != StatusFailed {
		t.Fatalf("denied status = %s", rep.Status)
	}
}

// TestRealSymlinks mirrors sysfs, where /sys/class/block/<dev> and
// slaves/<dev> are symlinks, through os.DirFS.
func TestRealSymlinks(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, rel string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	write("proc/self/mountinfo", "30 1 254:0 / / rw - ext4 /dev/mapper/c rw\n")
	write("sys/devices/virtual/block/dm-0/dev", "254:0\n")
	write("sys/devices/virtual/block/dm-0/size", "8\n")
	write("sys/devices/virtual/block/dm-0/dm/name", "c\n")
	write("sys/devices/virtual/block/dm-0/dm/uuid", "CRYPT-LUKS2-0a1b2c3d4e5f60718293a4b5c6d7e8f9-c\n")
	write("sys/devices/pci/block/sda/dev", "8:0\n")
	write("sys/devices/pci/block/sda/removable", "0\n")
	link("../../devices/virtual/block/dm-0", "sys/class/block/dm-0")
	link("../../devices/pci/block/sda", "sys/class/block/sda")
	link("../../../../pci/block/sda", "sys/devices/virtual/block/dm-0/slaves/sda")

	rep := ReadLinuxVolumes(os.DirFS(dir))
	if err := rep.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(rep.Volumes) != 1 || rep.Volumes[0].Encryption != EncHostFDE || rep.Volumes[0].Layers[0].Device != "sda" {
		t.Fatalf("%+v", rep)
	}
}

func TestParseMountinfoEscapesAndGarbage(t *testing.T) {
	got := parseMountinfo("garbage\n36 35 98:0 /my\\040dir /mnt/a\\040b rw,x shared:1 master:2 - ext3 /dev/root rw\n\n")
	if len(got) != 1 || got[0].mount != "/mnt/a b" || got[0].root != "/my dir" || got[0].fsType != "ext3" || got[0].source != "/dev/root" {
		t.Fatalf("%+v", got)
	}
	if unescapeOctal(`a\b`) != `a\b` || unescapeOctal(`a\134b`) != `a\b` || unescapeOctal(`a\9`) != `a\9` {
		t.Error("unescapeOctal")
	}
}

func TestHostileMountPathIsDropped(t *testing.T) {
	// A newline in a mount name would make Validate reject the whole report.
	fsys := NewMemFS(map[string]string{
		"proc/self/mountinfo":      "30 1 8:1 / /bad\\012name rw - ext4 /dev/sda1 rw\n31 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
		"sys/class/block/sda1/dev": "8:1\n",
	}, nil)
	rep := ReadLinuxVolumes(fsys)
	if err := rep.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(rep.Volumes) != 1 || rep.Status != StatusPartial {
		t.Fatalf("%+v", rep)
	}
}

func TestPartitionParent(t *testing.T) {
	for in, want := range map[string]string{"sda1": "sda", "nvme0n1p2": "nvme0n1", "mmcblk0p1": "mmcblk0", "sda": ""} {
		if got := partitionParent(in); got != want {
			t.Errorf("%s -> %q, want %q", in, got, want)
		}
	}
}

func TestRoleFor(t *testing.T) {
	for _, c := range []struct {
		mount, fs string
		rem       bool
		want      string
	}{
		{"/", "ext4", false, RoleOS}, {"/boot", "ext4", false, RoleBoot}, {"/boot/efi", "vfat", false, RoleBoot},
		{"/efi", "vfat", false, RoleBoot}, {"/var", "xfs", false, RoleOS}, {"/usr", "ext4", false, RoleOS},
		{"/mnt/usb", "vfat", true, RoleRemovable}, {"/media/u/x", "ext4", false, RoleRemovable},
		{"/home", "ext4", false, RoleData}, {"/srv", "xfs", false, RoleData},
	} {
		if got := roleFor(c.mount, c.fs, c.rem); got != c.want {
			t.Errorf("%s: %s want %s", c.mount, got, c.want)
		}
	}
}

func TestCryptPrefixes(t *testing.T) {
	var r *linuxReader
	for uuid, want := range map[string]string{
		"CRYPT-LUKS1-ffeeddccbbaa99887766554433221100-n": LayerLUKS1,
		"CRYPT-BITLK-ffeeddccbbaa99887766554433221100-n": LayerBitLockerLin,
		"CRYPT-TCRYPT-n":   LayerTCrypt,
		"CRYPT-PLAIN-n":    LayerPlain,
		"LVM-xyz":          "",
		"CRYPT-INTEGRITY-": "",
		"":                 "",
	} {
		fsys := NewMemFS(map[string]string{"sys/class/block/dm-0/dm/uuid": uuid + "\n"}, nil)
		r := &linuxReader{fsys: fsys}
		got, _, known := r.cryptLayer("dm-0")
		if got != want || !known {
			t.Errorf("%q -> %q known=%v", uuid, got, known)
		}
	}
	// A dm device with no dm directory cannot be classified.
	r = &linuxReader{fsys: NewMemFS(map[string]string{"sys/class/block/dm-0/size": "1"}, nil)}
	if _, _, known := r.cryptLayer("dm-0"); known {
		t.Error("dm-0 without dm/ must be unknown")
	}
	if _, _, known := r.cryptLayer("sda"); !known {
		t.Error("non-dm device is known")
	}
}

func TestSwapFileOnNetworkOrMissingMountIsUnknown(t *testing.T) {
	fsys := NewMemFS(map[string]string{
		"proc/self/mountinfo": "30 1 0:60 / /mnt rw - nfs4 s:/e rw\n",
		"proc/swaps":          "Filename Type Size Used Priority\n/mnt/swap file 1 0 -2\n/elsewhere/swap file 1 0 -2\n/dev/nonesuch partition 1 0 -2\n",
	}, nil)
	rep := ReadLinuxVolumes(fsys)
	if err := rep.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(rep.Swaps) != 3 {
		t.Fatalf("%+v", rep.Swaps)
	}
	for _, s := range rep.Swaps {
		if s.Encryption != EncUnknown {
			t.Errorf("%+v", s)
		}
	}
}

func TestCollectLinuxVolumesRuns(t *testing.T) {
	rep := CollectLinuxVolumes()
	if err := rep.Validate(); err != nil {
		t.Fatalf("live report invalid: %v", err)
	}
}

func TestMemFSDenied(t *testing.T) {
	m := NewMemFS(map[string]string{"a/b": "x"}, []string{"a/c"})
	if _, err := fs.ReadFile(m, "a/c"); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("err = %v", err)
	}
	if _, err := fs.ReadFile(m, "a/zz"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("err = %v", err)
	}
	if ents, err := fs.ReadDir(m, "a"); err != nil || len(ents) != 2 {
		t.Errorf("%v %v", ents, err)
	}
}
