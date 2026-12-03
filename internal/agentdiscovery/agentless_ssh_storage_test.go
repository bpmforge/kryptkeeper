// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package agentdiscovery

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"kryptkeeper/internal/hostcrypto"
)

// storageExec returns canned output for the one fixed storage command and
// records what it was asked to run.
type storageExec struct {
	fakeExec
	out  string
	err  error
	ran  [][]string
	fail bool
}

func (s *storageExec) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	s.ran = append(s.ran, append([]string{name}, args...))
	if name != "sh" {
		return nil, errors.New("unexpected command " + name)
	}
	return []byte(s.out), s.err
}

const dumpLUKS = `@@KK LINUX
@@KK F /proc/self/mountinfo
30 1 254:1 / / rw - ext4 /dev/mapper/vg-root rw
31 30 259:1 / /boot rw - ext4 /dev/nvme0n1p1 rw
@@KK END
@@KK F /proc/swaps
Filename Type Size Used Priority
/dev/dm-1 partition 100 0 -2
@@KK END
@@KK F /sys/class/block/nvme0n1/dev
259:0
@@KK END
@@KK F /sys/class/block/nvme0n1/removable
0
@@KK END
@@KK F /sys/class/block/nvme0n1p1/dev
259:1
@@KK END
@@KK F /sys/class/block/nvme0n1p1/partition
1
@@KK END
@@KK F /sys/class/block/nvme0n1p2/dev
259:2
@@KK END
@@KK F /sys/class/block/nvme0n1p2/partition
1
@@KK END
@@KK F /sys/class/block/dm-0/dev
254:0
@@KK END
@@KK F /sys/class/block/dm-0/dm/name
crypt
@@KK END
@@KK F /sys/class/block/dm-0/dm/uuid
CRYPT-LUKS2-0a1b2c3d4e5f60718293a4b5c6d7e8f9-crypt
@@KK END
@@KK S dm-0 nvme0n1p2
@@KK F /sys/class/block/dm-1/dev
254:1
@@KK END
@@KK F /sys/class/block/dm-1/dm/name
vg-root
@@KK END
@@KK F /sys/class/block/dm-1/dm/uuid
LVM-aaaa
@@KK END
@@KK S dm-1 dm-0
@@KK DONE
`

func TestParseStorageDumpLUKS(t *testing.T) {
	rep := parseStorageDump([]byte(dumpLUKS))
	if err := rep.Validate(); err != nil {
		t.Fatal(err)
	}
	if rep.Status != hostcrypto.StatusOK || rep.HeadersStatus != "" {
		t.Fatalf("%s/%s %s", rep.Status, rep.HeadersStatus, rep.Detail)
	}
	if len(rep.Volumes) != 2 || rep.Volumes[0].Mount != "/" || rep.Volumes[0].Encryption != hostcrypto.EncHostFDE ||
		rep.Volumes[0].Layers[0].Format != hostcrypto.LayerLUKS2 || rep.Volumes[0].Layers[0].Device != "nvme0n1p2" {
		t.Fatalf("volumes = %+v", rep.Volumes)
	}
	if rep.Volumes[1].Encryption != hostcrypto.EncNone {
		t.Errorf("/boot = %+v", rep.Volumes[1])
	}
}

func TestParseStorageDumpDeniedIsUnknown(t *testing.T) {
	d := strings.Replace(dumpLUKS, "@@KK F /sys/class/block/dm-0/dm/uuid\nCRYPT-LUKS2-0a1b2c3d4e5f60718293a4b5c6d7e8f9-crypt\n@@KK END", "@@KK F /sys/class/block/dm-0/dm/uuid\n@@KK DENIED\n@@KK END", 1)
	rep := parseStorageDump([]byte(d))
	if rep.Status != hostcrypto.StatusPartial || rep.Volumes[0].Encryption != hostcrypto.EncUnknown {
		t.Fatalf("%+v", rep)
	}
}

func TestParseStorageDumpRefusesUnlistedPathsAndNames(t *testing.T) {
	d := dumpLUKS + "@@KK F /etc/shadow\nroot:x\n@@KK END\n@@KK S dm-1 ../../etc\n"
	rep := parseStorageDump([]byte(d))
	if err := rep.Validate(); err != nil {
		t.Fatal(err)
	}
	if rep.Status != hostcrypto.StatusOK {
		t.Fatalf("%+v", rep)
	}
}

func TestParseStorageDumpTruncated(t *testing.T) {
	rep := parseStorageDump([]byte(strings.Replace(dumpLUKS, "@@KK DONE\n", "", 1)))
	if rep.Status != hostcrypto.StatusPartial {
		t.Fatalf("status = %s", rep.Status)
	}
}

func TestReadAgentlessStorageStatuses(t *testing.T) {
	ctx := context.Background()
	if r := ReadAgentlessStorage(ctx, &storageExec{out: "@@KK NOTLINUX\n"}); r.Status != hostcrypto.StatusUnsupported {
		t.Errorf("not linux: %s", r.Status)
	}
	if r := ReadAgentlessStorage(ctx, &storageExec{err: errors.New("boom")}); r.Status != hostcrypto.StatusFailed {
		t.Errorf("no output: %s", r.Status)
	}
	if r := ReadAgentlessStorage(ctx, &storageExec{out: "sh: oops\n"}); r.Status != hostcrypto.StatusFailed {
		t.Errorf("garbage: %s", r.Status)
	}
	ex := &storageExec{out: dumpLUKS}
	r := ReadAgentlessStorage(ctx, ex)
	if err := r.Validate(); err != nil || r.CollectedAt == "" {
		t.Errorf("err=%v collected=%q", err, r.CollectedAt)
	}
	if len(ex.ran) != 1 || ex.ran[0][0] != "sh" || ex.ran[0][1] != "-c" || len(ex.ran[0]) != 3 {
		t.Errorf("ran = %v", ex.ran)
	}
}

func TestScanAttachesStorageOnPlainExecutor(t *testing.T) {
	priv := &fakeExec{}
	plain := &storageExec{out: dumpLUKS}
	res := NewAgentlessSSHScanner(priv, "h", []string{"/nope"}).WithUnprivileged(plain).Scan(context.Background())
	if res.Storage == nil || res.Storage.Status != hostcrypto.StatusOK {
		t.Fatalf("storage = %+v", res.Storage)
	}
	if len(plain.ran) == 0 || plain.ran[0][0] != "sh" {
		t.Errorf("plain ran %v", plain.ran)
	}
	// The agent reads its own host directly, so the scan skips it.
	res = NewAgentlessSSHScanner(priv, "h", []string{"/nope"}).ForAgent().WithUnprivileged(&storageExec{out: dumpLUKS}).Scan(context.Background())
	if res.Storage != nil {
		t.Error("ForAgent scan must not attach Storage")
	}
}

// TestScriptRunsUnderSh executes the real script with a POSIX shell on hosts
// that have one: off Linux it must report not-Linux, on Linux a valid report.
func TestScriptRunsUnderSh(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	out, err := exec.Command(sh, "-c", storageScript).CombinedOutput()
	if err != nil {
		t.Fatalf("script: %v\n%s", err, out)
	}
	rep := parseStorageDump(out)
	if err := rep.Validate(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := os.Stat("/proc/self/mountinfo"); err != nil {
		if rep.Status != hostcrypto.StatusUnsupported {
			t.Errorf("non-Linux status = %s", rep.Status)
		}
		return
	}
	if rep.Status == hostcrypto.StatusFailed {
		t.Errorf("linux status = %s %s", rep.Status, rep.Detail)
	}
}
