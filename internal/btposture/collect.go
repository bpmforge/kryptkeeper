// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package btposture

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"time"
)

// Paths locates the host's Bluetooth state; tests point it at fixtures.
type Paths struct {
	StateDir   string // /var/lib/bluetooth
	DebugfsDir string // /sys/kernel/debug/bluetooth
	MainConf   string // /etc/bluetooth/main.conf
}

// DefaultPaths are the BlueZ locations on a stock Linux host.
func DefaultPaths() Paths {
	return Paths{
		StateDir:   "/var/lib/bluetooth",
		DebugfsDir: "/sys/kernel/debug/bluetooth",
		MainConf:   "/etc/bluetooth/main.conf",
	}
}

// mgmt is the read-only slice of the BlueZ management API Collect needs.
type mgmt interface {
	Indexes() ([]uint16, error)
	Info(index uint16) (ControllerInfo, error)
	Close() error
}

// Collect builds the Report for this host. Only the root half calls it.
func Collect(ctx context.Context, p Paths, salt []byte) Report {
	if runtime.GOOS != "linux" {
		return Report{Status: StatusUnsupported, Detail: "bluetooth posture is only collected on Linux"}
	}
	m, err := newMgmt()
	if err != nil {
		m = nil
	}
	if m != nil {
		defer m.Close()
	}
	return collect(ctx, p, salt, m, time.Now)
}

// collect takes m == nil to mean the mgmt socket could not be opened.
func collect(ctx context.Context, p Paths, salt []byte, m mgmt, now func() time.Time) Report {
	r := Report{CollectedAt: now().UTC().Format(time.RFC3339)}
	fail := func(detail string) Report {
		return Report{Status: StatusFailed, Detail: detail, CollectedAt: r.CollectedAt}
	}
	partial := false

	var infos []ControllerInfo
	var indexes []int
	mgmtOK := m != nil
	if m != nil {
		idxs, err := m.Indexes()
		if err != nil {
			mgmtOK = false
		}
		for _, i := range idxs {
			if err := ctx.Err(); err != nil {
				return fail("collection cancelled")
			}
			if len(infos) >= MaxAdapters {
				partial = true
				break
			}
			ci, err := m.Info(i)
			if err != nil {
				partial = true
				continue
			}
			infos = append(infos, ci)
			indexes = append(indexes, int(i))
		}
	}

	configured := ReadMainConf(p.MainConf)
	byAddr := map[string]int{}
	for i, ci := range infos {
		a := Adapter{Index: indexes[i]}
		applySettings(&a, ci)
		mergeDebugfs(&a, ReadDebugfs(p.DebugfsDir, a.Index), configured)
		r.Adapters = append(r.Adapters, a)
		byAddr[strings.ToUpper(ci.Address)] = a.Index
	}

	var lookup indexLookup
	if mgmtOK {
		lookup = func(addr string) (int, bool) { i, ok := byAddr[addr]; return i, ok }
	}
	stateMissing := false
	if err := ctx.Err(); err != nil {
		return fail("collection cancelled")
	}
	bonds, bad, err := readBonds(os.DirFS(p.StateDir), salt, now, lookup)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		stateMissing = true
	case err != nil:
		return fail("bond records could not be read")
	}
	r.Bonds = bonds
	partial = partial || bad

	switch {
	case stateMissing && len(r.Adapters) == 0:
		r.Status, r.Detail = StatusNoAdapter, "no Bluetooth adapter or BlueZ state directory"
	case !mgmtOK && !stateMissing:
		r.Status, r.Detail = StatusPartial, "adapter settings were not readable"
	case partial:
		r.Status, r.Detail = StatusPartial, "some Bluetooth records were not readable"
	default:
		r.Status = StatusOK
	}
	if err := r.Validate(); err != nil {
		return fail("report failed validation")
	}
	return r
}
