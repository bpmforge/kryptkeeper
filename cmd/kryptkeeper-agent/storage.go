// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"kryptkeeper/internal/agentclient"
	"kryptkeeper/internal/hostcrypto"
	"kryptkeeper/internal/logging"
	"kryptkeeper/internal/trustpush"
)

// storagePostureEnv is the agent's local opt-in (D-363, D-319): read only from
// the agent's own env file or service settings, never from the hub.
const storagePostureEnv = "KRYPTKEEPER_STORAGE_POSTURE"

// storageHeadersArg is the one argument of the root half; the sudoers rule
// names it literally.
const storageHeadersArg = "--storage-headers"

const (
	maxStorageOutput = 4 << 20
	// maxLUKSDevices bounds how many devices the root half will open.
	maxLUKSDevices = 64

	storageNotPermittedDetail = "sudo refused; install the line from --generate-storage-sudoers"
	storageDisabledDetail     = "host has not opted in to LUKS header reading"
	storageInvalidDetail      = "storage report failed its own validation"
)

func storagePostureEnabled(getenv func(string) string) bool {
	return strings.EqualFold(strings.TrimSpace(getenv(storagePostureEnv)), "true")
}

// storageSudoers is the opt-in drop-in for LUKS header reading: one rule, one
// command, no wildcard.
func storageSudoers(user string) (string, error) {
	if !btUserRE.MatchString(user) {
		return "", fmt.Errorf("invalid sudoers user %q", user)
	}
	return fmt.Sprintf(`# Kryptkeeper Agent - disk encryption header privilege (W44-03, D-363). Opt-in.
#
# Install:   kryptkeeper-agent --generate-storage-sudoers | sudo tee /etc/sudoers.d/kryptkeeper-storage
# Secure:    sudo chmod 0440 /etc/sudoers.d/kryptkeeper-storage
# Validate:  sudo visudo -cf /etc/sudoers.d/kryptkeeper-storage
#
# This is the ONLY privilege it adds: the root half of the agent, with no
# arguments beyond the one written below. It opens LUKS block devices read-only,
# reads the LUKS header (never the key slot area) and prints the cipher, key
# size and slot kinds. It also reads the fixed database option files and the
# Kubernetes encryption config (W44-07, W44-08) through allowlists that drop
# passwords and encryption keys. It never prints a salt, a digest or a token
# secret and writes no file. The binary MUST be owned by root and not writable by %[1]s,
# or this rule is a root shell. Also set KRYPTKEEPER_STORAGE_POSTURE=true and
# NoNewPrivileges=false in the agent's unit.
#
# If this host sets requiretty (some older RHEL/CentOS), also add the next line
# uncommented. Leave it out on sudo-rs, whose visudo rejects it.
# Defaults:%[1]s !requiretty
%[1]s ALL=(root) NOPASSWD: %[2]s %[3]s
`, user, trustpush.HelperPath, storageHeadersArg), nil
}

// storageHeadersArgsOK is true only for exactly `kryptkeeper-agent --storage-headers`.
func storageHeadersArgsOK(args []string) bool {
	return len(args) == 2 && args[1] == storageHeadersArg
}

// storagePaths are the roots the root half reads; tests point them at a temp
// tree. allowRegular exists only so a test can use files for block devices.
type storagePaths struct {
	SysClassBlock string
	DevDir        string
	allowRegular  bool
	// ConfigRoot is the tree the fixed database and Kubernetes config paths
	// resolve under: "/" on a host, a temp tree in tests.
	ConfigRoot fs.FS
}

func defaultStoragePaths() storagePaths {
	return storagePaths{SysClassBlock: "/sys/class/block", DevDir: "/dev", ConfigRoot: os.DirFS("/")}
}

var reLUKSDMUUID = regexp.MustCompile(`^CRYPT-LUKS[12]-`)

// luksLowerDevices lists the devices that hold a LUKS header: the slaves of
// every dm device whose dm/uuid names LUKS. It runs no external command.
func luksLowerDevices(sys string) (devs []string, partial bool) {
	ents, err := os.ReadDir(sys)
	if err != nil {
		return nil, true
	}
	seen := map[string]bool{}
	for _, e := range ents {
		n := e.Name()
		if !hostcrypto.ValidRootDevice(n) {
			continue
		}
		raw, err := readSmall(filepath.Join(sys, n, "dm", "uuid"))
		if err != nil {
			continue // not a dm device
		}
		if !reLUKSDMUUID.MatchString(strings.TrimSpace(raw)) {
			continue
		}
		slaves, err := os.ReadDir(filepath.Join(sys, n, "slaves"))
		if err != nil {
			partial = true
			continue
		}
		for _, s := range slaves {
			if hostcrypto.ValidRootDevice(s.Name()) {
				seen[s.Name()] = true
			}
		}
	}
	for d := range seen {
		devs = append(devs, d)
	}
	sort.Strings(devs)
	return devs, partial
}

func readSmall(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 512))
	return string(b), err
}

func (p storagePaths) isBlock(m fs.FileMode) bool {
	if p.allowRegular {
		return m.IsRegular() || m&fs.ModeDevice != 0
	}
	return m&fs.ModeDevice != 0 && m&fs.ModeCharDevice == 0 && m&fs.ModeSymlink == 0
}

// readLUKSDevice opens /dev/<name> read-only and parses only its header. The
// mode is checked before the open and again on the open descriptor, so a
// swapped node cannot turn this into a read of an arbitrary file.
func (p storagePaths) readLUKSDevice(name string) (hostcrypto.Layer, error) {
	if !hostcrypto.ValidRootDevice(name) {
		return hostcrypto.Layer{}, errors.New("bad device name")
	}
	path := filepath.Join(p.DevDir, name)
	li, err := os.Lstat(path)
	if err != nil || !p.isBlock(li.Mode()) {
		return hostcrypto.Layer{}, errors.New("not a block device")
	}
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return hostcrypto.Layer{}, errors.New("open failed")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !p.isBlock(fi.Mode()) {
		return hostcrypto.Layer{}, errors.New("not a block device")
	}
	l, err := hostcrypto.ReadLUKSHeader(f)
	if err != nil {
		return hostcrypto.Layer{}, errors.New("unreadable header")
	}
	l.Device = name
	return l, nil
}

// collectStorageHeaders builds the root half's report.
func collectStorageHeaders(p storagePaths) hostcrypto.RootReport {
	devs, partial := luksLowerDevices(p.SysClassBlock)
	if len(devs) > maxLUKSDevices {
		devs, partial = devs[:maxLUKSDevices], true
	}
	rep := hostcrypto.RootReport{Status: hostcrypto.StatusOK}
	for _, d := range devs {
		l, err := p.readLUKSDevice(d)
		if err != nil {
			partial = true
			continue
		}
		rep.Layers = append(rep.Layers, l)
	}
	if partial {
		rep.Status = hostcrypto.StatusPartial
		rep.Detail = "some devices could not be read"
	}
	if p.ConfigRoot != nil {
		// Only fixed paths: neither the hub nor a listener names one here.
		scan := hostcrypto.ReadDBConfigs(p.ConfigRoot)
		rep.DBConfigs = scan.Files
		k8s, k8sPartial := hostcrypto.ReadK8sEncryption(p.ConfigRoot)
		rep.Kubernetes = k8s
		if len(scan.Unreadable) > 0 || k8sPartial {
			rep.Status = hostcrypto.StatusPartial
			if rep.Detail == "" {
				rep.Detail = "some config files could not be read"
			}
		}
	}
	if err := rep.Validate(); err != nil {
		return hostcrypto.RootReport{Status: hostcrypto.StatusFailed, Detail: "header report failed validation"}
	}
	return rep
}

// runStorageHeaders is the root half. It reads nothing from stdin, because the
// hub and the caller choose no device; stdin is deliberately ignored.
func runStorageHeaders(_ io.Reader, stdout io.Writer, p storagePaths) int {
	if err := json.NewEncoder(stdout).Encode(collectStorageHeaders(p)); err != nil {
		return 1
	}
	return 0
}

// storageRunner runs the root half and returns its stdout only.
type storageRunner func(ctx context.Context) ([]byte, error)

func sudoStorageRunner(ctx context.Context) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "sudo", "-n", trustpush.HelperPath, storageHeadersArg) // #nosec G204 -- fixed command, no hub-supplied input
	var out bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &out, n: maxStorageOutput}
	if err := cmd.Run(); err != nil {
		return nil, err // stderr is dropped: it is sudo's, not data
	}
	return out.Bytes(), nil
}

// storageCollector assembles the Storage block of every inventory push.
type storageCollector struct {
	enabled bool
	run     storageRunner
	// platform readers, swapped by tests.
	goos string
	// fsys is the tree database configs are read from; nil skips databases.
	fsys    fs.FS
	linux   func() hostcrypto.Report
	windows func(context.Context) hostcrypto.Report
	darwin  func(context.Context) hostcrypto.Report
}

func newStorageCollector(getenv func(string) string) *storageCollector {
	return &storageCollector{
		enabled: storagePostureEnabled(getenv),
		run:     sudoStorageRunner,
		goos:    runtime.GOOS,
		fsys:    os.DirFS("/"),
		linux:   hostcrypto.CollectLinuxVolumes,
		windows: hostcrypto.CollectBitLocker,
		darwin:  collectDarwinStorage,
	}
}

func (c *storageCollector) collect(ctx context.Context) *hostcrypto.Report {
	return c.collectWith(ctx, nil)
}

// databaseListeners keeps the listeners whose technology has a database reader.
func databaseListeners(ls []agentclient.HostListener) []hostcrypto.DBListener {
	var out []hostcrypto.DBListener
	for _, l := range ls {
		switch l.Tech {
		case "mysql", "postgres", "mongodb", "mssql", "redis":
			out = append(out, hostcrypto.DBListener{Tech: l.Tech, Port: l.Port, Comm: l.Comm, Exe: l.Exe, Cwd: l.Cwd})
		}
	}
	return out
}

// collectWith is collect plus the host's listeners, which tell it which
// databases to look for.
func (c *storageCollector) collectWith(ctx context.Context, listeners []agentclient.HostListener) *hostcrypto.Report {
	if c == nil {
		return nil
	}
	var rep hostcrypto.Report
	switch c.goos {
	case "linux":
		rep = c.linux()
		root := c.mergeHeaders(ctx, &rep)
		c.addDatabases(&rep, listeners, root)
	case "windows":
		rep = c.windows(ctx)
	case "darwin":
		rep = c.darwin(ctx)
	default:
		rep = hostcrypto.Report{Status: hostcrypto.StatusUnsupported, Detail: "no storage reader for this platform"}
	}
	if err := rep.Validate(); err != nil {
		rep = hostcrypto.Report{Status: hostcrypto.StatusFailed, Detail: storageInvalidDetail}
	}
	logging.Infof("storage posture: status=%s headers=%s volumes=%d swaps=%d databases=%d", rep.Status, rep.HeadersStatus, len(rep.Volumes), len(rep.Swaps), len(rep.Databases))
	return &rep
}

// mergeHeaders runs the root half and merges it into rep. It returns the root
// report when it was accepted, else nil.
func (c *storageCollector) mergeHeaders(ctx context.Context, rep *hostcrypto.Report) *hostcrypto.RootReport {
	if !c.enabled {
		rep.HeadersStatus = hostcrypto.StatusDisabled
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := c.run(cctx)
	if err != nil {
		rep.HeadersStatus = hostcrypto.StatusNotPermitted
		return nil
	}
	var root hostcrypto.RootReport
	if len(out) > maxStorageOutput || json.Unmarshal(out, &root) != nil || root.Validate() != nil {
		rep.HeadersStatus = hostcrypto.StatusFailed
		return nil
	}
	hostcrypto.MergeRoot(rep, root)
	return &root
}

// addDatabases reads the databases the listeners show, from configs the agent
// can read plus what the root half returned for the rest.
func (c *storageCollector) addDatabases(rep *hostcrypto.Report, listeners []agentclient.HostListener, root *hostcrypto.RootReport) {
	dls := databaseListeners(listeners)
	if c.fsys == nil || len(dls) == 0 {
		return
	}
	in := hostcrypto.DatabaseInput{Listeners: dls, FS: c.fsys, Volumes: rep.Volumes}
	if root != nil {
		in.Root = root.DBConfigs
	}
	dbs, partial := hostcrypto.ReadDatabases(in)
	rep.Databases = dbs
	if partial && rep.Status == hostcrypto.StatusOK {
		rep.Status = hostcrypto.StatusPartial
		if rep.Detail == "" {
			rep.Detail = "some database configs could not be read"
		}
	}
}
