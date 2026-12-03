// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package agentdiscovery

import (
	"bufio"
	"bytes"
	"context"
	"regexp"
	"strings"
	"time"

	"kryptkeeper/internal/agentinstall"
	"kryptkeeper/internal/hostcrypto"
)

// W44-01: the unprivileged storage pass over SSH. One fixed shell script prints
// the same world-readable files the agent reads (mountinfo, swaps and the
// /sys/class/block attributes) in a delimited form; the dump is rebuilt as an
// in-memory tree and handed to the same parser the agent uses. No hub value is
// ever part of the command, and no privilege-helper verb is involved.
//
// Frames: "@@KK F <path>" opens a file, its content follows, then either a
// "@@KK DENIED" line (exists but cat failed) or nothing, and "@@KK END" closes
// it. "@@KK S <dev> <slave>" lists a slaves/ entry (a device with none has no
// slaves/ in the tree, which the reader takes as a physical disk). A file that does not exist
// has no frame at all, which the reader treats as absent.
const storageScript = `
[ "$(uname -s 2>/dev/null)" = Linux ] || { echo '@@KK NOTLINUX'; exit 0; }
echo '@@KK LINUX'
f() { echo "@@KK F $1"; cat "$1" 2>/dev/null || echo '@@KK DENIED'; echo '@@KK END'; }
f /proc/self/mountinfo
[ -r /proc/swaps ] && f /proc/swaps
for d in /sys/class/block/*; do
  [ -e "$d" ] || continue
  n=${d##*/}
  for a in dev size removable partition dm/name dm/uuid; do [ -e "$d/$a" ] && f "$d/$a"; done
  for s in "$d"/slaves/*; do [ -e "$s" ] && echo "@@KK S $n ${s##*/}"; done
done
echo '@@KK DONE'
`

var (
	reStorageName = regexp.MustCompile(`^[A-Za-z0-9._:+@-]{1,64}$`)
	reStoragePath = regexp.MustCompile(`^/sys/class/block/([A-Za-z0-9._:+@-]{1,64})/(dev|size|removable|partition|dm/name|dm/uuid)$`)
)

// maxStorageDump bounds what a remote host can make us hold.
const maxStorageDump = 4 << 20

// ReadAgentlessStorage runs the storage script through exec (the scanner's
// unprivileged executor) and returns the report. A non-Linux remote is
// unsupported; a command that produced nothing usable is failed.
func ReadAgentlessStorage(ctx context.Context, exec agentinstall.Executor) hostcrypto.Report {
	out, err := exec.Run(ctx, "sh", "-c", storageScript)
	rep := parseStorageDump(out)
	if rep.Status == hostcrypto.StatusFailed && err == nil && len(out) == 0 {
		rep.Detail = "storage command returned no output"
	}
	rep.CollectedAt = time.Now().UTC().Format(time.RFC3339)
	return rep
}

// parseStorageDump rebuilds the remote tree and runs the shared reader.
func parseStorageDump(out []byte) hostcrypto.Report {
	if len(out) > maxStorageDump {
		out = out[:maxStorageDump]
	}
	files := map[string]string{}
	var denied []string
	linux, notLinux, done := false, false, false

	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var cur string
	var body strings.Builder
	inFile, curDenied := false, false
	for sc.Scan() {
		line := sc.Text()
		if inFile {
			switch line {
			case "@@KK DENIED":
				curDenied = true
			case "@@KK END":
				rel := strings.TrimPrefix(cur, "/")
				if curDenied {
					denied = append(denied, rel)
				} else {
					files[rel] = body.String()
				}
				inFile = false
			default:
				body.WriteString(line)
				body.WriteByte('\n')
			}
			continue
		}
		switch {
		case line == "@@KK LINUX":
			linux = true
		case line == "@@KK NOTLINUX":
			notLinux = true
		case line == "@@KK DONE":
			done = true
		case strings.HasPrefix(line, "@@KK F "):
			p := strings.TrimPrefix(line, "@@KK F ")
			// Only the paths the reader asks for are accepted, so a hostile
			// remote cannot plant anything else in the tree.
			if p == "/proc/self/mountinfo" || p == "/proc/swaps" || reStoragePath.MatchString(p) {
				cur, inFile, curDenied = p, true, false
				body.Reset()
			}
		case strings.HasPrefix(line, "@@KK S "):
			f := strings.Fields(line)
			if len(f) == 4 && reStorageName.MatchString(f[2]) && reStorageName.MatchString(f[3]) {
				files["sys/class/block/"+f[2]+"/slaves/"+f[3]] = ""
			}
		}
	}

	switch {
	case notLinux:
		return hostcrypto.Report{Status: hostcrypto.StatusUnsupported, Detail: "remote host is not Linux"}
	case !linux:
		return hostcrypto.Report{Status: hostcrypto.StatusFailed, Detail: "storage command failed"}
	}
	rep := hostcrypto.ReadLinuxVolumes(hostcrypto.NewMemFS(files, denied))
	if !done && rep.Status == hostcrypto.StatusOK {
		rep.Status, rep.Detail = hostcrypto.StatusPartial, "storage command output was cut short"
	}
	return rep
}

// scanStorage attaches the report; it never adds to Errors, so a host that
// cannot be read for storage keeps its certificate findings unchanged.
func (s *AgentlessSSHScanner) scanStorage(ctx context.Context, res *AgentlessScanResult) {
	exec := s.plain
	if exec == nil {
		exec = s.exec
	}
	rep := ReadAgentlessStorage(ctx, exec)
	res.Storage = &rep
}
