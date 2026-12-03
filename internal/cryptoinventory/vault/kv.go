// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package vault

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	inv "kryptkeeper/internal/cryptoinventory"
)

const maxDepth = 16

// kvWalk is the state of one KV read: what failed, and why it stopped.
type kvWalk struct {
	folders int
	skipped int
	failed  int
	first   error
	capped  bool
}

func (w *kvWalk) note(err error) {
	w.failed++
	if w.first == nil {
		w.first = err
	}
}

// kv lists every KV v2 secret under the mounts and path prefixes and reads
// its metadata. Reaching the cap ends the read: the run is partial, so the
// secrets that were not reached are not retired.
func (r *run) kv(ctx context.Context, mounts []string) error {
	prefixes := []string{""}
	if len(r.scope.PathPrefixes) > 0 {
		prefixes = nil
		for _, p := range r.scope.PathPrefixes {
			prefixes = append(prefixes, strings.Trim(p, "/")+"/")
		}
	}
	w := &kvWalk{}
	for _, m := range mounts {
		for _, p := range prefixes {
			r.walk(ctx, w, m, p, 0)
			if w.capped {
				break
			}
		}
		if w.capped {
			break
		}
	}
	if w.skipped > 0 {
		r.failClass("kv", inv.ClassNotSupported, fmt.Sprintf("%d secret paths use characters the collector does not forward and were not read", w.skipped))
	}
	if w.capped {
		r.failClass("kv", inv.ClassNotSupported, fmt.Sprintf("the %d-secret cap was reached; the rest were not read", r.max))
	}
	if w.first != nil {
		return fmt.Errorf("%w (%d reads failed)", w.first, w.failed)
	}
	return nil
}

func (r *run) walk(ctx context.Context, w *kvWalk, mount, dir string, depth int) {
	if depth > maxDepth || w.folders >= maxFolders {
		w.capped = true
		return
	}
	w.folders++
	var lk dataEnvelope[listKeys]
	if err := r.a.do(ctx, methodList, mount+"/metadata/"+dir, nil, &lk); err != nil {
		// Vault answers a list of nothing with 404.
		if status(err) != 404 {
			w.note(err)
		}
		return
	}
	for _, name := range lk.Data.Keys {
		if w.capped || ctx.Err() != nil {
			return
		}
		path := dir + name
		if !okSegments(strings.TrimSuffix(path, "/")) {
			w.skipped++
			continue
		}
		if strings.HasSuffix(name, "/") {
			r.walk(ctx, w, mount, path, depth+1)
			continue
		}
		if r.secrets >= r.max {
			w.capped = true
			return
		}
		r.secrets++
		r.secret(ctx, w, mount, path)
	}
}

func parseTime(s string) (string, bool) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return "", false
	}
	return t.UTC().Format(time.RFC3339), true
}

func (r *run) secret(ctx context.Context, w *kvWalk, mount, path string) {
	var md dataEnvelope[kvMetadata]
	if err := r.a.do(ctx, methodGet, mount+"/metadata/"+path, nil, &md); err != nil {
		// Left out so its stored facts survive; the run is partial.
		w.note(err)
		return
	}
	m := md.Data
	attrs := inv.Attributes{
		"mount": mount, "current_version": m.CurrentVersion, "max_versions": m.MaxVersions,
		"version_count": len(m.Versions),
	}
	if s := truncate(m.DeleteVersionAfter, 64); s != "" {
		attrs["delete_version_after"] = s
	}
	if s, ok := parseTime(m.CreatedTime); ok {
		attrs["created_at"] = s
	}
	if s, ok := parseTime(m.UpdatedTime); ok {
		attrs["last_changed_at"] = s
	}
	state := "active"
	if cur, ok := m.Versions[strconv.Itoa(m.CurrentVersion)]; ok {
		if cur.Destroyed {
			state = "destroyed"
		} else if t, err := time.Parse(time.RFC3339, cur.DeletionTime); err == nil && !t.After(r.c.now()) {
			state = "deleted"
		}
	}
	native := mount + "/" + path
	r.add(inv.Asset{
		Kind: inv.KindSecret, NativeID: native, Name: path, Subtype: SubtypeKV, State: state,
		Custody: inv.CustodyCustomerManaged, Attributes: attrs,
	})
	r.result.Links = append(r.result.Links, inv.Link{
		From: inv.Endpoint{Kind: inv.KindResource, NativeID: r.server}, Relation: inv.RelProtects,
		To: inv.Endpoint{Kind: inv.KindSecret, NativeID: native},
	})
}
