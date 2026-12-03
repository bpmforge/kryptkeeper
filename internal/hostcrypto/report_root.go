// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"fmt"
	"regexp"
)

// MaxRootLayers bounds what the unprivileged agent will accept from the root
// half: one layer per LUKS device, and a host has far fewer than volumes.
const MaxRootLayers = MaxVolumes

// reRootDevice is the only shape of device name the root half builds a /dev
// path from. The leading alphanumeric keeps "." and ".." out.
var reRootDevice = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidRootDevice reports whether name may be joined onto /dev.
func ValidRootDevice(name string) bool { return reRootDevice.MatchString(name) }

// RootReport is what `kryptkeeper-agent --storage-headers` prints (D-363). It
// is a separate type from Report so the privileged half cannot be made to
// emit volumes or paths: it holds only what needs root. The database
// configs (W44-07) and the Kubernetes encryption config (W44-08) ride along.
type RootReport struct {
	// Status is ok, partial (some device unreadable) or failed.
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
	// Layers are LUKS headers keyed by Layer.Device, the lower device the
	// header was read from.
	Layers []Layer `json:"layers,omitempty"`
	// DBConfigs are the fixed database option files, parsed through the
	// per-technology allowlists (W44-07). The root half takes no input, so
	// every Path is one of its own fixed locations.
	DBConfigs []DBConfigFile `json:"db_configs,omitempty"`
	// Kubernetes is the control plane's encryption config (W44-08); nil when
	// the host runs no API server the root half found.
	Kubernetes *K8sEncryption `json:"kubernetes,omitempty"`
}

// Validate is the unprivileged side's gate on the root half's output.
func (r RootReport) Validate() error {
	if !oneOf(r.Status, StatusOK, StatusPartial, StatusFailed) {
		return fmt.Errorf("unknown root status %q", r.Status)
	}
	if len(r.Detail) > 200 {
		return fmt.Errorf("detail is longer than 200 bytes")
	}
	if len(r.Layers) > MaxRootLayers {
		return fmt.Errorf("too many root layers")
	}
	if len(r.DBConfigs) > MaxDBConfigFiles {
		return fmt.Errorf("too many database config files")
	}
	for i, f := range r.DBConfigs {
		if err := f.validate(); err != nil {
			return fmt.Errorf("db config %d: %w", i, err)
		}
	}
	if r.Kubernetes != nil {
		if err := r.Kubernetes.validate(); err != nil {
			return fmt.Errorf("kubernetes: %w", err)
		}
	}
	for i, l := range r.Layers {
		if l.Format != LayerLUKS1 && l.Format != LayerLUKS2 {
			return fmt.Errorf("root layer %d: format %q is not luks", i, l.Format)
		}
		if !ValidRootDevice(l.Device) {
			return fmt.Errorf("root layer %d: bad device name", i)
		}
		if err := validLayer(l); err != nil {
			return fmt.Errorf("root layer %d: %w", i, err)
		}
	}
	return nil
}

// MergeRoot copies the header facts of root into the matching unprivileged
// layers of rep and sets rep.HeadersStatus. A match is the same Device and a
// luks1/luks2 format. The unprivileged UUID is kept when the root one is
// empty; otherwise the root one wins. A LUKS layer with no header leaves the
// result partial, because its strength is unknown.
func MergeRoot(rep *Report, root RootReport) {
	if root.Status == StatusFailed {
		rep.HeadersStatus = StatusFailed
		return
	}
	byDev := map[string]Layer{}
	for _, l := range root.Layers {
		byDev[l.Device] = l
	}
	missing := false
	apply := func(layers []Layer) {
		for i := range layers {
			l := &layers[i]
			if l.Format != LayerLUKS1 && l.Format != LayerLUKS2 {
				continue
			}
			h, ok := byDev[l.Device]
			if !ok || l.Device == "" {
				missing = true
				continue
			}
			if h.UUID == "" {
				h.UUID = l.UUID
			}
			h.Device = l.Device
			*l = h
		}
	}
	for i := range rep.Volumes {
		apply(rep.Volumes[i].Layers)
	}
	for i := range rep.Swaps {
		apply(rep.Swaps[i].Layers)
	}
	rep.Kubernetes = root.Kubernetes
	rep.HeadersStatus = StatusOK
	if root.Status == StatusPartial || missing {
		rep.HeadersStatus = StatusPartial
	}
}
