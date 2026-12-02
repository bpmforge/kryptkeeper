// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package btposture reads a Linux host's own Bluetooth bond records and
// adapter security settings (W43, D-352, D-353). It is a leaf package: the
// agent's root half fills a Report, the unprivileged agent sends it in its
// host inventory push, and the hub validates and ingests the same type.
//
// The Report has no field that can hold a key value, a device name or a full
// device address. A device is named only by DeviceRef, a salted HMAC computed
// inside the root half (D-359), so the hub never receives anything it could
// turn back into an address.
package btposture

import (
	"fmt"
	"regexp"
	"time"
)

// Collection status of a Report. Only StatusOK lets the hub retire bonds it
// no longer sees (D-323 pattern): any other status retires nothing.
const (
	StatusOK = "ok"
	// StatusPartial: some adapter or bond file could not be read.
	StatusPartial = "partial"
	// StatusDisabled: the host has not opted in (KRYPTKEEPER_BLUETOOTH_POSTURE).
	StatusDisabled = "disabled"
	// StatusNotPermitted: sudo refused the root half; the sudoers line is missing.
	StatusNotPermitted = "not_permitted"
	// StatusNoAdapter: BlueZ state directory absent or no adapter present.
	StatusNoAdapter = "no_adapter"
	// StatusUnsupported: not Linux.
	StatusUnsupported = "unsupported"
	// StatusFailed: the root half ran but returned nothing usable.
	StatusFailed = "failed"
)

// SC-only mode provenance (design rule 5).
const (
	SCOnlyConfirmed  = "confirmed"  // read from debugfs sc_only_mode
	SCOnlyConfigured = "configured" // from main.conf SecureConnections=only, not confirmed
)

// Technologies, address types and major classes a Bond may carry.
const (
	TechBREDR = "bredr"
	TechLE    = "le"

	AddrPublic = "public"
	AddrStatic = "static"

	ClassComputer   = "computer"
	ClassPhone      = "phone"
	ClassAudio      = "audio"
	ClassPeripheral = "peripheral" // keyboard, mouse, gamepad
	ClassImaging    = "imaging"
	ClassWearable   = "wearable"
	ClassHealth     = "health"
	ClassOther      = "other"
)

// Limits shared by the agent (which caps) and the hub (which refuses).
const (
	MaxAdapters = 16
	MaxBonds    = 1024
)

// Report is one collection run. Pointer fields are nil when unknown: an
// unknown value is never reported as a pass.
type Report struct {
	Status string `json:"status"`
	// Detail is a fixed phrase from this package or the agent, never host data.
	Detail      string    `json:"detail,omitempty"`
	CollectedAt string    `json:"collected_at,omitempty"`
	Adapters    []Adapter `json:"adapters,omitempty"`
	Bonds       []Bond    `json:"bonds,omitempty"`
}

// Adapter is one controller, named by its index (hciN), never its address.
type Adapter struct {
	Index int `json:"index"`
	// HCIVersion is the Core spec version code from Read Controller Information.
	HCIVersion *int `json:"hci_version,omitempty"`
	// mgmt supported/current settings.
	SCSupported  *bool `json:"sc_supported,omitempty"`
	SCEnabled    *bool `json:"sc_enabled,omitempty"`
	SSPEnabled   *bool `json:"ssp_enabled,omitempty"`
	LEEnabled    *bool `json:"le_enabled,omitempty"`
	BREDREnabled *bool `json:"bredr_enabled,omitempty"`
	DebugKeys    *bool `json:"debug_keys,omitempty"`
	// debugfs, present only when debugfs is mounted.
	SCOnly            *bool `json:"sc_only,omitempty"`
	UseDebugKeys      *bool `json:"use_debug_keys,omitempty"`
	MinEncryptKeySize *int  `json:"min_encrypt_key_size,omitempty"`
	MinKeySize        *int  `json:"min_key_size,omitempty"`
	MaxKeySize        *int  `json:"max_key_size,omitempty"`
	// SCOnlySource is SCOnlyConfirmed, SCOnlyConfigured or "" (unknown).
	SCOnlySource string `json:"sc_only_source,omitempty"`
	// ConfiguredSC is main.conf SecureConnections= (off, on, only) or "".
	ConfiguredSC string `json:"configured_sc,omitempty"`
}

// Bond is one bonded device. Every Key=, IRK, CSRK, Rand, EDiv, Name and Alias
// is dropped by the parser; this type has nowhere to put them.
type Bond struct {
	DeviceRef    string   `json:"device_ref"`
	AdapterIndex int      `json:"adapter_index"`
	Technologies []string `json:"technologies,omitempty"`
	AddressType  string   `json:"address_type,omitempty"`
	// VendorPrefix is the first three octets of a public address only.
	VendorPrefix string `json:"vendor_prefix,omitempty"`
	MajorClass   string `json:"major_class,omitempty"`
	// ClassicKeyType is the HCI link key type 0..8; PINLength > 0 is legacy PIN pairing.
	ClassicKeyType *int `json:"classic_key_type,omitempty"`
	PINLength      *int `json:"pin_length,omitempty"`
	// LEKeyType/LEEncSize come from [LongTermKey]; Peripheral* from
	// [PeripheralLongTermKey], else [SlaveLongTermKey]. Key type is the mgmt
	// LTK type 0..4 (design rule 2).
	LEKeyType          *int `json:"le_key_type,omitempty"`
	LEEncSize          *int `json:"le_enc_size,omitempty"`
	PeripheralKeyType  *int `json:"peripheral_key_type,omitempty"`
	PeripheralEncSize  *int `json:"peripheral_enc_size,omitempty"`
	HasIRK             bool `json:"has_irk,omitempty"`
	HasLocalSignature  bool `json:"has_local_signature_key,omitempty"`
	HasRemoteSignature bool `json:"has_remote_signature_key,omitempty"`
	// File-system times, RFC 3339 UTC; approximate by nature (design rule 7).
	FirstBondedAt string `json:"first_bonded_at,omitempty"`
	LastChangedAt string `json:"last_changed_at,omitempty"`
}

var (
	reDeviceRef    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	reVendorPrefix = regexp.MustCompile(`^[0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2}$`)
)

func oneOf(v string, allowed ...string) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

func inRange(p *int, lo, hi int) bool { return p == nil || (*p >= lo && *p <= hi) }

func validTime(s string) bool {
	if s == "" {
		return true
	}
	_, err := time.Parse(time.RFC3339, s)
	return err == nil
}

// Validate is the hub's gate and the agent's self-check: every string is an
// enum, a fixed format or a time, so nothing free-form crosses the wire.
func (r Report) Validate() error {
	if !oneOf(r.Status, StatusOK, StatusPartial, StatusDisabled, StatusNotPermitted, StatusNoAdapter, StatusUnsupported, StatusFailed) {
		return fmt.Errorf("unknown status %q", r.Status)
	}
	if len(r.Detail) > 200 {
		return fmt.Errorf("detail is longer than 200 bytes")
	}
	if !validTime(r.CollectedAt) {
		return fmt.Errorf("collected_at is not RFC 3339")
	}
	if len(r.Adapters) > MaxAdapters || len(r.Bonds) > MaxBonds {
		return fmt.Errorf("too many adapters or bonds")
	}
	for i, a := range r.Adapters {
		if a.Index < 0 || a.Index > 255 {
			return fmt.Errorf("adapter %d: index out of range", i)
		}
		if !oneOf(a.SCOnlySource, "", SCOnlyConfirmed, SCOnlyConfigured) || !oneOf(a.ConfiguredSC, "", "off", "on", "only") {
			return fmt.Errorf("adapter %d: unknown SC value", i)
		}
		if !inRange(a.HCIVersion, 0, 255) || !inRange(a.MinEncryptKeySize, 0, 16) || !inRange(a.MinKeySize, 0, 16) || !inRange(a.MaxKeySize, 0, 16) {
			return fmt.Errorf("adapter %d: value out of range", i)
		}
	}
	seen := map[string]bool{}
	for i, b := range r.Bonds {
		if !reDeviceRef.MatchString(b.DeviceRef) {
			return fmt.Errorf("bond %d: device_ref is not 32 hex characters", i)
		}
		if seen[b.DeviceRef] {
			return fmt.Errorf("bond %d: duplicate device_ref", i)
		}
		seen[b.DeviceRef] = true
		if b.AdapterIndex < 0 || b.AdapterIndex > 255 {
			return fmt.Errorf("bond %d: adapter index out of range", i)
		}
		if len(b.Technologies) > 2 {
			return fmt.Errorf("bond %d: too many technologies", i)
		}
		for _, t := range b.Technologies {
			if !oneOf(t, TechBREDR, TechLE) {
				return fmt.Errorf("bond %d: unknown technology", i)
			}
		}
		if !oneOf(b.AddressType, "", AddrPublic, AddrStatic) {
			return fmt.Errorf("bond %d: unknown address type", i)
		}
		if b.VendorPrefix != "" && (b.AddressType != AddrPublic || !reVendorPrefix.MatchString(b.VendorPrefix)) {
			return fmt.Errorf("bond %d: vendor prefix only for a public address, as AA:BB:CC", i)
		}
		if !oneOf(b.MajorClass, "", ClassComputer, ClassPhone, ClassAudio, ClassPeripheral, ClassImaging, ClassWearable, ClassHealth, ClassOther) {
			return fmt.Errorf("bond %d: unknown major class", i)
		}
		if !inRange(b.ClassicKeyType, 0, 8) || !inRange(b.PINLength, 0, 16) ||
			!inRange(b.LEKeyType, 0, 4) || !inRange(b.PeripheralKeyType, 0, 4) ||
			!inRange(b.LEEncSize, 1, 16) || !inRange(b.PeripheralEncSize, 1, 16) {
			return fmt.Errorf("bond %d: value out of range", i)
		}
		if !validTime(b.FirstBondedAt) || !validTime(b.LastChangedAt) {
			return fmt.Errorf("bond %d: time is not RFC 3339", i)
		}
	}
	return nil
}
