// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package vault

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// Every response is decoded into the structs below and nothing else. A field
// that is not named here (custom_metadata, public_key, audit device options,
// who wrote a version) never leaves the decoder, so no later change can leak
// it by accident.

type sealStatus struct {
	Type        string `json:"type"`
	Initialized bool   `json:"initialized"`
	Sealed      bool   `json:"sealed"`
	Threshold   int    `json:"t"`
	Shares      int    `json:"n"`
	Version     string `json:"version"`
	StorageType string `json:"storage_type"`
	ClusterID   string `json:"cluster_id"`
	ClusterName string `json:"cluster_name"`
}

type keyStatus struct {
	Term        int    `json:"term"`
	InstallTime string `json:"install_time"`
}

type rotateConfig struct {
	Enabled       bool         `json:"enabled"`
	Interval      flexDuration `json:"interval"`
	MaxOperations int64        `json:"max_operations"`
}

// dataEnvelope is the usual {"data": {...}} wrapper.
type dataEnvelope[T any] struct {
	Data T `json:"data"`
}

// mapEnvelope reads sys/audit and sys/mounts, which answer with the entries
// both at the top level (older servers) and under "data".
type mapEnvelope struct {
	Data map[string]json.RawMessage
	Top  map[string]json.RawMessage
}

func (m *mapEnvelope) UnmarshalJSON(b []byte) error {
	if err := json.Unmarshal(b, &m.Top); err != nil {
		return err
	}
	if d, ok := m.Top["data"]; ok {
		if err := json.Unmarshal(d, &m.Data); err != nil {
			m.Data = nil // not an object: fall back to the top-level entries
		}
	}
	return nil
}

// entries returns the device or mount map, preferring "data".
func (m mapEnvelope) entries() map[string]json.RawMessage {
	if len(m.Data) > 0 {
		return m.Data
	}
	return m.Top
}

type auditDevice struct {
	Type string `json:"type"`
}

type mountInfo struct {
	Type     string `json:"type"`
	SealWrap bool   `json:"seal_wrap"`
	Options  struct {
		Version string `json:"version"`
	} `json:"options"`
}

type listKeys struct {
	Keys []string `json:"keys"`
}

type kvMetadata struct {
	CreatedTime        string `json:"created_time"`
	UpdatedTime        string `json:"updated_time"`
	CurrentVersion     int    `json:"current_version"`
	MaxVersions        int    `json:"max_versions"`
	DeleteVersionAfter string `json:"delete_version_after"`
	Versions           map[string]struct {
		DeletionTime string `json:"deletion_time"`
		Destroyed    bool   `json:"destroyed"`
	} `json:"versions"`
}

type transitKey struct {
	Type                 string                 `json:"type"`
	LatestVersion        int                    `json:"latest_version"`
	MinDecryptionVersion int                    `json:"min_decryption_version"`
	MinEncryptionVersion int                    `json:"min_encryption_version"`
	AutoRotatePeriod     flexDuration           `json:"auto_rotate_period"`
	Exportable           bool                   `json:"exportable"`
	AllowPlaintextBackup bool                   `json:"allow_plaintext_backup"`
	DeletionAllowed      bool                   `json:"deletion_allowed"`
	Keys                 map[string]versionTime `json:"keys"`
}

// flexDuration reads a duration Vault writes either as seconds or as a Go
// duration string; anything else is zero (not set).
type flexDuration struct{ D time.Duration }

func (f *flexDuration) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if n, err := strconv.ParseFloat(s, 64); err == nil {
		f.D = time.Duration(n * float64(time.Second))
		return nil
	}
	if d, err := time.ParseDuration(s); err == nil {
		f.D = d
	}
	return nil
}

// versionTime is when one key version was created. Symmetric keys give Unix
// seconds; asymmetric ones give an object whose public_key is not decoded.
type versionTime struct{ T time.Time }

func (v *versionTime) UnmarshalJSON(b []byte) error {
	var secs float64
	if json.Unmarshal(b, &secs) == nil {
		v.T = time.Unix(int64(secs), 0).UTC()
		return nil
	}
	var obj struct {
		CreationTime string `json:"creation_time"`
	}
	if json.Unmarshal(b, &obj) == nil {
		if t, err := time.Parse(time.RFC3339, obj.CreationTime); err == nil {
			v.T = t.UTC()
		}
	}
	return nil
}
