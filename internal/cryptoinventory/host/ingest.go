// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package host feeds the crypto inventory from what an agent reports about its
// own host. Today that is the Bluetooth adapters and bonds of W43 (D-352): the
// agent's host is a source of provider "host" with no credential and no
// schedule, each adapter and bond is a radio_link asset, and a bond is linked
// to its adapter.
package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"kryptkeeper/internal/btposture"
	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
	"kryptkeeper/internal/hostcrypto"
)

// Agent names the reporting agent and the tenant it belongs to. Tenant is the
// stored stamp ("" for the default tenant), as the other inventory writers use.
type Agent struct {
	ID, Name, Tenant string
}

// Ingester writes a host report into the crypto inventory.
type Ingester struct {
	Store *cryptoinventory.Store
	// Applied runs after a report was stored, as the runner's hook does for a
	// cloud refresh, so finding identities follow.
	Applied func(ctx context.Context, src cryptoinventory.Source)
}

// Ingestible reports whether a status registers a source and is stored at all:
// a host that has not opted in, or cannot, says nothing about itself.
func Ingestible(status string) bool {
	return status != btposture.StatusDisabled && status != btposture.StatusUnsupported
}

func adapterNativeID(index int) string { return fmt.Sprintf("hci%d", index) }

// attributes turns a report struct into inventory attributes with the field
// names the wire uses, so a nil (unknown) field is simply absent. The device
// reference is the native id already.
func attributes(v any, drop ...string) (cryptoinventory.Attributes, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	out := cryptoinventory.Attributes{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	for _, k := range drop {
		delete(out, k)
	}
	return out, nil
}

// ToResult maps a validated report to assets and links. retire is true only
// for a complete collection (D-323): any other status gets a partial Result,
// which the store upserts and never uses to retire anything.
func ToResult(r btposture.Report, profile cryptopolicy.Profile, now time.Time) (res cryptoinventory.Result, retire bool, err error) {
	adapters := map[int]bool{}
	for _, a := range r.Adapters {
		attrs, err := attributes(a)
		if err != nil {
			return res, false, err
		}
		id := adapterNativeID(a.Index)
		adapters[a.Index] = true
		res.Assets = append(res.Assets, cryptoinventory.Asset{
			Kind: cryptoinventory.KindRadioLink, Subtype: cryptoinventory.SubtypeBTAdapter, NativeID: id, Name: id,
			PQCReadiness: cryptopolicy.Unknown, Attributes: attrs,
		})
	}
	for _, b := range r.Bonds {
		attrs, err := attributes(b, "device_ref")
		if err != nil {
			return res, false, err
		}
		classic, le := b.ClassicKeyType, b.LEKeyType
		if le == nil {
			le = b.PeripheralKeyType
		}
		alg, bits := cryptopolicy.BluetoothKeyAgreement(classic, le)
		readiness := cryptopolicy.Unknown
		if j := profile.Evaluate(alg, cryptopolicy.Parameters{}, now); j.Quantum != "" {
			readiness = j.Quantum
		}
		name := b.DeviceRef
		if len(name) > 8 {
			name = name[:8]
		}
		res.Assets = append(res.Assets, cryptoinventory.Asset{
			Kind: cryptoinventory.KindRadioLink, Subtype: cryptoinventory.SubtypeBTBond, NativeID: b.DeviceRef, Name: name,
			Algorithm: alg, StrengthBits: bits, Usage: "KEY_AGREEMENT", State: "bonded",
			PQCReadiness: readiness, Attributes: attrs,
		})
		// A link to an adapter the report did not list would fail the whole refresh.
		if adapters[b.AdapterIndex] {
			res.Links = append(res.Links, cryptoinventory.Link{
				From:     cryptoinventory.Endpoint{Kind: cryptoinventory.KindRadioLink, NativeID: b.DeviceRef},
				Relation: cryptoinventory.RelPairedWith,
				To:       cryptoinventory.Endpoint{Kind: cryptoinventory.KindRadioLink, NativeID: adapterNativeID(b.AdapterIndex)},
			})
		}
	}
	retire = r.Status == btposture.StatusOK
	if !retire {
		res.ServiceErrors = []cryptoinventory.ServiceError{{Service: "bluetooth", Class: r.Status}}
	}
	return res, retire, nil
}

func sourceName(a Agent) string {
	name := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(a.Name))
	if name == "" {
		name = a.ID
	}
	if len(name) > 100 {
		name = name[:100]
	}
	return name
}

// sourceFor finds the agent's host source, or creates it on the first report.
func (i Ingester) sourceFor(ctx context.Context, a Agent, at time.Time) (cryptoinventory.Source, error) {
	find := func() (cryptoinventory.Source, bool, error) {
		all, err := i.Store.ListSources(ctx, cryptoinventory.Scope{Tenant: a.Tenant})
		if err != nil {
			return cryptoinventory.Source{}, false, err
		}
		for _, s := range all {
			if s.Provider == cryptoinventory.ProviderHost && s.Scope.AgentID == a.ID {
				return s, true, nil
			}
		}
		return cryptoinventory.Source{}, false, nil
	}
	if s, ok, err := find(); err != nil || ok {
		return s, err
	}
	src := cryptoinventory.Source{
		Tenant: a.Tenant, Provider: cryptoinventory.ProviderHost, Name: sourceName(a),
		Scope: cryptoinventory.SourceScope{AgentID: a.ID},
	}
	s, err := i.Store.CreateSource(ctx, src, at)
	if errors.Is(err, cryptoinventory.ErrSourceExists) {
		// Another source already has the agent's name: keep both, tell them apart.
		src.Name = sourceName(a) + " (" + a.ID + ")"
		s, err = i.Store.CreateSource(ctx, src, at)
	}
	if err != nil {
		// Two first reports can race; the loser finds the winner's row.
		if s, ok, ferr := find(); ferr == nil && ok {
			return s, nil
		}
		return cryptoinventory.Source{}, err
	}
	return s, nil
}

// Ingest stores one validated Bluetooth report. It returns the zero Stats and
// no source for a status that is not ingestible.
func (i Ingester) Ingest(ctx context.Context, a Agent, r btposture.Report, now time.Time) (cryptoinventory.Source, cryptoinventory.Stats, error) {
	if !Ingestible(r.Status) {
		return cryptoinventory.Source{}, cryptoinventory.Stats{}, nil
	}
	profile, err := i.profile(ctx, a)
	if err != nil {
		return cryptoinventory.Source{}, cryptoinventory.Stats{}, err
	}
	res, _, err := ToResult(r, profile, now)
	if err != nil {
		return cryptoinventory.Source{}, cryptoinventory.Stats{}, err
	}
	return i.apply(ctx, a, res, r.Status, BluetoothSubtypes, now)
}

// IngestStorage stores one validated storage report (W44-09). It shares the
// agent's host source with the Bluetooth block, so its retirement is scoped to
// StorageSubtypes.
func (i Ingester) IngestStorage(ctx context.Context, a Agent, r hostcrypto.Report, now time.Time) (cryptoinventory.Source, cryptoinventory.Stats, error) {
	if err := r.Validate(); err != nil {
		return cryptoinventory.Source{}, cryptoinventory.Stats{}, fmt.Errorf("storage report refused: %w", err)
	}
	if !StorageIngestible(r.Status) {
		return cryptoinventory.Source{}, cryptoinventory.Stats{}, nil
	}
	profile, err := i.profile(ctx, a)
	if err != nil {
		return cryptoinventory.Source{}, cryptoinventory.Stats{}, err
	}
	res, err := StorageToResult(r, profile, now)
	if err != nil {
		return cryptoinventory.Source{}, cryptoinventory.Stats{}, err
	}
	return i.apply(ctx, a, res, r.Status, StorageSubtypes, now)
}

func (i Ingester) profile(ctx context.Context, a Agent) (cryptopolicy.Profile, error) {
	settings, err := i.Store.Policy(ctx, a.Tenant)
	if err != nil {
		return cryptopolicy.Profile{}, err
	}
	profile, ok := cryptopolicy.ProfileByName(settings.Profile)
	if !ok {
		profile = cryptopolicy.Default()
	}
	return profile, nil
}

// apply stores a Result under the agent's host source and records the run. The
// status strings of both blocks share the values "ok" and "partial".
func (i Ingester) apply(ctx context.Context, a Agent, res cryptoinventory.Result, rstatus string, scope []string, now time.Time) (cryptoinventory.Source, cryptoinventory.Stats, error) {
	src, err := i.sourceFor(ctx, a, now)
	if err != nil {
		return cryptoinventory.Source{}, cryptoinventory.Stats{}, err
	}
	stats, err := i.Store.Apply(ctx, cryptoinventory.Refresh{Tenant: a.Tenant, SourceID: src.ID, Result: res, At: now, Subtypes: scope})
	status, class := cryptoinventory.StatusOK, ""
	switch {
	case err != nil:
		status, class = cryptoinventory.StatusFailed, cryptoinventory.ClassInternal
	case rstatus == btposture.StatusPartial:
		status, class = cryptoinventory.StatusPartial, rstatus
	case rstatus != btposture.StatusOK:
		status, class = cryptoinventory.StatusFailed, rstatus
	}
	recordErr := i.Store.RecordRun(ctx, src.ID, status, class, "", now)
	if err == nil && i.Applied != nil && status != cryptoinventory.StatusFailed {
		i.Applied(ctx, src)
	}
	return src, stats, errors.Join(err, recordErr)
}
