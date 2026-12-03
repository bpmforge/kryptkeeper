// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"sort"
	"strings"
	"time"

	"kryptkeeper/internal/cryptoinventory"
)

// W44-15: host encryption in the executive summary and the evidence pack.

// HostEncryptionSummary is the executive summary's host encryption block. The
// three headline counts come from open findings, so an accepted risk is not
// counted; the totals say how much was looked at.
type HostEncryptionSummary struct {
	HostsWithUnencryptedVolumes int `json:"hosts_with_unencrypted_volumes"`
	HostsReportingStorage       int `json:"hosts_reporting_storage"`
	DatabasesNoEncryptionAtRest int `json:"databases_no_encryption_at_rest"`
	Databases                   int `json:"databases"`
	KubernetesPlainSecrets      int `json:"kubernetes_clusters_plain_secrets"`
	KubernetesClusters          int `json:"kubernetes_clusters"`
}

// HostVolumeRow is one volume in the evidence listing.
type HostVolumeRow struct {
	Host        string   `json:"host"`
	Mount       string   `json:"mount"`
	Role        string   `json:"role,omitempty"`
	Encryption  string   `json:"encryption"`
	LayerFormat string   `json:"layer_format,omitempty"`
	Cipher      string   `json:"cipher,omitempty"`
	Findings    []string `json:"findings"`
}

// HostResourceRow is one database or Kubernetes cluster in the evidence listing.
type HostResourceRow struct {
	Host       string   `json:"host"`
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Encryption string   `json:"encryption"`
	Findings   []string `json:"findings"`
}

// HostEncryptionEvidence is the evidence pack's block: the summary and a row
// for every volume, database and cluster. Rows carry inventory fields only,
// never key material or setting values.
type HostEncryptionEvidence struct {
	HostEncryptionSummary
	VolumeRows   []HostVolumeRow   `json:"volume_rows"`
	DatabaseRows []HostResourceRow `json:"database_rows"`
	ClusterRows  []HostResourceRow `json:"cluster_rows"`
}

// buildHostEncryption returns nil when the scope holds no host encryption
// asset, so a report leaves the section out. Totals reuse buildCryptoSummary
// (the crypto summary's own counting) so the reports and the console agree.
func buildHostEncryption(assets []cryptoinventory.Asset, found []CryptoFinding, sources []cryptoinventory.Source, now time.Time) *HostEncryptionEvidence {
	byID := make(map[string]cryptoinventory.Asset, len(assets))
	for _, a := range assets {
		byID[a.ID] = a
	}
	names := make(map[string]string, len(sources))
	for _, s := range sources {
		names[s.ID] = s.Name
	}
	host := func(a cryptoinventory.Asset) string {
		if n := names[a.SourceID]; n != "" {
			return n
		}
		return a.SourceID
	}

	codes := map[string][]string{}
	badHosts, badDBs, badClusters := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, f := range found {
		if f.Suppressed || !hostEncryptionCodes[f.Code] {
			continue
		}
		a, ok := byID[f.AssetID]
		if !ok {
			continue
		}
		codes[a.ID] = append(codes[a.ID], f.Code)
		switch f.Code {
		case cryptoinventory.FindingDiskUnencrypted:
			badHosts[a.SourceID] = true
		case cryptoinventory.FindingDBUnencrypted:
			badDBs[a.ID] = true
		case cryptoinventory.FindingK8sSecretsNotEncrypted:
			badClusters[a.ID] = true
		}
	}

	out := &HostEncryptionEvidence{VolumeRows: []HostVolumeRow{}, DatabaseRows: []HostResourceRow{}, ClusterRows: []HostResourceRow{}}
	reporting := map[string]bool{}
	hasAny := false
	for _, a := range assets {
		if a.Kind != cryptoinventory.KindResource {
			continue
		}
		fs := append([]string{}, codes[a.ID]...)
		sort.Strings(fs)
		switch {
		case a.Subtype == cryptoinventory.SubtypeHostVolume:
			hasAny = true
			reporting[a.SourceID] = true
			mount, _ := a.Attributes["mount"].(string)
			if mount == "" {
				mount = a.Name
			}
			role, _ := a.Attributes["role"].(string)
			format, _ := a.Attributes["layer_format"].(string)
			cipher, _ := a.Attributes["cipher"].(string)
			out.VolumeRows = append(out.VolumeRows, HostVolumeRow{Host: host(a), Mount: mount, Role: role, Encryption: orUnknown(a.Encryption), LayerFormat: format, Cipher: cipher, Findings: fs})
		case a.Subtype == cryptoinventory.SubtypeHostSwap:
			hasAny = true
		case strings.HasPrefix(a.Subtype, "db-"):
			hasAny = true
			out.DatabaseRows = append(out.DatabaseRows, HostResourceRow{Host: host(a), Name: a.Name, Type: strings.TrimPrefix(a.Subtype, "db-"), Encryption: orUnknown(a.Encryption), Findings: fs})
		case a.Subtype == cryptoinventory.SubtypeK8sClusterAsset:
			hasAny = true
			out.ClusterRows = append(out.ClusterRows, HostResourceRow{Host: host(a), Name: a.Name, Type: "kubernetes", Encryption: orUnknown(a.Encryption), Findings: fs})
		}
	}
	if !hasAny {
		return nil
	}
	sort.Slice(out.VolumeRows, func(i, j int) bool {
		if out.VolumeRows[i].Host != out.VolumeRows[j].Host {
			return out.VolumeRows[i].Host < out.VolumeRows[j].Host
		}
		return out.VolumeRows[i].Mount < out.VolumeRows[j].Mount
	})
	for _, rows := range [][]HostResourceRow{out.DatabaseRows, out.ClusterRows} {
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].Host != rows[j].Host {
				return rows[i].Host < rows[j].Host
			}
			return rows[i].Name < rows[j].Name
		})
	}
	sum := buildCryptoSummary(assets, found, sources, now).HostEncryption
	out.HostEncryptionSummary = HostEncryptionSummary{
		HostsWithUnencryptedVolumes: len(badHosts), HostsReportingStorage: len(reporting),
		DatabasesNoEncryptionAtRest: len(badDBs), Databases: sum.Databases.Total,
		KubernetesPlainSecrets: len(badClusters), KubernetesClusters: sum.Kubernetes.Clusters,
	}
	return out
}

// hostEncryptionIfWired reads the scope's assets and builds the block. Like
// the other crypto report blocks, a read failure or no inventory leaves it out.
func hostEncryptionIfWired(ctx context.Context, scope cryptoinventory.Scope, now time.Time) *HostEncryptionEvidence {
	svc := keyInventoryCrypto
	if svc == nil {
		return nil
	}
	assets, err := svc.Store.List(ctx, cryptoinventory.Filter{Scope: scope})
	if err != nil {
		return nil
	}
	found, err := svc.Findings(ctx, scope, now)
	if err != nil {
		return nil
	}
	sources, err := svc.Store.ListSources(ctx, scope)
	if err != nil {
		return nil
	}
	return buildHostEncryption(assets, found, sources, now)
}

// hostEncryptionSummaryIfWired is the executive summary's view of the block.
func hostEncryptionSummaryIfWired(ctx context.Context, scope cryptoinventory.Scope, now time.Time) *HostEncryptionSummary {
	ev := hostEncryptionIfWired(ctx, scope, now)
	if ev == nil {
		return nil
	}
	s := ev.HostEncryptionSummary
	return &s
}
