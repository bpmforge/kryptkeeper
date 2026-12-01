// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"kryptkeeper/internal/blastradius"
	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
)

// W41-10: the stored crypto inventory in the CBOM, the executive summary, the
// evidence pack, the posture trend and the blast radius.

// CryptoEstateCounts is the key and data-encryption block the reports share.
type CryptoEstateCounts struct {
	Keys                  int            `json:"keys"`
	KeysByCustody         map[string]int `json:"keys_by_custody"`
	Resources             int            `json:"resources"`
	ResourcesByEncryption map[string]int `json:"resources_by_encryption"`
	Unencrypted           int            `json:"unencrypted"`
	Secrets               int            `json:"secrets"`
	OpenCritical          int            `json:"open_critical"`
	OpenHigh              int            `json:"open_high"`
	OpenFindings          int            `json:"open_findings"`
	Sources               int            `json:"sources"`
	SourcesFailing        int            `json:"sources_failing"`
}

// EstateCounts returns the counts in scope, or nil when nothing is inventoried
// and no source is connected, so a report can leave the block out.
func (s *CryptoInventoryService) EstateCounts(ctx context.Context, scope cryptoinventory.Scope, now time.Time) (*CryptoEstateCounts, error) {
	assets, err := s.Store.List(ctx, cryptoinventory.Filter{Scope: scope})
	if err != nil {
		return nil, err
	}
	found, err := s.Findings(ctx, scope, now)
	if err != nil {
		return nil, err
	}
	sources, err := s.Store.ListSources(ctx, scope)
	if err != nil {
		return nil, err
	}
	sum := buildCryptoSummary(assets, found, sources, now)
	if sum.Keys.Total == 0 && sum.Resources.Total == 0 && sum.Secrets.Total == 0 && len(sources) == 0 {
		return nil, nil
	}
	return &CryptoEstateCounts{
		Keys: sum.Keys.Total - sum.Keys.NotVisible, KeysByCustody: sum.Keys.ByCustody,
		Resources: sum.Resources.Total, ResourcesByEncryption: sum.Resources.ByEncryption,
		Unencrypted: sum.Resources.ByEncryption[cryptoinventory.EncryptionNone], Secrets: sum.Secrets.Total,
		OpenCritical: sum.Findings.BySeverity[cryptoinventory.SeverityCritical], OpenHigh: sum.Findings.BySeverity[cryptoinventory.SeverityHigh],
		OpenFindings: sum.Findings.Open, Sources: sum.Sources.Total, SourcesFailing: sum.Sources.Failed,
	}, nil
}

// estateCountsIfWired is EstateCounts for a report that may run without the
// crypto inventory: a failure leaves the block out and is not fatal.
func estateCountsIfWired(ctx context.Context, scope cryptoinventory.Scope, now time.Time) *CryptoEstateCounts {
	svc := keyInventoryCrypto
	if svc == nil {
		return nil
	}
	counts, err := svc.EstateCounts(ctx, scope, now)
	if err != nil {
		return nil
	}
	return counts
}

// cryptoAcceptedRisks lists the active exceptions on crypto assets that are in
// scope, in the evidence pack's accepted-risk shape.
func cryptoAcceptedRisks(ctx context.Context, svc *CryptoInventoryService, store FindingExceptionStore, scope cryptoinventory.Scope, now time.Time) []AcceptedRisk {
	if svc == nil || store == nil {
		return nil
	}
	active, err := store.ListActive(ctx, now)
	if err != nil {
		return nil
	}
	var out []AcceptedRisk
	for _, e := range active {
		if e.TargetType != FindingExceptionTargetCryptoAsset {
			continue
		}
		asset, err := svc.Store.Get(ctx, scope, e.TargetID)
		if err != nil {
			continue // not in the caller's scope, or gone
		}
		out = append(out, AcceptedRisk{
			ID: e.ID, TargetType: e.TargetType, TargetID: e.TargetID, FindingCode: e.FindingCode,
			JustificationCode: e.JustificationCode, JustificationNote: e.JustificationNote, TargetLabel: asset.Name,
			CreatedBy: e.CreatedBy, CreatedAt: e.CreatedAt, ExpiresAt: e.ExpiresAt,
		})
	}
	return out
}

func sortAcceptedRisks(risks []AcceptedRisk) {
	sort.Slice(risks, func(i, j int) bool {
		if risks[i].ExpiresAt != risks[j].ExpiresAt {
			return risks[i].ExpiresAt < risks[j].ExpiresAt
		}
		return risks[i].ID < risks[j].ID
	})
}

// ---- CBOM ----

func cbomKeySize(algorithm string) int {
	a := strings.ToUpper(algorithm)
	if a == "SYMMETRIC_DEFAULT" || a == "GOOGLE_SYMMETRIC_ENCRYPTION" {
		return 256
	}
	for _, part := range strings.FieldsFunc(a, func(r rune) bool { return r == '_' || r == '-' }) {
		if n, err := strconv.Atoi(part); err == nil && n >= 128 {
			switch {
			case strings.Contains(a, "RSA"), strings.HasPrefix(a, "AES"):
				return n
			}
		}
	}
	for _, c := range []struct {
		mark string
		bits int
	}{{"P521", 521}, {"P384", 384}, {"P256", 256}, {"P-521", 521}, {"P-384", 384}, {"P-256", 256}} {
		if strings.Contains(a, c.mark) {
			return c.bits
		}
	}
	return 0
}

func cbomKeyState(state string) string {
	switch strings.ToLower(strings.NewReplacer("_", "", "-", "", " ", "").Replace(state)) {
	case "enabled", "active":
		return "active"
	case "disabled":
		return "suspended"
	case "pendingdeletion", "pendingreplicadeletion", "destroyscheduled":
		return "deactivated"
	case "destroyed":
		return "destroyed"
	case "pendingimport", "creating", "preactivation":
		return "pre-activation"
	}
	return ""
}

// cbomPrimitive maps a key's algorithm and usage to the CycloneDX primitive.
func cbomPrimitive(algorithm, usage string) string {
	j := cryptopolicy.Default().Evaluate(algorithm, cryptopolicy.Parameters{}, time.Now())
	switch j.Family {
	case cryptopolicy.FamilyAES, cryptopolicy.FamilyChaCha20:
		return "ae"
	case cryptopolicy.FamilyHMAC:
		return "mac"
	case cryptopolicy.FamilyMLKEM, cryptopolicy.FamilyHybrid:
		return "kem"
	case cryptopolicy.FamilyMLDSA, cryptopolicy.FamilySLHDSA, cryptopolicy.FamilyHashSig:
		return "signature"
	case cryptopolicy.FamilyRSA, cryptopolicy.FamilyEC, cryptopolicy.FamilyDSA, cryptopolicy.FamilyDH, cryptopolicy.FamilySM2:
		switch {
		case strings.Contains(strings.ToUpper(usage), "AGREE"):
			return "key-agree"
		case strings.Contains(strings.ToUpper(usage), "ENCRYPT") || strings.Contains(strings.ToUpper(usage), "DECRYPT"):
			return "pke"
		}
		return "signature"
	}
	return "unknown"
}

func cbomKeyType(algorithm string) string {
	switch cryptopolicy.Default().Evaluate(algorithm, cryptopolicy.Parameters{}, time.Now()).Family {
	case cryptopolicy.FamilyAES, cryptopolicy.FamilyChaCha20, cryptopolicy.FamilyHMAC:
		return "secret-key"
	case cryptopolicy.FamilyUnrecognised:
		return "key"
	default:
		return "private-key"
	}
}

// cryptoCBOM turns the stored inventory into CBOM components and dependencies:
// keys and secrets as related crypto material, protected resources as data that
// depends on its key. Metadata only.
func cryptoCBOM(ctx context.Context, svc *CryptoInventoryService, scope cryptoinventory.Scope) ([]cbomComponent, []cbomDependency, error) {
	assets, err := svc.Store.List(ctx, cryptoinventory.Filter{Scope: scope})
	if err != nil {
		return nil, nil, err
	}
	relations, err := svc.Store.Relations(ctx, scope, "")
	if err != nil {
		return nil, nil, err
	}
	var comps []cbomComponent
	ref := map[string]string{}
	algorithms := map[string]cbomComponent{}
	for _, a := range assets {
		name := a.Name
		if name == "" {
			name = a.NativeID
		}
		props := []cbomProperty{
			{Name: "kryptkeeper:custody", Value: orUnknown(a.Custody)},
			{Name: "kryptkeeper:subtype", Value: orUnknown(a.Subtype)},
			{Name: "kryptkeeper:region", Value: orUnknown(a.Region)},
		}
		switch a.Kind {
		case cryptoinventory.KindKey:
			if a.State == cryptoinventory.StateNotVisible {
				continue
			}
			bomRef := "crypto-asset:" + a.ID
			ref[a.ID] = bomRef
			material := &cbomRelatedCryptoMaterial{
				Type: cbomKeyType(a.Algorithm), ID: a.NativeID, State: cbomKeyState(a.State), Size: cbomKeySize(a.Algorithm),
				CreationDate: attrString(a, "created_at"), ExpirationDate: attrString(a, "valid_to"),
			}
			if a.Algorithm != "" {
				material.AlgorithmRef = "algorithm:" + a.Algorithm
				if _, ok := algorithms[a.Algorithm]; !ok {
					c := algorithmAsset(a.Algorithm)
					c.CryptoProperties.AlgorithmProperties.Primitive = cbomPrimitive(a.Algorithm, a.Usage)
					algorithms[a.Algorithm] = c
				}
			}
			props = append(props, cbomProperty{Name: "kryptkeeper:pqc-readiness", Value: orUnknown(a.PQCReadiness)},
				cbomProperty{Name: "kryptkeeper:strength-bits", Value: strconv.Itoa(a.StrengthBits)})
			comps = append(comps, cbomComponent{Type: "cryptographic-asset", BOMRef: bomRef, Name: name,
				CryptoProperties: &cbomCryptoProperties{AssetType: "related-crypto-material", RelatedCryptoMaterial: material}, Properties: props})
		case cryptoinventory.KindSecret:
			bomRef := "crypto-asset:" + a.ID
			ref[a.ID] = bomRef
			comps = append(comps, cbomComponent{Type: "cryptographic-asset", BOMRef: bomRef, Name: name,
				CryptoProperties: &cbomCryptoProperties{AssetType: "related-crypto-material",
					RelatedCryptoMaterial: &cbomRelatedCryptoMaterial{Type: "credential", ID: a.NativeID, CreationDate: attrString(a, "created_at")}},
				Properties: props})
		case cryptoinventory.KindResource:
			bomRef := "resource:" + a.ID
			ref[a.ID] = bomRef
			props = append(props, cbomProperty{Name: "kryptkeeper:encryption", Value: orUnknown(a.Encryption)})
			comps = append(comps, cbomComponent{Type: "data", BOMRef: bomRef, Name: name, Properties: props})
		}
	}
	names := make([]string, 0, len(algorithms))
	for n := range algorithms {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		comps = append(comps, algorithms[n])
	}

	needs := map[string][]string{}
	for _, r := range relations {
		if r.FromType != cryptoinventory.TypeAsset || r.ToType != cryptoinventory.TypeAsset ||
			(r.Relation != cryptoinventory.RelProtects && r.Relation != cryptoinventory.RelWraps) {
			continue
		}
		from, to := ref[r.FromID], ref[r.ToID]
		if from == "" || to == "" {
			continue
		}
		needs[to] = append(needs[to], from)
	}
	deps := make([]cbomDependency, 0, len(needs))
	for to, froms := range needs {
		sort.Strings(froms)
		deps = append(deps, cbomDependency{Ref: to, DependsOn: froms})
	}
	sort.Slice(deps, func(i, j int) bool { return deps[i].Ref < deps[j].Ref })
	return comps, deps, nil
}

// ---- blast radius ----

type cryptoBlastAsset struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Subtype    string `json:"subtype"`
	Encryption string `json:"encryption,omitempty"`
}

// cryptoBlastGraph follows protects and wraps: a resource needs the key that
// protects it, a wrapped key needs the key that wraps it.
func cryptoBlastGraph(ctx context.Context, svc *CryptoInventoryService, scope cryptoinventory.Scope) (*blastradius.Graph, map[string]cryptoinventory.Asset, error) {
	assets, err := svc.Store.List(ctx, cryptoinventory.Filter{Scope: scope})
	if err != nil {
		return nil, nil, err
	}
	relations, err := svc.Store.Relations(ctx, scope, "")
	if err != nil {
		return nil, nil, err
	}
	byID := make(map[string]cryptoinventory.Asset, len(assets))
	g := blastradius.NewGraph()
	for _, a := range assets {
		byID[a.ID] = a
		if a.Kind == cryptoinventory.KindKey {
			g.AddNode(blastradius.KindKey, a.ID)
		}
	}
	for _, r := range relations {
		if r.FromType != cryptoinventory.TypeAsset || r.ToType != cryptoinventory.TypeAsset {
			continue
		}
		key, ok := byID[r.FromID]
		other, ok2 := byID[r.ToID]
		if !ok || !ok2 || key.Kind != cryptoinventory.KindKey {
			continue
		}
		switch r.Relation {
		case cryptoinventory.RelProtects:
			if other.Kind == cryptoinventory.KindKey {
				g.AddDependency(blastradius.KindKey, other.ID, blastradius.KindKey, key.ID)
			} else {
				g.AddDependency(blastradius.KindResource, other.ID, blastradius.KindKey, key.ID)
			}
		case cryptoinventory.RelWraps:
			g.AddDependency(blastradius.KindKey, other.ID, blastradius.KindKey, key.ID)
		}
	}
	return g, byID, nil
}

func cryptoBlastAssets(ids []string, byID map[string]cryptoinventory.Asset) []cryptoBlastAsset {
	out := make([]cryptoBlastAsset, 0, len(ids))
	for _, id := range ids {
		if a, ok := byID[id]; ok {
			out = append(out, cryptoBlastAsset{ID: a.ID, Name: a.Name, Kind: a.Kind, Subtype: a.Subtype, Encryption: a.Encryption})
		}
	}
	return out
}
