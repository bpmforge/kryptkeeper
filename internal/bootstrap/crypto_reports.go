// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"kryptkeeper/internal/blastradius"
	"kryptkeeper/internal/cbom"
	"kryptkeeper/internal/codeinventory"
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

// EstateCounts returns the counts in scope, or nil when nothing is inventoried,
// no source is connected and no finding is open (account findings (W43-15) stand
// without any asset), so a report can leave the block out.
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
	if sum.Keys.Total == 0 && sum.Resources.Total == 0 && sum.Secrets.Total == 0 && len(sources) == 0 && sum.Findings.Open == 0 {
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

// CodeSummary is the executive summary's code block: what the default branches
// of the connected repositories hold. Counts come from the inventory as the
// default branch last left it, as the repository API does.
type CodeSummary struct {
	Repositories       int            `json:"repositories"`
	FindingsBySeverity map[string]int `json:"findings_by_severity"`
	QuantumVulnerable  int            `json:"quantum_vulnerable"`
	// KeysMatched counts committed private keys whose public key matched a live
	// certificate when the scan was applied.
	KeysMatched int `json:"keys_matched"`
}

// buildCodeSummary counts the repositories and their active code_usage assets.
// A suppressed usage is listed but raises no finding, so it is not counted by
// severity; it still counts as quantum-vulnerable use, as in the repository view.
func buildCodeSummary(assets []cryptoinventory.Asset, sources []cryptoinventory.Source) *CodeSummary {
	repos := 0
	for _, src := range sources {
		if src.Provider == cryptoinventory.ProviderRepository {
			repos++
		}
	}
	if repos == 0 {
		return nil
	}
	out := &CodeSummary{Repositories: repos, FindingsBySeverity: map[string]int{}}
	for _, a := range assets {
		if a.Kind != cryptoinventory.KindCodeUsage {
			continue
		}
		if suppressed, _ := a.Attributes["suppressed"].(bool); !suppressed {
			sev, _ := a.Attributes["severity"].(string)
			out.FindingsBySeverity[orUnknown(sev)]++
		}
		if a.PQCReadiness == cryptopolicy.Vulnerable {
			out.QuantumVulnerable++
		}
		if m, _ := a.Attributes["key_match"].(string); m == cryptoinventory.KeyMatched {
			out.KeysMatched++
		}
	}
	return out
}

// codeSummaryIfWired is the report-side entry: with no inventory, or on a read
// failure, the block is left out rather than failing the report.
func codeSummaryIfWired(ctx context.Context, scope cryptoinventory.Scope) *CodeSummary {
	svc := keyInventoryCrypto
	if svc == nil {
		return nil
	}
	sources, err := svc.Store.ListSources(ctx, scope)
	if err != nil {
		return nil
	}
	assets, err := svc.Store.List(ctx, cryptoinventory.Filter{Scope: scope, Kind: cryptoinventory.KindCodeUsage})
	if err != nil {
		return nil
	}
	return buildCodeSummary(assets, sources)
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

// hostVolumeKeySubtype names the volume keys the host collectors report
// (W44): the layer key of LUKS, BitLocker and FileVault volumes.
func hostVolumeKeySubtype(subtype string) bool {
	switch subtype {
	case "luks-volume-key", "bitlocker-fvek", "filevault-volume-key":
		return true
	}
	return false
}

// volumeCipherMode maps a disk cipher spec onto the CycloneDX mode enum, which
// has no XTS: it is "other".
func volumeCipherMode(cipher string) string {
	c := strings.ToLower(cipher)
	for _, m := range []string{"cbc", "gcm", "ccm", "ctr"} {
		if strings.Contains(c, m) {
			return m
		}
	}
	if strings.Contains(c, "xts") {
		return "other"
	}
	return "unknown"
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
			// A volume key's cipher name ("aes-xts-plain64") carries its width
			// in the asset, not in the name; the key itself is never read.
			volume := hostVolumeKeySubtype(a.Subtype)
			if volume {
				material.Type = "secret-key"
			}
			if material.Size == 0 && (volume || a.Subtype == "vault-transit-key") {
				material.Size = a.StrengthBits
			}
			if a.Algorithm != "" {
				material.AlgorithmRef = "algorithm:" + a.Algorithm
				if _, ok := algorithms[a.Algorithm]; !ok {
					c := algorithmAsset(a.Algorithm)
					c.CryptoProperties.AlgorithmProperties.Primitive = cbomPrimitive(a.Algorithm, a.Usage)
					if volume {
						c.CryptoProperties.AlgorithmProperties.Primitive = "block-cipher"
						c.CryptoProperties.AlgorithmProperties.Mode = volumeCipherMode(a.Algorithm)
					}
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
		case cryptoinventory.KindRadioLink:
			// Adapters are settings, not material; each bond is the link key a
			// pairing produced, named by its key agreement (W43-04). Its device
			// is the salted reference, never an address.
			if a.Subtype != cryptoinventory.SubtypeBTBond {
				continue
			}
			bomRef := "crypto-asset:" + a.ID
			ref[a.ID] = bomRef
			material := &cbomRelatedCryptoMaterial{Type: "key", ID: a.NativeID, Size: cbomKeySize(a.Algorithm)}
			if a.Algorithm != "" && a.Algorithm != "legacy" {
				material.AlgorithmRef = "algorithm:" + a.Algorithm
				if _, ok := algorithms[a.Algorithm]; !ok {
					c := algorithmAsset(a.Algorithm)
					c.CryptoProperties.AlgorithmProperties.Primitive = "key-agree"
					algorithms[a.Algorithm] = c
				}
			}
			props = append(props, cbomProperty{Name: "kryptkeeper:pqc-readiness", Value: orUnknown(a.PQCReadiness)},
				cbomProperty{Name: "kryptkeeper:strength-bits", Value: strconv.Itoa(a.StrengthBits)},
				cbomProperty{Name: "kryptkeeper:key-agreement", Value: orUnknown(a.Algorithm)})
			comps = append(comps, cbomComponent{Type: "cryptographic-asset", BOMRef: bomRef, Name: name,
				CryptoProperties: &cbomCryptoProperties{AssetType: "related-crypto-material", RelatedCryptoMaterial: material}, Properties: props})
		case cryptoinventory.KindResource:
			bomRef := "resource:" + a.ID
			ref[a.ID] = bomRef
			props = append(props, cbomProperty{Name: "kryptkeeper:encryption", Value: orUnknown(a.Encryption)})
			comps = append(comps, cbomComponent{Type: "data", BOMRef: bomRef, Name: name, Properties: props})
		}
	}
	codeComps, codeDeps, err := codeCBOM(ctx, svc, scope, assets)
	if err != nil {
		return nil, nil, err
	}
	comps = append(comps, codeComps...)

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
	deps = append(deps, codeDeps...)
	sort.Slice(deps, func(i, j int) bool { return deps[i].Ref < deps[j].Ref })
	return comps, deps, nil
}

// codeUsage maps a stored code_usage asset onto the scanner CBOM's usage type.
// It carries no field for source text or key bytes, so nothing of the sort can
// reach the document.
func codeUsage(a cryptoinventory.Asset) (cbom.Usage, bool) {
	kind := a.Subtype
	switch kind {
	case codeinventory.SubtypeAPICall, codeinventory.SubtypePrivateKey, codeinventory.SubtypeCertificate:
	case codeinventory.SubtypeDependency:
		// The stored row names no library, only an algorithm it implies.
		kind = codeinventory.SubtypeAPICall
	default:
		return cbom.Usage{}, false
	}
	path, _ := a.Attributes["path"].(string)
	line, _ := a.Attributes["line"].(float64)
	mode, _ := a.Attributes["mode"].(string)
	curve, _ := a.Attributes["curve"].(string)
	if kind != codeinventory.SubtypeCertificate && a.Algorithm == "" && kind != codeinventory.SubtypePrivateKey {
		return cbom.Usage{}, false
	}
	return cbom.Usage{Kind: kind, Algorithm: a.Algorithm, Mode: mode, Curve: curve, KeyBits: a.StrengthBits,
		Occ: cbom.Occurrence{Path: path, Line: int(line)}}, true
}

// scopeCBOMRefs prefixes every bom-ref of one repository's document so two
// repositories using the same algorithm keep separate components, each with its
// own occurrences, and references inside the components follow.
func scopeCBOMRefs(prefix string, comps []cbomComponent, deps []cbomDependency) {
	pre := func(ref string) string {
		if ref == "" {
			return ""
		}
		return prefix + ref
	}
	for i := range comps {
		c := &comps[i]
		c.BOMRef = pre(c.BOMRef)
		if cp := c.CryptoProperties; cp != nil {
			if m := cp.RelatedCryptoMaterial; m != nil {
				m.AlgorithmRef = pre(m.AlgorithmRef)
			}
			if x := cp.CertificateProperties; x != nil {
				x.SignatureAlgorithmRef = pre(x.SignatureAlgorithmRef)
				x.SubjectPublicKeyRef = pre(x.SubjectPublicKeyRef)
			}
		}
	}
	for i := range deps {
		deps[i].Ref = pre(deps[i].Ref)
		for j := range deps[i].DependsOn {
			deps[i].DependsOn[j] = pre(deps[i].DependsOn[j])
		}
	}
}

// codeCBOM turns the code_usage assets in scope into one group of components per
// repository: the repository, its algorithms with the files and lines that use
// them, and committed private keys as related crypto material with no value. A
// matched key points at the certificate component it matched. The hub only holds
// what the default branch last reported (D-346). Assets and sources are read
// with the caller's scope, so another tenant's repository never appears.
func codeCBOM(ctx context.Context, svc *CryptoInventoryService, scope cryptoinventory.Scope, assets []cryptoinventory.Asset) ([]cbomComponent, []cbomDependency, error) {
	bySource := map[string][]cryptoinventory.Asset{}
	for _, a := range assets {
		if a.Kind == cryptoinventory.KindCodeUsage {
			bySource[a.SourceID] = append(bySource[a.SourceID], a)
		}
	}
	if len(bySource) == 0 {
		return nil, nil, nil
	}
	sources, err := svc.Store.ListSources(ctx, scope)
	if err != nil {
		return nil, nil, err
	}
	var comps []cbomComponent
	var deps []cbomDependency
	for _, src := range sources {
		group := bySource[src.ID]
		if src.Provider != cryptoinventory.ProviderRepository || len(group) == 0 {
			continue
		}
		var usages []cbom.Usage
		matched := map[string][]string{} // key bom-ref (unprefixed) -> certificate fingerprints
		commit := ""
		for _, a := range group {
			u, ok := codeUsage(a)
			if !ok {
				continue
			}
			usages = append(usages, u)
			if c, _ := a.Attributes["commit"].(string); c != "" {
				commit = c
			}
			if u.Kind == codeinventory.SubtypePrivateKey {
				ref := "key:" + u.Occ.Path + ":" + strconv.Itoa(u.Occ.Line)
				for _, id := range attrStrings(a, "matched_certificate_ids") {
					matched[ref] = append(matched[ref], id)
				}
			}
		}
		doc := cbom.FromUsages(cbom.RepoMeta{Name: src.Name, Commit: commit}, usages)
		prefix := "code:" + src.ID + "/"
		scopeCBOMRefs(prefix, doc.Components, doc.Dependencies)
		repo := cbomComponent{Type: "application", BOMRef: "repository:" + src.ID, Name: src.Name, Version: commit,
			Properties: []cbomProperty{{Name: "kryptkeeper:source", Value: "code-scan"}}}
		dependsOn := make([]string, 0, len(doc.Components))
		for i := range doc.Components {
			c := &doc.Components[i]
			for ref, ids := range matched {
				if c.BOMRef != prefix+ref {
					continue
				}
				for _, id := range ids {
					c.Properties = append(c.Properties, cbomProperty{Name: "kryptkeeper:matches-certificate", Value: "certificate:" + id})
				}
			}
			dependsOn = append(dependsOn, c.BOMRef)
		}
		sort.Strings(dependsOn)
		comps = append(comps, repo)
		comps = append(comps, doc.Components...)
		deps = append(deps, doc.Dependencies...)
		deps = append(deps, cbomDependency{Ref: repo.BOMRef, DependsOn: dependsOn})
	}
	return comps, deps, nil
}

// attrStrings reads a string-list attribute; the store hands lists back as []any.
func attrStrings(a cryptoinventory.Asset, key string) []string {
	var out []string
	switch v := a.Attributes[key].(type) {
	case []string:
		out = append(out, v...)
	case []any:
		for _, x := range v {
			if t, ok := x.(string); ok {
				out = append(out, t)
			}
		}
	}
	return out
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
// protects it, a wrapped key needs the key that wraps it. A committed private
// key (code_usage) is a key a certificate depends on through same_key_as, and
// the certificate's services follow as they do in the certificate graph. The
// certificates come from loadCerts already limited to the caller's tenant, and
// are read only when such a link exists; a certificate the loader does not
// return never becomes a node, whatever a stored relation names.
func cryptoBlastGraph(ctx context.Context, svc *CryptoInventoryService, scope cryptoinventory.Scope,
	loadCerts func(context.Context) ([]CertificateItem, error)) (*blastradius.Graph, map[string]cryptoinventory.Asset, error) {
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
	var sameKey []cryptoinventory.Relation
	for _, r := range relations {
		if r.Relation == cryptoinventory.RelationSameKeyAs && r.FromType == cryptoinventory.TypeAsset && r.ToType == cryptoinventory.TypeCertificate {
			if a, ok := byID[r.FromID]; ok && a.Kind == cryptoinventory.KindCodeUsage {
				g.AddNode(blastradius.KindKey, a.ID)
				sameKey = append(sameKey, r)
			}
			continue
		}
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
	if len(sameKey) == 0 {
		return g, byID, nil
	}
	if loadCerts == nil {
		return nil, nil, errors.New("blast radius: certificate inventory unavailable")
	}
	certs, err := loadCerts(ctx)
	if err != nil {
		return nil, nil, err
	}
	inScope := make(map[string]CertificateItem, len(certs))
	for _, c := range certs {
		inScope[c.FingerprintSHA256] = c
	}
	var linked []CertificateItem
	seen := map[string]bool{}
	for _, r := range sameKey {
		c, ok := inScope[r.ToID]
		if !ok {
			continue
		}
		g.AddDependency(blastradius.KindCert, c.FingerprintSHA256, blastradius.KindKey, r.FromID)
		if !seen[r.ToID] {
			seen[r.ToID] = true
			linked = append(linked, c)
		}
	}
	addCertificateEdges(g, linked)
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
