// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"kryptkeeper/internal/agentclient"
	"kryptkeeper/internal/agentdiscovery"
	"kryptkeeper/internal/btposture"
	"kryptkeeper/internal/cryptoinventory"
	cryptohost "kryptkeeper/internal/cryptoinventory/host"
	"kryptkeeper/internal/cryptopolicy"
	"kryptkeeper/internal/discovery/scanner"
	"kryptkeeper/internal/hostcrypto"
	"kryptkeeper/internal/logging"
)

// W34-09: what an agent's host pass says about its own machine, computed by the
// hub from the raw facts in the inventory push so agent hosts get the same
// posture as SSH targets. A pre-W34 agent sends none of it and gets
// PostureKnown=false: its files are unknown, never assumed standard.

const (
	maxAgentHostFiles     = 2000
	maxAgentHostListeners = 512
	maxAgentReportFiles   = 200
	maxAgentReportPaths   = 10
)

// AgentUnreadablePath is a path the agent could not open.
type AgentUnreadablePath struct {
	Path  string `json:"path"`
	Error string `json:"error"`
}

// AgentHostFile is one file the agent reported, with the hub-computed posture.
type AgentHostFile struct {
	Path        string   `json:"path"`
	Kind        string   `json:"kind"`
	Owner       string   `json:"owner,omitempty"`
	Group       string   `json:"group,omitempty"`
	Mode        string   `json:"mode,omitempty"`
	Posture     string   `json:"posture"`
	ServiceTech string   `json:"service_tech,omitempty"`
	Findings    []string `json:"findings,omitempty"`
	// KeyProtection, KeyProtectionDetail and Keystore are the W44 header and
	// algorithm facts as the agent reported them (never key bytes).
	KeyProtection       string                          `json:"key_protection,omitempty"`
	KeyProtectionDetail string                          `json:"key_protection_detail,omitempty"`
	Keystore            *agentclient.KeystoreProtection `json:"keystore,omitempty"`
}

// AgentHostReport is the latest host pass of one agent.
type AgentHostReport struct {
	ReceivedAt string `json:"received_at"`
	// PostureKnown is false for an agent that predates W34-09.
	PostureKnown    bool                  `json:"posture_known"`
	PrivilegeMode   string                `json:"privilege_mode,omitempty"`
	ScanUser        string                `json:"scan_user,omitempty"`
	UnreadableCount int                   `json:"unreadable_count"`
	UnreadablePaths []AgentUnreadablePath `json:"unreadable_paths,omitempty"`
	// Findings holds INSUFFICIENT_PRIVILEGE (with the fix for the mode) and the
	// per-file posture findings, "CODE: detail" strings as on SSH targets.
	Findings        []string        `json:"findings,omitempty"`
	Files           []AgentHostFile `json:"files,omitempty"`
	PostureCounts   map[string]int  `json:"posture_counts,omitempty"`
	ListenerCount   int             `json:"listener_count"`
	ListenersHidden int             `json:"listeners_hidden"`
	// BluetoothStatus is the status of the Bluetooth block of the last push:
	// the agent's own collection status, "invalid" when the hub refused the
	// block, empty when the agent sent none (W43-04).
	BluetoothStatus string `json:"bluetooth_status,omitempty"`
	// StorageStatus is the same for the W44 storage block.
	StorageStatus string `json:"storage_status,omitempty"`
	// StorageHeadersStatus is the root half's status in that block (ok,
	// partial, disabled, not_permitted, unsupported, failed); the console
	// shows the opt-in steps for disabled and not_permitted.
	StorageHeadersStatus string `json:"headers_status,omitempty"`
}

// agentHostPush is the host-pass part of POST /api/v1/agent/inventory.
type agentHostPush struct {
	HostScanned     bool                  `json:"host_scanned"`
	PrivilegeMode   string                `json:"privilege_mode"`
	ScanUser        string                `json:"scan_user"`
	UnreadablePaths []AgentUnreadablePath `json:"unreadable_paths"`
	UnreadableTotal int                   `json:"unreadable_total"`
	Files           []agentPushFile       `json:"files"`
	Listeners       []agentPushListener   `json:"listeners"`
	ConfigRefs      map[string]string     `json:"config_refs"`
	// Bluetooth is the agent's own bond and adapter posture (W43, D-352);
	// absent from an agent that predates it or has not opted in.
	Bluetooth *btposture.Report `json:"bluetooth,omitempty"`
	// Storage is the agent's host encryption posture (W44, D-363); absent
	// from a pre-1.6 agent.
	Storage *hostcrypto.Report `json:"storage,omitempty"`
}

type agentPushFile struct {
	Path             string   `json:"path"`
	Kind             string   `json:"kind"`
	Owner            string   `json:"owner"`
	Group            string   `json:"group"`
	Mode             string   `json:"mode"`
	UID              *int     `json:"uid"`
	GID              *int     `json:"gid"`
	CertFingerprints []string `json:"cert_fingerprints"`
	// W44-06 facts; absent from a pre-1.6 agent.
	KeyProtection       string                          `json:"key_protection"`
	KeyProtectionDetail string                          `json:"key_protection_detail"`
	Keystore            *agentclient.KeystoreProtection `json:"keystore"`
}

type agentPushListener struct {
	Port       int      `json:"port"`
	PID        int      `json:"pid"`
	UID        *int     `json:"uid"`
	GID        *int     `json:"gid"`
	User       string   `json:"user"`
	Exe        string   `json:"exe"`
	Comm       string   `json:"comm"`
	Cwd        string   `json:"cwd"`
	Tech       string   `json:"tech"`
	ConfigRefs []string `json:"config_refs"`
	AppDirs    []string `json:"app_dirs"`
}

func idOrUnknown(p *int) int {
	if p == nil {
		return agentdiscovery.UnknownID
	}
	return *p
}

var validAgentFileKinds = map[string]bool{"pem": true, "jks": true, "p12": true, "key": true, "config": true}

// buildAgentHostReport classifies an agent's host pass. A push with no host
// marker (and no host data at all) is a pre-W34 agent.
func buildAgentHostReport(p agentHostPush, now time.Time) AgentHostReport {
	return buildAgentHostReportFor(p, now, cryptopolicy.DefaultSettings().KeystoreMinMACIterations)
}

// buildAgentHostReportFor is buildAgentHostReport judging keystores against
// the tenant's minimum MAC iteration count.
func buildAgentHostReportFor(p agentHostPush, now time.Time, minMAC int) AgentHostReport {
	rep := AgentHostReport{ReceivedAt: now.UTC().Format(time.RFC3339)}
	if !p.HostScanned && p.Files == nil && p.Listeners == nil && p.UnreadablePaths == nil {
		return rep
	}
	rep.PostureKnown = true
	rep.PrivilegeMode, rep.ScanUser = p.PrivilegeMode, p.ScanUser
	if rep.PrivilegeMode == "" {
		rep.PrivilegeMode = "none"
	}

	var paths []string
	seen := map[string]bool{}
	for _, u := range p.UnreadablePaths {
		if u.Path == "" || seen[u.Path] {
			continue
		}
		seen[u.Path] = true
		paths = append(paths, u.Path)
		if len(rep.UnreadablePaths) < maxAgentReportPaths {
			rep.UnreadablePaths = append(rep.UnreadablePaths, AgentUnreadablePath{Path: u.Path, Error: u.Error})
		}
	}
	// The agent caps the list it sends; its total is the truth when larger.
	rep.UnreadableCount = max(len(paths), p.UnreadableTotal)
	if rep.UnreadableCount > 0 {
		rep.Findings = append(rep.Findings, formatInsufficientPrivilege("", rep.ScanUser, rep.PrivilegeMode, paths, rep.UnreadableCount))
	}

	listeners := make([]agentdiscovery.Listener, 0, len(p.Listeners))
	for _, l := range p.Listeners {
		if len(listeners) >= maxAgentHostListeners {
			break
		}
		al := agentdiscovery.Listener{Port: l.Port, PID: l.PID, UID: idOrUnknown(l.UID), GID: idOrUnknown(l.GID), User: l.User,
			Exe: l.Exe, Comm: l.Comm, Cwd: l.Cwd, Tech: l.Tech, ConfigRefs: l.ConfigRefs, AppDirs: l.AppDirs}
		if !al.UIDKnown() {
			rep.ListenersHidden++
		}
		listeners = append(listeners, al)
	}
	rep.ListenerCount = len(listeners)

	facts := make([]agentdiscovery.FileFact, 0, len(p.Files))
	for _, f := range p.Files {
		if len(facts) >= maxAgentHostFiles {
			break
		}
		kind := f.Kind
		if !validAgentFileKinds[kind] {
			kind = agentdiscovery.FileKindPEM
		}
		facts = append(facts, agentdiscovery.FileFact{Path: f.Path, Kind: kind, UID: idOrUnknown(f.UID), GID: idOrUnknown(f.GID),
			Mode: f.Mode, Owner: f.Owner, Group: f.Group, Statted: f.Mode != "", ServiceUID: agentdiscovery.UnknownID})
	}
	agentdiscovery.ClassifyHostFiles(facts, listeners, p.ConfigRefs)
	for i := range facts {
		facts[i].Findings = append(facts[i].Findings, keyProtectionFindings(p.Files[i], minMAC)...)
	}
	rep.PostureCounts = map[string]int{}
	for i, f := range facts {
		pf := p.Files[i]
		rep.PostureCounts[f.Posture]++
		rep.Findings = append(rep.Findings, f.Findings...)
		if len(rep.Files) < maxAgentReportFiles && (f.Posture != agentdiscovery.PostureStandard || len(f.Findings) > 0) {
			rep.Files = append(rep.Files, AgentHostFile{Path: f.Path, Kind: f.Kind, Owner: f.Owner, Group: f.Group, Mode: f.Mode,
				Posture: f.Posture, ServiceTech: f.ServiceTech, Findings: f.Findings,
				KeyProtection: pf.KeyProtection, KeyProtectionDetail: clipText(pf.KeyProtectionDetail, 64), Keystore: clippedKeystore(pf.Keystore)})
		}
	}
	return rep
}

// bluetoothIngest stores an agent's Bluetooth block in the crypto inventory.
type bluetoothIngest struct {
	ingester cryptohost.Ingester
	audit    AuditProvider
}

// keystoreMinMAC is the agent's tenant's minimum keystore MAC iteration count
// (D-364). Without a crypto inventory, or when its policy cannot be read, the
// default applies, so a store failure never blocks an agent's push.
func (b *bluetoothIngest) keystoreMinMAC(ctx context.Context, store AgentStore, agentID string) int {
	def := cryptopolicy.DefaultSettings().KeystoreMinMACIterations
	if b == nil || b.ingester.Store == nil {
		return def
	}
	pol, err := b.ingester.Store.Policy(ctx, cryptoTenant(agentTenant(store, agentID)))
	if err != nil || pol.KeystoreMinMACIterations <= 0 {
		return def
	}
	return pol.KeystoreMinMACIterations
}

// newBluetoothIngest is nil when the hub runs no crypto inventory: the block
// is then validated and its status shown, and nothing is stored.
func newBluetoothIngest(svc *CryptoInventoryService, audit AuditProvider) *bluetoothIngest {
	if svc == nil || svc.Store == nil {
		return nil
	}
	return &bluetoothIngest{ingester: cryptohost.Ingester{Store: svc.Store, Applied: svc.observeFindings}, audit: audit}
}

// agentTenant is the tenant an agent was enrolled into: the tenant of the
// enrollment token it redeemed (W33-24). An agent registered with the shared
// secret has no token and belongs to the default tenant.
func agentTenant(store AgentStore, agentID string) string {
	if agentID == "" {
		return DefaultTenant
	}
	for _, t := range store.listEnrollmentTokens() {
		if t.RedeemedAgentID == agentID && t.Tenant != "" {
			return t.Tenant
		}
	}
	return DefaultTenant
}

func agentNameOf(store AgentStore, agentID string) string {
	for _, a := range store.list() {
		if a.ID == agentID {
			return a.Name
		}
	}
	return agentID
}

// record validates and ingests the Bluetooth block of a push and
// returns the status to show. A block that fails validation is ignored, so the
// rest of the push is still accepted.
func (b *bluetoothIngest) record(ctx context.Context, store AgentStore, agentID string, r *btposture.Report, now time.Time) string {
	if r == nil {
		return ""
	}
	if err := r.Validate(); err != nil {
		logging.Warnf("agent %s: bluetooth block refused: %v", agentID, err)
		return "invalid"
	}
	if b == nil || !cryptohost.Ingestible(r.Status) {
		return r.Status
	}
	tenant := agentTenant(store, agentID)
	src, stats, err := b.ingester.Ingest(ctx, cryptohost.Agent{ID: agentID, Name: agentNameOf(store, agentID), Tenant: cryptoTenant(tenant)}, *r, now)
	if err != nil {
		logging.Warnf("agent %s: bluetooth ingest failed: %v", agentID, err)
	}
	b.auditRefresh(ctx, "agent", tenant, agentID, "bluetooth", src, stats, err)
	return r.Status
}

// recordStorage validates and ingests the storage block of a push and returns
// the status to show: the agent's own status, or "invalid" when the hub refused
// the block (the rest of the push is still accepted).
func (b *bluetoothIngest) recordStorage(ctx context.Context, store AgentStore, agentID string, r *hostcrypto.Report, now time.Time) string {
	if r == nil {
		return ""
	}
	if err := r.Validate(); err != nil {
		logging.Warnf("agent %s: storage block refused: %v", agentID, err)
		return "invalid"
	}
	if b == nil || !cryptohost.StorageIngestible(r.Status) {
		return r.Status
	}
	tenant := agentTenant(store, agentID)
	src, stats, err := b.ingester.IngestStorage(ctx, cryptohost.Agent{ID: agentID, Name: agentNameOf(store, agentID), Tenant: cryptoTenant(tenant)}, *r, now)
	if err != nil {
		logging.Warnf("agent %s: storage ingest failed: %v", agentID, err)
	}
	b.auditRefresh(ctx, "agent", tenant, agentID, "storage", src, stats, err)
	return r.Status
}

// targetHostID prefixes a managed target's id so its host source can never
// share a scope id with a real agent (agent ids are random hex).
const targetHostID = "target:"

// recordTargetStorage stores the storage report an agentless scan read from a
// managed target, under a host source of its own in the target's tenant. It
// never fails the scan: a refused or failed ingest is logged and dropped, and
// a report that is not ok/partial stores nothing, so it cannot retire assets.
func (b *bluetoothIngest) recordTargetStorage(ctx context.Context, t ManagedTarget, r *hostcrypto.Report) {
	if b == nil || r == nil {
		return
	}
	id := targetHostID + t.ID
	if err := r.Validate(); err != nil {
		logging.Warnf("target %s: storage block refused: %v", t.ID, err)
		return
	}
	if !cryptohost.StorageIngestible(r.Status) {
		return
	}
	// The name carries a prefix so the Agents page, which matches host sources
	// to an agent by name, never shows a target's volumes on a same-named agent.
	a := cryptohost.Agent{ID: id, Name: "target: " + t.Name, Tenant: cryptoTenant(t.Tenant)}
	src, stats, err := b.ingester.IngestStorage(ctx, a, *r, time.Now().UTC())
	if err != nil {
		logging.Warnf("target %s: storage ingest failed: %v", t.ID, err)
	}
	b.auditRefresh(ctx, "discovery", t.Tenant, id, "storage", src, stats, err)
}

// auditRefresh records one ingest with counts only: no device reference, no
// adapter detail and no agent name.
func (b *bluetoothIngest) auditRefresh(ctx context.Context, actorType, tenant, agentID, block string, src cryptoinventory.Source, stats cryptoinventory.Stats, ingestErr error) {
	if b.audit == nil || src.ID == "" {
		return
	}
	outcome := AuditOutcomeSuccess
	if ingestErr != nil {
		outcome = AuditOutcomeFailure
	}
	summary, err := json.Marshal(map[string]any{
		"provider": src.Provider, "block": block, "seen": stats.Seen, "added": stats.Added, "retired": stats.Retired, "partial": stats.Partial,
	})
	if err != nil {
		summary = []byte(`{}`)
	}
	if err := b.audit.AppendEntry(ctx, AuditEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339), Action: "crypto_source.refresh",
		ActorType: actorType, ActorID: agentID, ResourceType: "crypto_source", ResourceID: src.ID,
		Outcome: outcome, ChangeSummary: string(summary), Tenant: tenant,
	}); err != nil {
		logging.Warnf("crypto source %s: audit append failed: %v", src.ID, err)
	}
}

// keyProtectionFindings raises the W44-10 key file and keystore findings
// (D-365) for one file from the facts the agent reported. Codes are the
// UPPER_SNAKE form of the design's dotted names, as the other file findings
// are. The detail never carries more than the path and algorithm names.
func keyProtectionFindings(f agentPushFile, minMACIterations int) []string {
	var out []string
	switch {
	case f.Kind == agentdiscovery.FileKindKey && f.KeyProtection == agentdiscovery.KeyProtNone:
		out = append(out, fmt.Sprintf("%s: path=%s", scanner.FindingKeyfileUnencrypted, f.Path))
	case f.Kind == agentdiscovery.FileKindKey && f.KeyProtection == agentdiscovery.KeyProtPEMLegacy:
		code := scanner.FindingKeyfileLegacyPEM + ": "
		if legacyCipherIsDES(f.KeyProtectionDetail) {
			code = scanner.LegacyPEMHighPrefix + "; "
		}
		out = append(out, fmt.Sprintf("%spath=%s cipher=%s", code, f.Path, clipText(f.KeyProtectionDetail, 64)))
	}
	ks := f.Keystore
	if ks == nil {
		return out
	}
	if reasons := weakKeystoreReasons(ks, minMACIterations); len(reasons) > 0 {
		out = append(out, fmt.Sprintf("%s: path=%s %s", scanner.FindingKeystoreWeakProtection, f.Path, strings.Join(reasons, "; ")))
	}
	if ks.DefaultPassword {
		out = append(out, fmt.Sprintf("%s: path=%s", scanner.FindingKeystoreDefaultPassword, f.Path))
	}
	return out
}

// legacyCipherIsDES: DES-CBC, DES-EDE-CBC, DES-EDE3-CBC (single, two-key and
// three-key DES). AES-* and anything unknown stay medium.
func legacyCipherIsDES(cipher string) bool {
	return strings.HasPrefix(strings.ToUpper(cipher), "DES")
}

func weakKeystoreReasons(ks *agentclient.KeystoreProtection, minMACIterations int) []string {
	var reasons []string
	// JKS protects keys with a SHA-1 based XOR scheme and JCEKS with
	// PBEWithMD5AndTripleDES: both are weak whatever the password.
	if f := strings.ToLower(ks.Format); f == "jks" || f == "jceks" {
		reasons = append(reasons, "format="+f)
	}
	for _, a := range ks.BagAlgorithms {
		// "pbes2-aes-256-cbc" contains none of these; the PKCS#12 PBE names
		// carry RC2, RC4 or TripleDES and PBES2 names the cipher.
		l := strings.ToLower(a)
		if strings.Contains(l, "rc2") || strings.Contains(l, "rc4") || strings.Contains(l, "des") {
			reasons = append(reasons, "bag="+clipText(a, 64))
		}
	}
	// No MAC data (iterations 0 with no algorithm) is not a weak MAC.
	if ks.MACAlgorithm != "" && ks.MACIterations < minMACIterations {
		reasons = append(reasons, fmt.Sprintf("mac_iterations=%d", ks.MACIterations))
	}
	return reasons
}

// clippedKeystore copies the keystore facts bounded as persistKeyProtection
// bounds them, so an oversized push cannot bloat the stored report.
func clippedKeystore(k *agentclient.KeystoreProtection) *agentclient.KeystoreProtection {
	if k == nil {
		return nil
	}
	c := *k
	c.BagAlgorithms = nil
	for _, a := range k.BagAlgorithms[:min(len(k.BagAlgorithms), 16)] {
		c.BagAlgorithms = append(c.BagAlgorithms, clipText(a, 64))
	}
	c.Format, c.MACAlgorithm = clipText(k.Format, 16), clipText(k.MACAlgorithm, 64)
	return &c
}
