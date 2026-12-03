// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory_test

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptoinventory/azure"
	"kryptkeeper/internal/cryptoinventory/host"
	"kryptkeeper/internal/cryptoinventory/vault"
	"kryptkeeper/internal/cryptopolicy"
	"kryptkeeper/internal/hostcrypto"
)

var evalNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func bptr(b bool) *bool { return &b }

// roundTrip gives attributes the types the store hands back (float64 numbers,
// []any lists), so a rule that only works on the collector's in-memory types fails.
func roundTrip(t *testing.T, a cryptoinventory.Attributes) cryptoinventory.Attributes {
	t.Helper()
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	out := cryptoinventory.Attributes{}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func activate(t *testing.T, in []cryptoinventory.Asset, source string) []cryptoinventory.Asset {
	t.Helper()
	out := make([]cryptoinventory.Asset, len(in))
	for i, a := range in {
		a.ID, a.Tenant, a.SourceID, a.CurrentlyActive = a.NativeID, "acme", source, true
		a.Attributes = roundTrip(t, a.Attributes)
		out[i] = a
	}
	return out
}

func storageAssets(t *testing.T, r hostcrypto.Report) []cryptoinventory.Asset {
	t.Helper()
	res, err := host.StorageToResult(r, cryptopolicy.Default(), evalNow)
	if err != nil {
		t.Fatal(err)
	}
	return activate(t, res.Assets, "host-1")
}

// evalAll evaluates a batch the way the service does: the swap rule gets its
// sibling context from HostEncryptedSources.
func evalAll(assets []cryptoinventory.Asset, mut func(*cryptoinventory.EvalContext)) []string {
	ctx := cryptoinventory.EvalContext{Now: evalNow, Settings: cryptopolicy.DefaultSettings(), Protected: map[string]int{},
		HostEncrypted: cryptoinventory.HostEncryptedSources(assets)}
	if mut != nil {
		mut(&ctx)
	}
	var out []string
	for _, a := range assets {
		for _, f := range cryptoinventory.Evaluate(a, ctx) {
			out = append(out, f.Code+"@"+a.NativeID)
		}
	}
	slices.Sort(out)
	return out
}

func sorted(s ...string) []string { slices.Sort(s); return s }

func vol(mount, role, enc string, layers ...hostcrypto.Layer) hostcrypto.Volume {
	return hostcrypto.Volume{Mount: mount, FSType: "ext4", Role: role, Encryption: enc, Layers: layers}
}

func luks2(uuid string, slots []hostcrypto.KeySlot, tokens []hostcrypto.Token, unlock ...string) hostcrypto.Layer {
	return hostcrypto.Layer{Format: hostcrypto.LayerLUKS2, UUID: uuid, Cipher: "aes-xts-plain64", KeyBits: 512,
		KeySlots: slots, Tokens: tokens, Unlock: unlock}
}

var (
	argon = func(mib int) hostcrypto.KeySlot {
		return hostcrypto.KeySlot{Index: 0, KDF: hostcrypto.KDFArgon2id, MemoryKiB: mib * 1024, TimeCost: 4, CPUs: 4}
	}
	pbkdf2Slot = hostcrypto.KeySlot{Index: 1, KDF: hostcrypto.KDFPBKDF2, Iterations: 1000}
	tpmToken   = func(pin bool) hostcrypto.Token {
		return hostcrypto.Token{Type: hostcrypto.TokenTPM2, TPM2PCRs: []int{7}, TPM2PIN: bptr(pin)}
	}
)

func bitlocker(uuid, cipher string, bits int, protection bool, conv string, unlock ...string) hostcrypto.Layer {
	return hostcrypto.Layer{Format: hostcrypto.LayerBitLocker, UUID: uuid, Cipher: cipher, KeyBits: bits,
		ProtectionOn: bptr(protection), ConversionState: conv, Unlock: unlock}
}

func rep(vs []hostcrypto.Volume, swaps []hostcrypto.Swap, dbs []hostcrypto.Database, k *hostcrypto.K8sEncryption) hostcrypto.Report {
	return hostcrypto.Report{Status: hostcrypto.StatusOK, Volumes: vs, Swaps: swaps, Databases: dbs, Kubernetes: k}
}

func TestDiskFindingTable(t *testing.T) {
	cnsa := func(c *cryptoinventory.EvalContext) { c.Settings.Profile = cryptopolicy.ProfileCNSA20 }
	floor16 := func(c *cryptoinventory.EvalContext) { c.Settings.DiskMinArgon2MiB = 16 }
	good := luks2("u1", []hostcrypto.KeySlot{argon(1024)}, nil, "passphrase")
	cases := []struct {
		name string
		r    hostcrypto.Report
		mut  func(*cryptoinventory.EvalContext)
		want []string
	}{
		{"encrypted LUKS2 argon2id passphrase is clean",
			rep([]hostcrypto.Volume{vol("/", "os", "host_fde", good)}, nil, nil, nil), nil, nil},
		{"os none", rep([]hostcrypto.Volume{vol("/", "os", "none")}, nil, nil, nil), nil, sorted("disk.unencrypted@volume//")},
		{"data none", rep([]hostcrypto.Volume{vol("/data", "data", "none")}, nil, nil, nil), nil, sorted("disk.unencrypted@volume//data")},
		{"boot none is never judged", rep([]hostcrypto.Volume{vol("/boot", "boot", "none")}, nil, nil, nil), nil, nil},
		{"removable none is never judged", rep([]hostcrypto.Volume{vol("/media/usb", "removable", "none")}, nil, nil, nil), nil, nil},
		{"not_local none is never judged", rep([]hostcrypto.Volume{vol("/mnt/nfs", "not_local", "none")}, nil, nil, nil), nil, nil},
		{"unknown is never judged", rep([]hostcrypto.Volume{vol("/data", "data", "unknown")}, nil, nil, nil), nil, nil},

		{"bitlocker suspended", rep([]hostcrypto.Volume{vol("C:", "os", "host_fde",
			bitlocker("c1", "xts-aes-128", 128, false, "fully_encrypted", "passphrase"))}, nil, nil, nil), nil,
			sorted("disk.encryption_suspended@volume/C:")},
		{"bitlocker protection on", rep([]hostcrypto.Volume{vol("C:", "os", "host_fde",
			bitlocker("c1", "xts-aes-128", 128, true, "fully_encrypted", "passphrase"))}, nil, nil, nil), nil, nil},
		{"bitlocker encrypting", rep([]hostcrypto.Volume{vol("D:", "data", "host_fde",
			bitlocker("d1", "xts-aes-256", 256, true, "encrypting", "passphrase"))}, nil, nil, nil), nil,
			sorted("disk.encryption_suspended@volume/D:")},
		{"bitlocker decryption paused", rep([]hostcrypto.Volume{vol("D:", "data", "host_fde",
			bitlocker("d1", "xts-aes-256", 256, true, "decryption_paused", "passphrase"))}, nil, nil, nil), nil,
			sorted("disk.encryption_suspended@volume/D:")},
		{"suspended on a removable volume is not judged", rep([]hostcrypto.Volume{vol("E:", "removable", "host_fde",
			bitlocker("e1", "xts-aes-128", 128, false, "fully_encrypted", "passphrase"))}, nil, nil, nil), nil, nil},

		{"swap none beside an encrypted volume", rep([]hostcrypto.Volume{vol("/", "os", "host_fde", good)},
			[]hostcrypto.Swap{{Index: 0, Kind: "partition", Device: "sda2", Encryption: "none"}}, nil, nil), nil,
			sorted("disk.swap_unencrypted@swap/0")},
		{"swap none with no encrypted volume", rep([]hostcrypto.Volume{vol("/", "os", "none")},
			[]hostcrypto.Swap{{Index: 0, Kind: "partition", Device: "sda2", Encryption: "none"}}, nil, nil), nil,
			sorted("disk.unencrypted@volume//")},
		{"swap none beside only an encrypted boot volume", rep([]hostcrypto.Volume{vol("/boot", "boot", "host_fde", good)},
			[]hostcrypto.Swap{{Index: 0, Kind: "file", Path: "/swapfile", Encryption: "none"}}, nil, nil), nil, nil},
		{"zram swap is memory", rep([]hostcrypto.Volume{vol("/", "os", "host_fde", good)},
			[]hostcrypto.Swap{{Index: 0, Kind: "zram", Device: "zram0", Encryption: "none"}}, nil, nil), nil, nil},
		{"encrypted swap", rep([]hostcrypto.Volume{vol("/", "os", "host_fde", good)},
			[]hostcrypto.Swap{{Index: 0, Kind: "partition", Device: "dm-1", Encryption: "host_fde"}}, nil, nil), nil, nil},
		{"unknown swap", rep([]hostcrypto.Volume{vol("/", "os", "host_fde", good)},
			[]hostcrypto.Swap{{Index: 0, Kind: "partition", Device: "sda2", Encryption: "unknown"}}, nil, nil), nil, nil},

		{"LUKS1 cbc", rep([]hostcrypto.Volume{vol("/", "os", "host_fde", hostcrypto.Layer{Format: hostcrypto.LayerLUKS1, UUID: "u1",
			Cipher: "aes-cbc-essiv:sha256", KeyBits: 256, KeySlots: []hostcrypto.KeySlot{{Index: 0, KDF: hostcrypto.KDFPBKDF2, Iterations: 100000}},
			Unlock: []string{"passphrase"}})}, nil, nil, nil), nil,
			sorted("disk.weak_cipher@volume-key/u1", "disk.weak_kdf@volume-key/u1")},
		{"LUKS1 xts is still LUKS1", rep([]hostcrypto.Volume{vol("/", "os", "host_fde", hostcrypto.Layer{Format: hostcrypto.LayerLUKS1, UUID: "u1",
			Cipher: "aes-xts-plain64", KeyBits: 512, Unlock: []string{"passphrase"}})}, nil, nil, nil), nil,
			sorted("disk.weak_kdf@volume-key/u1")},
		{"bitlocker aes-cbc", rep([]hostcrypto.Volume{vol("C:", "os", "host_fde",
			bitlocker("c1", "aes-cbc-128", 128, true, "fully_encrypted", "passphrase"))}, nil, nil, nil), nil,
			sorted("disk.weak_cipher@volume-key/c1")},
		{"xts 128 passes nist", rep([]hostcrypto.Volume{vol("C:", "os", "host_fde",
			bitlocker("c1", "xts-aes-128", 128, true, "fully_encrypted", "passphrase"))}, nil, nil, nil), nil, nil},
		{"xts 128 fails cnsa", rep([]hostcrypto.Volume{vol("C:", "os", "host_fde",
			bitlocker("c1", "xts-aes-128", 128, true, "fully_encrypted", "passphrase"))}, nil, nil, nil), cnsa,
			sorted("disk.weak_cipher@volume-key/c1")},
		{"LUKS xts 256-bit key (AES-128) fails cnsa", rep([]hostcrypto.Volume{vol("/", "os", "host_fde", hostcrypto.Layer{Format: hostcrypto.LayerLUKS2,
			UUID: "u1", Cipher: "aes-xts-plain64", KeyBits: 256, KeySlots: []hostcrypto.KeySlot{argon(1024)}, Unlock: []string{"passphrase"}})}, nil, nil, nil), cnsa,
			sorted("disk.weak_cipher@volume-key/u1")},
		{"LUKS xts 512 passes cnsa", rep([]hostcrypto.Volume{vol("/", "os", "host_fde", good)}, nil, nil, nil), cnsa, nil},
		{"unknown cipher never raises", rep([]hostcrypto.Volume{vol("/", "os", "host_fde", hostcrypto.Layer{Format: hostcrypto.LayerLUKS2,
			UUID: "u1", Unlock: []string{"passphrase"}})}, nil, nil, nil), cnsa, nil},

		{"LUKS2 pbkdf2 slot", rep([]hostcrypto.Volume{vol("/", "os", "host_fde",
			luks2("u1", []hostcrypto.KeySlot{pbkdf2Slot}, nil, "passphrase"))}, nil, nil, nil), nil, sorted("disk.weak_kdf@volume-key/u1")},
		{"argon2 under the floor", rep([]hostcrypto.Volume{vol("/", "os", "host_fde",
			luks2("u1", []hostcrypto.KeySlot{argon(32)}, nil, "passphrase"))}, nil, nil, nil), nil, sorted("disk.weak_kdf@volume-key/u1")},
		{"argon2 under the floor, policy lowered", rep([]hostcrypto.Volume{vol("/", "os", "host_fde",
			luks2("u1", []hostcrypto.KeySlot{argon(32)}, nil, "passphrase"))}, nil, nil, nil), floor16, nil},
		{"argon2 exactly at the floor", rep([]hostcrypto.Volume{vol("/", "os", "host_fde",
			luks2("u1", []hostcrypto.KeySlot{argon(64)}, nil, "passphrase"))}, nil, nil, nil), nil, nil},

		{"systemd-tpm2 without PIN, no other slot", rep([]hostcrypto.Volume{vol("/", "os", "host_fde",
			luks2("u1", []hostcrypto.KeySlot{argon(1024)}, []hostcrypto.Token{tpmToken(false)}, "tpm"))}, nil, nil, nil), nil,
			sorted("disk.tpm_only_unlock@volume-key/u1")},
		{"systemd-tpm2 without PIN beside a passphrase slot", rep([]hostcrypto.Volume{vol("/", "os", "host_fde",
			luks2("u1", []hostcrypto.KeySlot{argon(1024)}, []hostcrypto.Token{tpmToken(false)}, "passphrase", "tpm"))}, nil, nil, nil), nil, nil},
		{"systemd-tpm2 with PIN", rep([]hostcrypto.Volume{vol("/", "os", "host_fde",
			luks2("u1", []hostcrypto.KeySlot{argon(1024)}, []hostcrypto.Token{tpmToken(true)}, "tpm_pin"))}, nil, nil, nil), nil, nil},
		{"bitlocker TPM plus recovery", rep([]hostcrypto.Volume{vol("C:", "os", "host_fde",
			bitlocker("c1", "xts-aes-256", 256, true, "fully_encrypted", "tpm", "recovery_key"))}, nil, nil, nil), nil,
			sorted("disk.tpm_only_unlock@volume-key/c1")},
		{"bitlocker TPM and PIN plus recovery", rep([]hostcrypto.Volume{vol("C:", "os", "host_fde",
			bitlocker("c1", "xts-aes-256", 256, true, "fully_encrypted", "tpm_pin", "recovery_key"))}, nil, nil, nil), nil, nil},
		{"bitlocker TPM plus a startup key", rep([]hostcrypto.Volume{vol("C:", "os", "host_fde",
			bitlocker("c1", "xts-aes-256", 256, true, "fully_encrypted", "tpm_startup_key", "recovery_key"))}, nil, nil, nil), nil, nil},

		{"bitlocker hardware encryption", rep([]hostcrypto.Volume{vol("C:", "os", "host_fde", hostcrypto.Layer{Format: hostcrypto.LayerHardware,
			UUID: "h1", Cipher: "hardware", ProtectionOn: bptr(true), ConversionState: "fully_encrypted", Unlock: []string{"passphrase"}})}, nil, nil, nil), nil,
			sorted("disk.hardware_encryption@volume-key/h1")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := evalAll(storageAssets(t, c.r), c.mut)
			if !slices.Equal(got, c.want) {
				t.Fatalf("got %v\nwant %v", got, c.want)
			}
		})
	}
}

func TestSwapRuleNeedsSameSourceVolume(t *testing.T) {
	good := luks2("u1", []hostcrypto.KeySlot{argon(1024)}, nil, "passphrase")
	enc := storageAssets(t, rep([]hostcrypto.Volume{vol("/", "os", "host_fde", good)}, nil, nil, nil))
	swap := storageAssets(t, rep(nil, []hostcrypto.Swap{{Index: 0, Kind: "partition", Device: "sda2", Encryption: "none"}}, nil, nil))
	for i := range swap {
		swap[i].SourceID = "host-2"
	}
	if got := evalAll(append(enc, swap...), nil); len(got) != 0 {
		t.Errorf("another host's volume made the swap a finding: %v", got)
	}
	swap[0].SourceID = "host-1"
	if got := evalAll(append(enc, swap...), nil); !slices.Equal(got, []string{"disk.swap_unencrypted@swap/0"}) {
		t.Errorf("same host: %v", got)
	}
	retired := slices.Clone(enc)
	retired[0].CurrentlyActive = false
	if got := evalAll(append(retired, swap...), nil); len(got) != 0 {
		t.Errorf("a retired volume counted: %v", got)
	}
	// Without the sibling context the rule is silent, never wrong.
	for _, a := range swap {
		ctx := cryptoinventory.EvalContext{Now: evalNow, Settings: cryptopolicy.DefaultSettings()}
		if got := cryptoinventory.Evaluate(a, ctx); len(got) != 0 {
			t.Errorf("no context: %v", got)
		}
	}
}

func TestDatabaseFindingTable(t *testing.T) {
	pg := func(native, vmount string) hostcrypto.Database {
		return hostcrypto.Database{Tech: hostcrypto.DBPostgres, Port: 5432, DataDir: "/data/pg", VolumeMount: vmount, NativeEncryption: native, KeyManager: hostcrypto.KeyMgrNone}
	}
	my := func(native, km string, unenc ...string) hostcrypto.Database {
		return hostcrypto.Database{Tech: hostcrypto.DBMySQL, Port: 3306, VolumeMount: "/data", NativeEncryption: native, KeyManager: km, Unencrypted: unenc}
	}
	vols := func(enc string) []hostcrypto.Volume { return []hostcrypto.Volume{vol("/data", "data", enc)} }
	const pgID, myID = "db/postgres/5432", "db/mysql/3306"
	cases := []struct {
		name string
		vs   []hostcrypto.Volume
		db   hostcrypto.Database
		want []string
	}{
		{"off on an unencrypted volume", vols("none"), pg("off", "/data"), sorted("db.unencrypted_at_rest@"+pgID, "disk.unencrypted@volume//data")},
		{"off on an encrypted volume", vols("host_fde"), pg("off", "/data"), nil},
		{"off on an unknown volume", vols("unknown"), pg("off", "/data"), nil},
		{"off, volume not joined", vols("none"), pg("off", ""), sorted("disk.unencrypted@volume//data")},
		{"native unknown on an unencrypted volume", vols("none"), pg("unknown", "/data"), sorted("disk.unencrypted@volume//data")},
		{"native on", vols("none"), my("on", "kmip"), sorted("disk.unencrypted@volume//data")},
		{"key file on the same host", vols("host_fde"), my("on", "file_on_host"), sorted("db.key_on_same_host@" + myID)},
		{"key in a KMIP server", vols("host_fde"), my("on", "kmip"), nil},
		{"key file but encryption off", vols("host_fde"), my("off", "file_on_host"), nil},
		{"partial with binlog unencrypted", vols("host_fde"), my("partial", "kmip", "binlog"), sorted("db.partial_encryption@" + myID)},
		{"on with redo log unencrypted", vols("host_fde"), my("on", "kmip", "redo_log"), sorted("db.partial_encryption@" + myID)},
		{"partial and key file", vols("host_fde"), my("partial", "file_on_host", "undo_log"),
			sorted("db.partial_encryption@"+myID, "db.key_on_same_host@"+myID)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := evalAll(storageAssets(t, rep(c.vs, nil, []hostcrypto.Database{c.db}, nil)), nil)
			if !slices.Equal(got, c.want) {
				t.Fatalf("got %v\nwant %v", got, c.want)
			}
		})
	}
}

func TestKubernetesFindingTable(t *testing.T) {
	prov := func(typ, ver string) hostcrypto.K8sProvider {
		return hostcrypto.K8sProvider{Type: typ, APIVersion: ver, KeyCount: 1}
	}
	rule := func(res string, ps ...hostcrypto.K8sProvider) hostcrypto.K8sResourceRule {
		return hostcrypto.K8sResourceRule{Resources: []string{res}, Providers: ps}
	}
	k := func(mode string, found bool, rules ...hostcrypto.K8sResourceRule) *hostcrypto.K8sEncryption {
		return &hostcrypto.K8sEncryption{Source: hostcrypto.K8sSourceK3s, Found: found, Mode: mode, Rules: rules}
	}
	const id = "k8s/control-plane"
	identity := prov(hostcrypto.K8sIdentity, "")
	cases := []struct {
		name string
		k    *hostcrypto.K8sEncryption
		want []string
	}{
		{"no config", k("", false), sorted("k8s.secrets_not_encrypted@" + id)},
		{"identity first", k("0600", true, rule("secrets", identity, prov(hostcrypto.K8sAESCBC, ""))), sorted("k8s.secrets_not_encrypted@" + id)},
		{"config that never names secrets", k("0600", true, rule("configmaps", prov(hostcrypto.K8sAESCBC, ""))), sorted("k8s.secrets_not_encrypted@" + id)},
		{"wildcard rule covers secrets", k("0600", true, rule("*.*", prov(hostcrypto.K8sAESGCM, ""))), sorted("k8s.local_key_provider@" + id)},
		{"wildcard identity first is plain text", k("0600", true, rule("*.*", identity)), sorted("k8s.secrets_not_encrypted@" + id)},
		{"aescbc first", k("0600", true, rule("secrets", prov(hostcrypto.K8sAESCBC, ""), identity)),
			sorted("k8s.local_key_provider@"+id, "k8s.aescbc_provider@"+id)},
		{"aesgcm first", k("0600", true, rule("secrets", prov(hostcrypto.K8sAESGCM, ""), identity)), sorted("k8s.local_key_provider@" + id)},
		{"secretbox first", k("0600", true, rule("secrets", prov(hostcrypto.K8sSecretbox, ""))), sorted("k8s.local_key_provider@" + id)},
		{"kms v2 first", k("0600", true, rule("secrets", prov(hostcrypto.K8sKMS, "v2"), identity)), nil},
		{"kms v1 first", k("0600", true, rule("secrets", prov(hostcrypto.K8sKMS, "v1"), identity)), sorted("k8s.kms_v1@" + id)},
		{"kms v1 behind kms v2", k("0600", true, rule("secrets", prov(hostcrypto.K8sKMS, "v2"), prov(hostcrypto.K8sKMS, "v1"))), sorted("k8s.kms_v1@" + id)},
		{"config readable by group", k("0640", true, rule("secrets", prov(hostcrypto.K8sKMS, "v2"))), sorted("k8s.encryption_config_exposed@" + id)},
		{"config readable by others, symbolic", k("-rw----r--", true, rule("secrets", prov(hostcrypto.K8sKMS, "v2"))), sorted("k8s.encryption_config_exposed@" + id)},
		{"config 0600", k("0600", true, rule("secrets", prov(hostcrypto.K8sKMS, "v2"))), nil},
		{"no config and no mode", k("", false), sorted("k8s.secrets_not_encrypted@" + id)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := evalAll(storageAssets(t, rep(nil, nil, nil, c.k)), nil)
			if !slices.Equal(got, c.want) {
				t.Fatalf("got %v\nwant %v", got, c.want)
			}
		})
	}
}

func cluster(enc, secrets string) cryptoinventory.Asset {
	return cryptoinventory.Asset{Kind: cryptoinventory.KindResource, Subtype: "k8s-cluster", NativeID: "arn:cluster/c1", Encryption: enc,
		Attributes: cryptoinventory.Attributes{"managed": true, "provider": "aws-eks", "secrets_encryption": secrets}}
}

func TestManagedClusterRule(t *testing.T) {
	cases := []struct {
		enc, secrets string
		want         []string
	}{
		{"none", "off", sorted("k8s.secrets_not_encrypted@arn:cluster/c1")},
		{"provider_default", "provider_default", nil},
		{"kms", "kms", nil},
		{"unknown", "unknown", nil},
		{"", "", nil},
	}
	for _, c := range cases {
		got := evalAll(activate(t, []cryptoinventory.Asset{cluster(c.enc, c.secrets)}, "aws-1"), nil)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s/%s: %v", c.enc, c.secrets, got)
		}
	}
	// The provider-key policy keeps working on a managed cluster.
	got := evalAll(activate(t, []cryptoinventory.Asset{cluster("provider_default", "provider_default")}, "aws-1"),
		func(c *cryptoinventory.EvalContext) { c.Settings.RequireCustomerManagedKeys = true })
	if !slices.Equal(got, []string{"resource.provider_managed_key@arn:cluster/c1"}) {
		t.Errorf("provider key policy: %v", got)
	}
}

func vaultServer(attrs cryptoinventory.Attributes) cryptoinventory.Asset {
	base := cryptoinventory.Attributes{"seal_type": "shamir", "seal_threshold": 3, "seal_shares": 5, "sealed": false, "storage_type": "raft"}
	for k, v := range attrs {
		if v == nil {
			delete(base, k)
		} else {
			base[k] = v
		}
	}
	return cryptoinventory.Asset{Kind: cryptoinventory.KindResource, Subtype: "vault-server", NativeID: "vault.example:8200", Attributes: base}
}

func TestVaultFindingTable(t *testing.T) {
	old := evalNow.AddDate(-2, 0, 0).Format(time.RFC3339)
	recent := evalNow.AddDate(0, -1, 0).Format(time.RFC3339)
	const id = "vault.example:8200"
	cases := []struct {
		name  string
		attrs cryptoinventory.Attributes
		mut   func(*cryptoinventory.EvalContext)
		want  []string
	}{
		{"healthy", cryptoinventory.Attributes{"audit_devices": 1, "keyring_installed_at": recent, "keyring_auto_rotate": false}, nil, nil},
		{"one share", cryptoinventory.Attributes{"seal_threshold": 1, "seal_shares": 1}, nil, sorted("vault.single_unseal_share@" + id)},
		{"threshold 1 of an auto-unseal is not shamir", cryptoinventory.Attributes{"seal_type": "awskms", "seal_threshold": 1}, nil, nil},
		{"threshold unknown", cryptoinventory.Attributes{"seal_threshold": nil}, nil, nil},
		{"inmem", cryptoinventory.Attributes{"storage_type": "inmem"}, nil, sorted("vault.memory_storage@" + id)},
		{"no audit device", cryptoinventory.Attributes{"audit_devices": 0}, nil, sorted("vault.audit_disabled@" + id)},
		{"audit unreadable", cryptoinventory.Attributes{"unreadable": []string{"audit"}}, nil, nil},
		{"audit unreadable but count present is still unreadable", cryptoinventory.Attributes{"audit_devices": 0, "unreadable": []string{"audit"}}, nil, nil},
		{"audit not read at all", nil, nil, nil},
		{"stale keyring, rotation off", cryptoinventory.Attributes{"keyring_installed_at": old, "keyring_auto_rotate": false}, nil, sorted("vault.keyring_not_rotated@" + id)},
		{"stale keyring, rotation on", cryptoinventory.Attributes{"keyring_installed_at": old, "keyring_auto_rotate": true}, nil, nil},
		{"stale keyring, rotation unknown", cryptoinventory.Attributes{"keyring_installed_at": old}, nil, nil},
		{"fresh keyring", cryptoinventory.Attributes{"keyring_installed_at": recent, "keyring_auto_rotate": false}, nil, nil},
		{"stale keyring, longer policy", cryptoinventory.Attributes{"keyring_installed_at": old, "keyring_auto_rotate": false},
			func(c *cryptoinventory.EvalContext) { c.Settings.VaultKeyringMaxAgeDays = 1000 }, nil},
		{"sealed", cryptoinventory.Attributes{"sealed": true}, nil, sorted("vault.sealed@" + id)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := evalAll(activate(t, []cryptoinventory.Asset{vaultServer(c.attrs)}, "vault-1"), c.mut)
			if !slices.Equal(got, c.want) {
				t.Fatalf("got %v\nwant %v", got, c.want)
			}
		})
	}
}

func TestTransitKeyExportable(t *testing.T) {
	k := func(attrs cryptoinventory.Attributes) cryptoinventory.Asset {
		return cryptoinventory.Asset{Kind: cryptoinventory.KindKey, Subtype: "vault-transit-key", NativeID: "transit/k1", Algorithm: "AES",
			StrengthBits: 256, Custody: cryptoinventory.CustodyCustomerManaged, State: "enabled", Attributes: attrs}
	}
	for _, c := range []struct {
		attrs cryptoinventory.Attributes
		want  []string
	}{
		{cryptoinventory.Attributes{"exportable": true}, []string{"key.exportable@transit/k1"}},
		{cryptoinventory.Attributes{"allow_plaintext_backup": true}, []string{"key.exportable@transit/k1"}},
		{cryptoinventory.Attributes{"exportable": true, "allow_plaintext_backup": true}, []string{"key.exportable@transit/k1"}},
		{cryptoinventory.Attributes{"exportable": false, "allow_plaintext_backup": false}, nil},
	} {
		if got := evalAll(activate(t, []cryptoinventory.Asset{k(c.attrs)}, "vault-1"), nil); !slices.Equal(got, c.want) {
			t.Errorf("%v: %v", c.attrs, got)
		}
	}
}

func TestSecretNoExpiry(t *testing.T) {
	sec := func(state string, attrs cryptoinventory.Attributes) cryptoinventory.Asset {
		if attrs == nil {
			attrs = cryptoinventory.Attributes{}
		}
		attrs["created_at"] = evalNow.Add(-time.Hour).Format(time.RFC3339)
		return cryptoinventory.Asset{Kind: cryptoinventory.KindSecret, Subtype: "azure-keyvault-secret", NativeID: "kv/s1", State: state, Attributes: attrs}
	}
	require := func(c *cryptoinventory.EvalContext) { c.Settings.SecretRequireExpiry = true }
	soon := evalNow.AddDate(0, 6, 0).Format(time.RFC3339)
	cases := []struct {
		name string
		a    cryptoinventory.Asset
		mut  func(*cryptoinventory.EvalContext)
		want []string
	}{
		{"off by default", sec("Enabled", nil), nil, nil},
		{"required, no expiry", sec("Enabled", nil), require, []string{"secret.no_expiry@kv/s1"}},
		{"required, expiry set", sec("Enabled", cryptoinventory.Attributes{"expires_at": soon}), require, nil},
		{"required, disabled secret", sec("Disabled", nil), require, nil},
		{"required, certificate-managed secret", sec("Enabled", cryptoinventory.Attributes{"managed": true}), require, nil},
		{"another provider's secret", func() cryptoinventory.Asset {
			a := sec("Enabled", nil)
			a.Subtype = "gcp-secret"
			return a
		}(), require, nil},
	}
	for _, c := range cases {
		if got := evalAll(activate(t, []cryptoinventory.Asset{c.a}, "az-1"), c.mut); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// One finding per problem: the generic resource.unencrypted must not repeat
// what a host rule already judged, and must not fire where the host rules
// deliberately stay silent (boot, removable, network volumes).
func TestNoDoubleFindingOnHostResources(t *testing.T) {
	r := rep(
		[]hostcrypto.Volume{vol("/", "os", "none"), vol("/data", "data", "none"), vol("/boot", "boot", "none"),
			vol("/media/usb", "removable", "none"), vol("/mnt/nfs", "not_local", "none")},
		[]hostcrypto.Swap{{Index: 0, Kind: "partition", Device: "sda2", Encryption: "none"}},
		[]hostcrypto.Database{{Tech: hostcrypto.DBPostgres, Port: 5432, VolumeMount: "/data", NativeEncryption: hostcrypto.NativeOff, KeyManager: hostcrypto.KeyMgrNone}},
		&hostcrypto.K8sEncryption{Source: hostcrypto.K8sSourceK3s, Found: false})
	assets := storageAssets(t, r)
	none := 0
	for _, a := range assets {
		if a.Encryption == cryptoinventory.EncryptionNone {
			none++
		}
	}
	if none < 6 {
		t.Fatalf("fixture must carry encryption none on volumes, swap, database and cluster; has %d", none)
	}
	assets = append(assets, activate(t, []cryptoinventory.Asset{cluster("none", "off")}, "aws-1")...)
	got := evalAll(assets, nil)
	for _, f := range got {
		if len(f) >= 20 && f[:20] == "resource.unencrypted" {
			t.Errorf("generic finding on a host asset: %s", f)
		}
	}
	want := sorted("disk.unencrypted@volume//", "disk.unencrypted@volume//data", "db.unencrypted_at_rest@db/postgres/5432",
		"k8s.secrets_not_encrypted@k8s/control-plane", "k8s.secrets_not_encrypted@arn:cluster/c1")
	if !slices.Equal(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	// The generic rule still covers every other protected resource.
	bucket := cryptoinventory.Asset{ID: "b1", Kind: cryptoinventory.KindResource, Subtype: "s3-bucket", NativeID: "b1",
		Encryption: cryptoinventory.EncryptionNone, CurrentlyActive: true}
	if got := evalAll([]cryptoinventory.Asset{bucket}, nil); !slices.Equal(got, []string{"resource.unencrypted@b1"}) {
		t.Errorf("bucket: %v", got)
	}
}

// Host key assets must not pick up findings meant for public keys.
func TestVolumeKeyRaisesNoGenericKeyFinding(t *testing.T) {
	good := luks2("u1", []hostcrypto.KeySlot{argon(1024)}, nil, "passphrase")
	for _, p := range []string{cryptopolicy.ProfileNIST2030, cryptopolicy.ProfileCNSA20} {
		got := evalAll(storageAssets(t, rep([]hostcrypto.Volume{vol("/", "os", "host_fde", good)}, nil, nil, nil)),
			func(c *cryptoinventory.EvalContext) { c.Settings.Profile = p })
		if len(got) != 0 {
			t.Errorf("%s: %v", p, got)
		}
	}
}

func TestSeveritiesAndToday(t *testing.T) {
	want := map[string]string{
		"disk.unencrypted": "high", "disk.encryption_suspended": "high", "db.unencrypted_at_rest": "high",
		"k8s.secrets_not_encrypted": "high", "k8s.encryption_config_exposed": "high", "vault.single_unseal_share": "high",
		"vault.memory_storage": "high", "vault.audit_disabled": "high",
		"disk.swap_unencrypted": "medium", "disk.weak_cipher": "medium", "disk.weak_kdf": "medium", "disk.hardware_encryption": "medium",
		"db.key_on_same_host": "medium", "k8s.local_key_provider": "medium", "vault.keyring_not_rotated": "medium", "key.exportable": "medium",
		"disk.tpm_only_unlock": "low", "db.partial_encryption": "low", "k8s.aescbc_provider": "low", "k8s.kms_v1": "low", "secret.no_expiry": "low",
		"vault.sealed": "info",
	}
	if len(want) != len(cryptoinventory.HostEncryptionFindingCodes) {
		t.Errorf("%d expected, %d codes", len(want), len(cryptoinventory.HostEncryptionFindingCodes))
	}
	for _, code := range cryptoinventory.HostEncryptionFindingCodes {
		if got := cryptoinventory.SeverityOf(code); got != want[code] {
			t.Errorf("%s: %q, want %q", code, got, want[code])
		}
		if today := cryptoinventory.ReachesToday(want[code]); today != (want[code] == "high") {
			t.Errorf("%s today=%v", code, today)
		}
	}
	// A finding raised from an asset carries Today only for high.
	fs := cryptoinventory.Evaluate(activate(t, []cryptoinventory.Asset{vaultServer(cryptoinventory.Attributes{"sealed": true, "storage_type": "inmem"})}, "v")[0],
		cryptoinventory.EvalContext{Now: evalNow, Settings: cryptopolicy.DefaultSettings()})
	for _, f := range fs {
		if f.Today != (f.Severity == "high") {
			t.Errorf("%s today=%v severity=%s", f.Code, f.Today, f.Severity)
		}
	}
}

// The subtype and attribute spellings here are the collectors' own.
func TestSubtypesMatchCollectors(t *testing.T) {
	for _, c := range [][2]string{
		{cryptoinventory.SubtypeHostVolume, host.SubtypeVolume}, {cryptoinventory.SubtypeHostSwap, host.SubtypeSwap},
		{cryptoinventory.SubtypeLUKSVolumeKey, host.SubtypeLUKSKey}, {cryptoinventory.SubtypeBitLockerFVEK, host.SubtypeBitLockerKey},
		{cryptoinventory.SubtypeK8sClusterAsset, host.SubtypeK8sCluster}, {cryptoinventory.SubtypeK8sClusterAsset, azure.SubtypeK8sCluster},
		{cryptoinventory.SubtypeVaultServer, vault.SubtypeServer}, {cryptoinventory.SubtypeVaultTransitKey, vault.SubtypeTransit},
		{cryptoinventory.SubtypeAzureKVSecret, azure.SubtypeSecret},
	} {
		if c[0] != c[1] {
			t.Errorf("%q vs collector %q", c[0], c[1])
		}
	}
	for _, tech := range []string{hostcrypto.DBPostgres, hostcrypto.DBMySQL, hostcrypto.DBMariaDB, hostcrypto.DBMongoDB, hostcrypto.DBMSSQL, hostcrypto.DBRedis} {
		a := cryptoinventory.Asset{Kind: cryptoinventory.KindResource, Subtype: "db-" + tech, Encryption: cryptoinventory.EncryptionNone, CurrentlyActive: true}
		if got := cryptoinventory.Evaluate(a, cryptoinventory.EvalContext{Now: evalNow}); len(got) != 0 {
			t.Errorf("%s: generic finding on a database: %v", tech, got)
		}
	}
}
