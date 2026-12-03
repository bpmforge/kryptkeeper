// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package host

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/btposture"
	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
	"kryptkeeper/internal/hostcrypto"
)

func luksLayer(uuid string) hostcrypto.Layer {
	return hostcrypto.Layer{
		Format: hostcrypto.LayerLUKS2, UUID: uuid, Device: "nvme0n1p3", Cipher: "aes-xts-plain64", KeyBits: 512, SectorSize: 4096,
		KeySlots: []hostcrypto.KeySlot{
			{Index: 0, KeyBits: 512, KDF: hostcrypto.KDFArgon2id, TimeCost: 4, MemoryKiB: 1048576, CPUs: 4},
			{Index: 1, KeyBits: 512, KDF: hostcrypto.KDFPBKDF2, Iterations: 1000},
		},
		Tokens: []hostcrypto.Token{{Type: hostcrypto.TokenTPM2, TPM2PCRs: []int{7, 11}, TPM2PIN: bp(false)}},
		Unlock: []string{hostcrypto.UnlockPassphrase, hostcrypto.UnlockTPM},
	}
}

func storageReport(status string) hostcrypto.Report {
	return hostcrypto.Report{
		Status: status, HeadersStatus: hostcrypto.StatusNotPermitted, CollectedAt: t0.Format(time.RFC3339),
		Volumes: []hostcrypto.Volume{
			{Mount: "/", FSType: "ext4", Device: "dm-0", Role: hostcrypto.RoleOS, Encryption: hostcrypto.EncHostFDE, Layers: []hostcrypto.Layer{luksLayer("11111111-aaaa")}},
			{Mount: "/data", FSType: "xfs", Device: "sdb1", Role: hostcrypto.RoleData, Encryption: hostcrypto.EncNone},
			{Mount: "/mnt/nfs", FSType: "nfs4", Role: hostcrypto.RoleNotLocal, Encryption: hostcrypto.EncUnknown},
		},
		Swaps: []hostcrypto.Swap{{Index: 0, Kind: hostcrypto.SwapPartition, Device: "sda2", Encryption: hostcrypto.EncNone}},
		Databases: []hostcrypto.Database{
			{Tech: hostcrypto.DBPostgres, Port: 5432, DataDir: "/data/pg", VolumeMount: "/data", NativeEncryption: hostcrypto.NativeOff, KeyManager: hostcrypto.KeyMgrNone},
			{Tech: hostcrypto.DBMySQL, Port: 3306, DataDir: "/var/lib/mysql", VolumeMount: "/", NativeEncryption: hostcrypto.NativePartial,
				KeyManager: hostcrypto.KeyMgrFileOnHost, Unencrypted: []string{"binlog"}, Settings: map[string]string{"innodb_redo_log_encrypt": "ON"}},
			{Tech: hostcrypto.DBRedis, Port: 6379, VolumeMount: "/gone", NativeEncryption: hostcrypto.NativeUnknown, KeyManager: hostcrypto.KeyMgrUnknown},
		},
		Kubernetes: &hostcrypto.K8sEncryption{Source: hostcrypto.K8sSourceK3s, Found: true, Mode: "0600", Rules: []hostcrypto.K8sResourceRule{
			{Resources: []string{"secrets"}, Providers: []hostcrypto.K8sProvider{{Type: hostcrypto.K8sAESCBC, KeyCount: 1}, {Type: hostcrypto.K8sIdentity}}}}},
	}
}

func TestStorageToResultMapping(t *testing.T) {
	res, err := StorageToResult(storageReport(hostcrypto.StatusOK), cryptopolicy.Default(), t0)
	if err != nil || res.Partial() {
		t.Fatalf("partial=%v err=%v", res.Partial(), err)
	}
	by := map[string]cryptoinventory.Asset{}
	for _, a := range res.Assets {
		by[a.NativeID] = a
	}
	// 3 volumes, 1 swap, 1 key, 3 dbs, 1 cluster.
	if len(res.Assets) != 9 {
		t.Fatalf("%d assets", len(res.Assets))
	}
	if v := by["volume//"]; v.Subtype != SubtypeVolume || v.Encryption != "host_fde" || v.Attributes["layer_format"] != "luks2" || v.Attributes["role"] != "os" {
		t.Errorf("root volume %+v", v)
	}
	if v := by["volume//mnt/nfs"]; v.Attributes["not_local"] != true {
		t.Errorf("not_local volume %+v", v.Attributes)
	}
	k := by["volume-key/11111111-aaaa"]
	if k.Kind != cryptoinventory.KindKey || k.Subtype != SubtypeLUKSKey || k.Algorithm != "aes-xts-plain64" || k.StrengthBits != 256 ||
		k.Custody != "host" || k.PQCReadiness != cryptopolicy.QuantumSafe {
		t.Errorf("key %+v", k)
	}
	if k.Attributes["kdf_argon2_min_memory_kib"] != 1048576 || k.Attributes["kdf_pbkdf2_slots"] != 1 || k.Attributes["tpm2_pin"] != false {
		t.Errorf("key attrs %+v", k.Attributes)
	}
	if s := by["swap/0"]; s.Subtype != SubtypeSwap || s.Encryption != "none" {
		t.Errorf("swap %+v", s)
	}
	pg, my, rd := by["db/postgres/5432"], by["db/mysql/3306"], by["db/redis/6379"]
	if pg.Subtype != "db-postgres" || pg.Encryption != "none" || my.Encryption != "native" || rd.Encryption != "unknown" {
		t.Errorf("db encryption pg=%s my=%s rd=%s", pg.Encryption, my.Encryption, rd.Encryption)
	}
	if my.Attributes["key_manager"] != "file_on_host" {
		t.Errorf("mysql attrs %+v", my.Attributes)
	}
	if c := by["k8s/control-plane"]; c.Subtype != SubtypeK8sCluster || c.Encryption != "native" || c.Attributes["secrets_first_provider"] != "aescbc" {
		t.Errorf("cluster %+v", c)
	}
	rel := map[string]bool{}
	for _, l := range res.Links {
		rel[l.From.NativeID+" "+l.Relation+" "+l.To.NativeID] = true
	}
	for _, want := range []string{
		"volume-key/11111111-aaaa protects volume//", "db/postgres/5432 stored_in volume//data", "db/mysql/3306 stored_in volume//",
	} {
		if !rel[want] {
			t.Errorf("missing link %q in %v", want, rel)
		}
	}
	if len(res.Links) != 3 {
		t.Errorf("a database whose volume was not listed got a link: %v", rel)
	}

	part, _ := StorageToResult(storageReport(hostcrypto.StatusPartial), cryptopolicy.Default(), t0)
	if !part.Partial() {
		t.Error("partial report must not retire")
	}
}

func TestStorageKeyStrength(t *testing.T) {
	for _, c := range []struct {
		cipher string
		bits   int
		want   int
	}{{"aes-xts-plain64", 512, 256}, {"aes-xts-plain64", 256, 128}, {"aes-cbc-essiv:sha256", 256, 256}, {"xts-aes-128", 128, 128}, {"hardware", 0, 0}, {"unknown", 512, 0}} {
		if got := effectiveBits(c.cipher, c.bits); got != c.want {
			t.Errorf("%s/%d = %d, want %d", c.cipher, c.bits, got, c.want)
		}
	}
	l := hostcrypto.Layer{Format: hostcrypto.LayerBitLocker, UUID: "v1", Cipher: "xts-aes-128", KeyBits: 128}
	a, err := layerKey(l, "volume/C:", cryptopolicy.Default(), t0)
	if err != nil || a.Subtype != SubtypeBitLockerKey || a.StrengthBits != 128 || a.PQCReadiness != cryptopolicy.QuantumWeakened {
		t.Errorf("%+v %v", a, err)
	}
	cnsa, _ := cryptopolicy.ProfileByName(cryptopolicy.ProfileCNSA20)
	if a, _ := layerKey(hostcrypto.Layer{Format: hostcrypto.LayerLUKS1, Device: "sda3"}, "volume//", cnsa, t0); a.NativeID != "volume-key/sda3" || a.Algorithm != "unknown" || a.PQCReadiness != cryptopolicy.Unknown {
		t.Errorf("headerless key %+v", a)
	}
}

func TestStorageCrowdedAssetsStillFit(t *testing.T) {
	r := hostcrypto.Report{Status: hostcrypto.StatusOK}
	l := luksLayer("u")
	l.KeySlots, l.Tokens = nil, nil
	for i := 0; i < hostcrypto.MaxKeySlots; i++ {
		l.KeySlots = append(l.KeySlots, hostcrypto.KeySlot{Index: i, KDF: hostcrypto.KDFArgon2id, MemoryKiB: 1 << 20, TimeCost: 4, CPUs: 4, AreaCipher: strings.Repeat("a", 100)})
		l.Tokens = append(l.Tokens, hostcrypto.Token{Type: hostcrypto.TokenTPM2, TPM2PCRs: []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}})
	}
	long := "/" + strings.Repeat("d", 1000)
	r.Volumes = []hostcrypto.Volume{{Mount: long, Role: hostcrypto.RoleData, Encryption: hostcrypto.EncHostFDE, Layers: []hostcrypto.Layer{l}}}
	r.Databases = []hostcrypto.Database{{Tech: hostcrypto.DBMongoDB, DataDir: long, NativeEncryption: hostcrypto.NativeOff, KeyManager: hostcrypto.KeyMgrNone, KeyFilePath: long,
		Settings: map[string]string{"a": strings.Repeat("v", 1000), "b": "-----BEGIN x"}}}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	res, err := StorageToResult(r, cryptopolicy.Default(), t0)
	if err != nil {
		t.Fatal(err)
	}
	forEachEngine(t, func(t *testing.T, s *cryptoinventory.Store) {
		in := Ingester{Store: s}
		if _, _, err := in.IngestStorage(context.Background(), Agent{ID: "a1", Name: "h"}, r, t0); err != nil {
			t.Fatalf("crowded report failed the refresh: %v", err)
		}
	})
	_ = res
}

func countActive(t *testing.T, s *cryptoinventory.Store, subtypes ...string) int {
	t.Helper()
	all, err := s.List(context.Background(), cryptoinventory.Filter{Scope: cryptoinventory.Scope{Tenant: ""}})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, a := range all {
		for _, st := range subtypes {
			if a.Subtype == st {
				n++
			}
		}
	}
	return n
}

func TestBluetoothAndStorageDoNotRetireEachOther(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *cryptoinventory.Store) {
		ctx := context.Background()
		in := Ingester{Store: s}
		agent := Agent{ID: "agent-9", Name: "box"}
		bt := report(btposture.StatusOK, bondOf('a', ip(8)))
		sr := storageReport(hostcrypto.StatusOK)
		step := func(label string, wantBT, wantVol int, fn func() cryptoinventory.Stats) cryptoinventory.Stats {
			st := fn()
			if got := countActive(t, s, "bt-adapter", "bt-bond"); got != wantBT {
				t.Errorf("%s: %d bluetooth assets, want %d", label, got, wantBT)
			}
			if got := countActive(t, s, SubtypeVolume); got != wantVol {
				t.Errorf("%s: %d volumes, want %d", label, got, wantVol)
			}
			return st
		}
		ingBT := func() cryptoinventory.Stats {
			_, st, err := in.Ingest(ctx, agent, bt, t0)
			if err != nil {
				t.Fatal(err)
			}
			return st
		}
		ingSt := func(r hostcrypto.Report, at time.Time) func() cryptoinventory.Stats {
			return func() cryptoinventory.Stats {
				_, st, err := in.IngestStorage(ctx, agent, r, at)
				if err != nil {
					t.Fatal(err)
				}
				return st
			}
		}
		step("bluetooth", 2, 0, ingBT)
		if st := step("storage", 2, 3, ingSt(sr, t0.Add(time.Minute))); st.Retired != 0 || st.RelationsRetired != 0 {
			t.Errorf("storage retired Bluetooth: %+v", st)
		}
		if st := step("bluetooth again", 2, 3, ingBT); st.Retired != 0 || st.RelationsRetired != 0 {
			t.Errorf("bluetooth retired storage: %+v", st)
		}
		// A storage run that drops /data retires that volume, its relation, nothing else.
		next := storageReport(hostcrypto.StatusOK)
		next.Volumes = next.Volumes[:1]
		next.Volumes = append(next.Volumes, hostcrypto.Volume{Mount: "/mnt/nfs", Role: hostcrypto.RoleNotLocal, Encryption: hostcrypto.EncUnknown})
		next.Databases = next.Databases[1:2]
		st := step("storage drops /data", 2, 2, ingSt(next, t0.Add(2*time.Minute)))
		if st.Retired != 3 || st.RelationsRetired != 1 { // volume /data, postgres and redis; the postgres stored_in link
			t.Errorf("drop run: %+v", st)
		}
		rels, _ := s.Relations(ctx, cryptoinventory.Scope{Tenant: ""}, "")
		pairs := 0
		for _, r := range rels {
			if r.Relation == cryptoinventory.RelPairedWith {
				pairs++
			}
		}
		if pairs != 1 {
			t.Errorf("the bond link must survive, %d paired_with", pairs)
		}
		// Partial storage retires nothing; disabled creates nothing new.
		part := storageReport(hostcrypto.StatusPartial)
		part.Volumes = nil
		part.Databases, part.Swaps, part.Kubernetes = nil, nil, nil
		if st := step("partial storage", 2, 2, ingSt(part, t0.Add(3*time.Minute))); st.Retired != 0 {
			t.Errorf("partial retired %+v", st)
		}
		if _, _, err := in.IngestStorage(ctx, agent, hostcrypto.Report{Status: hostcrypto.StatusDisabled}, t0); err != nil {
			t.Error(err)
		}
		if _, _, err := in.IngestStorage(ctx, agent, hostcrypto.Report{Status: "bogus"}, t0); err == nil {
			t.Error("an invalid report must be refused")
		}
	})
}

func TestStorageLeakMarkers(t *testing.T) {
	r := storageReport(hostcrypto.StatusOK)
	r.Databases[0].KeyFilePath = "/etc/mongo.key"
	res, err := StorageToResult(r, cryptopolicy.Default(), t0)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res)
	for _, marker := range []string{"SALTMARK", "DIGESTMARK", "TOKENBLOBMARK", "RECOVERYMARK"} {
		if strings.Contains(string(b), marker) {
			t.Errorf("%s reached the result", marker)
		}
	}
}

func TestCoversSecretsWildcards(t *testing.T) {
	for res, want := range map[string]bool{"secrets": true, "*.": true, "*.*": true, "*.apps": false, "configmaps": false} {
		if coversSecrets(res) != want {
			t.Errorf("%s: want %v", res, want)
		}
	}
}
