// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package actionsaws_test is the 1.8 proof for acting (W46-15, AWS leg): the
// two shipped AWS action types, crypto.key.enable_rotation and
// crypto.default_encryption.set, run end to end through a hub built from this
// checkout, against AWS's own emulator. The hub is the real binary; a TLS
// pass-through the harness runs sits between it and the emulator so the harness
// can count writes, park a call, change state behind the hub's back and bend one
// read. Everything else is the real code path: the HTTP API, the approval queue,
// the run store, the worker and the SDK clients the executors build.
//
// It runs on the emulator box, never in PR CI, and is skipped unless
// KK_LIVE_ACTIONS_AWS=1 (run.sh sets it after the emulator is up). The emulator
// is not real AWS: IAM, key policies, quotas and real accounts are not proven
// (see README.md).
package actionsaws_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	_ "modernc.org/sqlite"
)

const (
	region   = "us-east-1"
	typRot   = "crypto.key.enable_rotation"
	typEnc   = "crypto.default_encryption.set"
	runLimit = 4 * time.Minute
)

// ---- gate: only ever the emulator ----

type target struct {
	endpoint string // https://127.0.0.1:<port>
	host     string // 127.0.0.1:<port>
	caPath   string
	cfg      aws.Config
}

// requireEmulator refuses anything that is not AWS's emulator on loopback: the
// harness creates keys and buckets and the hub writes to them, so a mistaken
// real endpoint must stop here. The emulator answers /__admin/health; AWS does not.
func requireEmulator(t *testing.T) target {
	t.Helper()
	endpoint := os.Getenv("AWS_ENDPOINT_URL")
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		t.Fatalf("AWS_ENDPOINT_URL %q must be the emulator on loopback; refusing to run", endpoint)
	}
	caPath := os.Getenv("AWS_CA_BUNDLE")
	if caPath == "" {
		t.Fatal("AWS_CA_BUNDLE must name the emulator's CA")
	}
	resp, err := httpsClient(t, caPath).Get(endpoint + "/__admin/health")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%s/__admin/health did not answer as aws-emulator (%v); refusing to run", endpoint, err)
	}
	_ = resp.Body.Close()
	cfg, err := config.LoadDefaultConfig(context.Background(), config.WithRegion(region))
	if err != nil {
		t.Fatalf("aws config: %v", err)
	}
	return target{endpoint: endpoint, host: u.Host, caPath: caPath, cfg: cfg}
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ---- the emulator side ----

type estate struct {
	kms *kms.Client
	s3  *s3.Client

	keyRot, keyV1, keyK1, keyK2, keyRef, keyDef string // key ARNs
	bucketEnc, bucketV2                         string
}

func (e *estate) mkKey(t *testing.T, desc string) string {
	t.Helper()
	out, err := e.kms.CreateKey(context.Background(), &kms.CreateKeyInput{
		KeySpec: kmstypes.KeySpecSymmetricDefault, KeyUsage: kmstypes.KeyUsageTypeEncryptDecrypt,
		Description: aws.String("kkact-" + desc),
	})
	if err != nil {
		t.Fatalf("CreateKey %s: %v", desc, err)
	}
	return aws.ToString(out.KeyMetadata.Arn)
}

func (e *estate) mkBucket(t *testing.T, name string) string {
	t.Helper()
	ctx := context.Background()
	if _, err := e.s3.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(name)}); err != nil {
		t.Fatalf("CreateBucket %s: %v", name, err)
	}
	// An explicit AES256 rule: the plan refuses a bucket with no rule at all, and
	// real S3 has had this default since January 2023.
	e.putAES(t, name)
	return name
}

func (e *estate) putAES(t testing.TB, bucket string) {
	t.Helper()
	_, err := e.s3.PutBucketEncryption(context.Background(), &s3.PutBucketEncryptionInput{
		Bucket: aws.String(bucket),
		ServerSideEncryptionConfiguration: &s3types.ServerSideEncryptionConfiguration{Rules: []s3types.ServerSideEncryptionRule{{
			ApplyServerSideEncryptionByDefault: &s3types.ServerSideEncryptionByDefault{SSEAlgorithm: s3types.ServerSideEncryptionAes256}}}},
	})
	if err != nil {
		t.Fatalf("PutBucketEncryption %s: %v", bucket, err)
	}
}

// rotation reads a key's rotation setting straight from the emulator.
func (e *estate) rotation(t *testing.T, keyARN string) (on bool, days int) {
	t.Helper()
	out, err := e.kms.GetKeyRotationStatus(context.Background(), &kms.GetKeyRotationStatusInput{KeyId: aws.String(keyARN)})
	if err != nil {
		t.Fatalf("GetKeyRotationStatus: %v", err)
	}
	if out.RotationPeriodInDays != nil {
		days = int(*out.RotationPeriodInDays)
	}
	return out.KeyRotationEnabled, days
}

// encryption reads a bucket's default rule straight from the emulator.
func (e *estate) encryption(t *testing.T, bucket string) (alg, keyARN string, bucketKey bool) {
	t.Helper()
	out, err := e.s3.GetBucketEncryption(context.Background(), &s3.GetBucketEncryptionInput{Bucket: aws.String(bucket)})
	if err != nil || out.ServerSideEncryptionConfiguration == nil || len(out.ServerSideEncryptionConfiguration.Rules) == 0 {
		t.Fatalf("GetBucketEncryption %s: %v", bucket, err)
	}
	rule := out.ServerSideEncryptionConfiguration.Rules[0]
	if d := rule.ApplyServerSideEncryptionByDefault; d != nil {
		alg, keyARN = string(d.SSEAlgorithm), aws.ToString(d.KMSMasterKeyID)
	}
	return alg, keyARN, aws.ToBool(rule.BucketKeyEnabled)
}

// ---- the hub's database, read and (for one check) edited from outside ----

func openDB(t *testing.T, dir string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "kryptkeeper.db")+"?_pragma=busy_timeout(10000)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// verifying reports whether a run on the resource is in verifying right now.
func verifying(db *sql.DB, resource string) bool {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM action_runs WHERE state = 'verifying' AND resource_id = ?`, resource).Scan(&n); err != nil {
		return false // not lying is the safe side: verify would then pass and the check says so
	}
	return n > 0
}

// editPlan changes the stored plan of a pending proposal and leaves its hash
// as it was: an attacker with database access, or a bug, editing what an
// approver is about to approve.
func editPlan(db *sql.DB, id string) error {
	var raw string
	if err := db.QueryRow(`SELECT params_json FROM pending_actions WHERE id = ?`, id).Scan(&raw); err != nil {
		return err
	}
	var params map[string]any
	if err := json.Unmarshal([]byte(raw), &params); err != nil {
		return err
	}
	plan, ok := params["plan"].(map[string]any)
	if !ok {
		return fmt.Errorf("params have no plan")
	}
	after, ok := plan["after"].(map[string]any)
	if !ok {
		after = map[string]any{}
		plan["after"] = after
	}
	after["edited_by_harness"] = "yes"
	b, _ := json.Marshal(params)
	_, err := db.Exec(`UPDATE pending_actions SET params_json = ? WHERE id = ?`, string(b), id)
	return err
}

// ---- the test ----

func TestActionsOnTheEmulator(t *testing.T) {
	if why := os.Getenv("KK_ACTIONS_AWS_SKIP"); why != "" {
		// run.sh sets this when the emulator is not installed: every check is a
		// named SKIP and the run still exits 0.
		for _, c := range checkList {
			results.skip(c.id, why)
		}
		results.emit("not started: " + why)
		return
	}
	if os.Getenv("KK_LIVE_ACTIONS_AWS") != "1" {
		t.Skip("set KK_LIVE_ACTIONS_AWS=1 (see run.sh) to run against aws-emulator")
	}
	tg := requireEmulator(t)
	defer func() {
		results.emit(os.Getenv("KK_AWS_EMULATOR_VERSION"))
		if n := results.failures(); n > 0 && !t.Failed() {
			t.Errorf("%d checks did not pass", n)
		}
	}()
	results.skip("H01", "no executor ships in 1.8: RotateKeyOnDemand has no undo (D-383), so the registry does not hold crypto.key.rotate_now")
	results.skip("H02", "out of 1.8: no Vault action type ships; the OpenBao proof moves with that action type")

	// ---- A01: the emulator side ----
	creds, err := tg.cfg.Credentials.Retrieve(context.Background())
	if err != nil {
		t.Fatalf("emulator credentials: %v", err)
	}
	est := &estate{kms: kms.NewFromConfig(tg.cfg), s3: s3.NewFromConfig(tg.cfg, func(o *s3.Options) { o.UsePathStyle = true })}
	est.keyRot, est.keyV1, est.keyK1 = est.mkKey(t, "rot"), est.mkKey(t, "verify-fail"), est.mkKey(t, "kill-forward")
	est.keyK2, est.keyRef, est.keyDef = est.mkKey(t, "kill-rollback"), est.mkKey(t, "refusals"), est.mkKey(t, "default-key")
	suffix := randHex(4)
	est.bucketEnc, est.bucketV2 = est.mkBucket(t, "kkact-enc-"+suffix), est.mkBucket(t, "kkact-v2-"+suffix)
	allOff := true
	for _, k := range []string{est.keyRot, est.keyV1, est.keyK1, est.keyK2, est.keyRef} {
		if on, _ := est.rotation(t, k); on {
			allOff = false
		}
	}
	results.check("A01", allOff, "6 keys (rotation off) and 2 buckets (AES256 rule) created; emulator "+os.Getenv("KK_AWS_EMULATOR_VERSION"),
		"a fresh key already has rotation on; the prior-state checks would prove nothing")

	// ---- A02: hub on the proxy ----
	px := newProxy(t, tg)
	dir := t.TempDir()
	bin := buildHub(t, dir)
	ca, _ := os.ReadFile(tg.caPath)
	bundle := append(append([]byte{}, ca...), pemOf(px.srv.Certificate().Raw)...)
	bundlePath := filepath.Join(dir, "trust.pem")
	if err := os.WriteFile(bundlePath, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	identEnv, tokens := idents(t, [][2]string{{"alice", "pki-admin"}, {"bob", "pki-admin"}, {"agent", "mcp-agent"}})
	dataDir := filepath.Join(dir, "data")
	port := freePort(t)
	h := &hub{
		t: t, bin: bin, dir: dataDir, port: port, base: fmt.Sprintf("http://127.0.0.1:%d", port),
		logPath: filepath.Join(dir, "hub.log"), tokens: tokens,
		baseEnv: []string{
			"PATH=" + os.Getenv("PATH"), "HOME=" + dir,
			"APP_BOOTSTRAP_TOKEN=actions-live-bootstrap-token", "AUTH_MODE=bootstrap", "APP_CERTIFICATE_PROVIDER=ca", "KRYPTKEEPER_TLS_DISABLE=true",
			"APP_API_KEY_PEPPER=" + pepper, "APP_API_KEY_AUTH_ENABLED=true", "APP_API_KEYS_JSON=" + identEnv,
			"KRYPTKEEPER_KEYSTORE_PASSPHRASE=actions-live-keystore-32-bytes-long!", "APP_CREDENTIAL_STORE_PASSPHRASE=actions-live-cred-32-bytes-long!!!",
			"KRYPTKEEPER_DATA_DIR=" + dataDir, "APP_CA_FILE=" + filepath.Join(dataDir, "cas.json"), "APP_TEMPLATE_FILE=" + filepath.Join(dataDir, "templates.json"),
			"APP_CERTIFICATE_FILE=" + filepath.Join(dataDir, "certificates.json"), "APP_AUDIT_FILE=" + filepath.Join(dataDir, "audit.json"),
			"APP_CERTS_SUMMARY_FILE=" + filepath.Join(dataDir, "certs_summary.json"), "KRYPTKEEPER_BOOTSTRAP_CREATE_ROOT=true", "KRYPTKEEPER_CA_NAME=Actions Live Root",
			"APP_BIND_ADDR=127.0.0.1", fmt.Sprintf("PORT=%d", port),
			// The hub trusts the emulator's CA and the proxy's certificate, nothing else,
			// and gets no AWS environment, so it cannot reach a real account.
			"SSL_CERT_FILE=" + bundlePath,
			"KRYPTKEEPER_CRYPTO_SOURCE_ENDPOINT_ALLOW=" + px.host(),
			// The proof makes more runs than the default daily and open caps allow.
			"KRYPTKEEPER_ACTIONS_MAX_RUNS_PER_DAY=50", "KRYPTKEEPER_ACTIONS_MAX_OPEN_PER_SOURCE=50",
		},
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	h.start()
	t.Cleanup(func() {
		h.kill()
		if t.Failed() {
			t.Logf("hub log tail:\n%s", h.logTail(4000))
		}
	})
	db := openDB(t, dataDir)

	marker := "kkact-marker-" + randHex(12)
	px.watch(marker)
	readPayload := map[string]string{"access_key_id": creds.AccessKeyID, "secret_access_key": creds.SecretAccessKey, "session_token": creds.SessionToken}
	// The write credential carries a planted marker in a field the AWS path never
	// reads (client_secret is the Azure field). Whatever the product stores, logs,
	// audits or returns of this credential, the marker shows it.
	writePayload := map[string]string{"access_key_id": creds.AccessKeyID, "secret_access_key": creds.SecretAccessKey, "session_token": creds.SessionToken, "client_secret": marker}
	readRef := h.createCredential("actions-live-read", readPayload)
	writeRef := h.createCredential("actions-live-write", writePayload)
	src := h.createSource("actions-live", readRef, px.srv.URL)
	if s := h.refresh(src); s.Status != "ok" {
		results.fail("A02", fmt.Sprintf("source refresh ended %q (%s)", s.Status, s.ErrorClass))
		t.Fatalf("first refresh: %+v", s)
	}
	assets := h.assets()
	idOf := func(subtype, nativeOrName string) string {
		a := findAsset(assets, subtype, nativeOrName)
		if a == nil {
			results.fail("A02", "inventory has no "+subtype+" "+nativeOrName)
			t.Fatalf("asset %s %s not inventoried", subtype, nativeOrName)
		}
		return a.ID
	}
	aRot, aV1, aK1, aK2, aRef := idOf("aws-kms-key", est.keyRot), idOf("aws-kms-key", est.keyV1), idOf("aws-kms-key", est.keyK1), idOf("aws-kms-key", est.keyK2), idOf("aws-kms-key", est.keyRef)
	aEnc, aV2 := idOf("s3-bucket", est.bucketEnc), idOf("s3-bucket", est.bucketV2)
	results.pass("A02", fmt.Sprintf("endpoint is the harness proxy (%s); %d assets inventoried; the 8 target resources found", px.host(), len(assets)))

	// ---- A03: switch acting on through the API, with the second user ----
	status, body := h.patchSettings("alice", map[string]any{"tenant_enabled": true})
	pendingEnable := str(dig(asMap(body), "data", "pending_action_id"))
	okEnable := status == http.StatusAccepted && pendingEnable != ""
	if okEnable {
		if s, b := h.approve("bob", pendingEnable, ""); s != http.StatusOK && s != http.StatusAccepted {
			okEnable = false
			t.Logf("approve actions.enable: %d %s", s, b)
		}
	} else {
		t.Logf("tenant_enabled: %d %s", status, body)
	}
	s2, b2 := h.patchSettings("alice", map[string]any{"sources": []map[string]any{{
		"source_id": src, "write_credential_ref": writeRef, "default_key_ref": est.keyDef, "enabled": true,
	}}})
	if !results.check("A03", okEnable && s2 == http.StatusOK,
		"tenant switch needed a second approver (alice proposed, bob approved); write credential attached, default key set, source enabled",
		fmt.Sprintf("tenant_enabled %d, source settings %d %s", status, s2, b2)) {
		t.Fatal("acting could not be enabled; nothing after this is meaningful")
	}

	e := &scenario{t: t, h: h, px: px, est: est, db: db}

	// ---- B: enable_rotation, the whole round trip ----
	mark := px.mark()
	hash, st, body := h.dryRun("alice", aRot, typRot)
	rotOn, _ := est.rotation(t, est.keyRot)
	results.check("B01", st == http.StatusOK && hash != "" && px.anyWritesSince(mark) == 0 && !rotOn,
		"dry run answered 200 with plan hash "+short(hash)+"; 0 writes forwarded; key still off",
		fmt.Sprintf("status %d hash %q writes %d key_on=%v body=%s", st, hash, px.anyWritesSince(mark), rotOn, trunc(body)))
	prop := h.propose("alice", aRot, typRot)
	rotOn, _ = est.rotation(t, est.keyRot)
	results.check("B02", prop.Status == http.StatusCreated && prop.ID != "" && prop.Hash != "" && px.anyWritesSince(mark) == 0 && !rotOn,
		"proposal "+prop.ID+" filed by alice with plan hash "+short(prop.Hash)+"; 0 writes, key still off",
		fmt.Sprintf("status %d id %q hash %q writes %d key_on=%v body=%s", prop.Status, prop.ID, prop.Hash, px.anyWritesSince(mark), rotOn, trunc(prop.Body)))
	run1 := e.approveToRun("bob", prop)
	rotOn, days := est.rotation(t, est.keyRot)
	n, ops := px.writesSince(mark, keyID(est.keyRot))
	b03 := run1.State == "done" && run1.Verify != nil && run1.Verify.OK && rotOn && n == 1
	results.check("B03", b03,
		fmt.Sprintf("bob approved with the plan hash; %s; key rotating every %d days; write ops %v", run1, days, ops),
		fmt.Sprintf("%s; key_on=%v writes=%v", run1, rotOn, ops))
	if b03 {
		run1u := e.undoRun("alice", "bob", run1.ID)
		rotOn, _ = est.rotation(t, est.keyRot)
		results.check("B04", run1u.State == "done" && !rotOn,
			fmt.Sprintf("undo is a new proposal (alice) approved by bob; %s; key rotation is off again", run1u),
			fmt.Sprintf("%s; key_on=%v", run1u, rotOn))
	} else {
		results.fail("B04", "skipped because B03 failed")
	}

	// ---- C: default_encryption.set ----
	mark = px.mark()
	hash, st, body = h.dryRun("alice", aEnc, typEnc)
	alg, _, _ := est.encryption(t, est.bucketEnc)
	results.check("C01", st == http.StatusOK && hash != "" && px.anyWritesSince(mark) == 0 && alg == "AES256",
		"dry run answered 200 with plan hash "+short(hash)+"; 0 writes; bucket still AES256",
		fmt.Sprintf("status %d hash %q writes %d alg %s body=%s", st, hash, px.anyWritesSince(mark), alg, trunc(body)))
	propE := h.propose("alice", aEnc, typEnc)
	runE := e.approveToRun("bob", propE)
	alg, kARN, _ := est.encryption(t, est.bucketEnc)
	n, ops = px.writesSince(mark, est.bucketEnc)
	c02 := runE.State == "done" && runE.Verify != nil && runE.Verify.OK && alg == "aws:kms" && kARN == est.keyDef && n == 1
	results.check("C02", c02,
		fmt.Sprintf("proposal %s approved by bob; %s; bucket default is aws:kms on the chosen key; write ops %v", propE.ID, runE, ops),
		fmt.Sprintf("propose %d %s; %s; alg=%s key=%s writes=%v", propE.Status, trunc(propE.Body), runE, alg, kARN, ops))
	if c02 {
		runEu := e.undoRun("alice", "bob", runE.ID)
		alg, kARN, bk := est.encryption(t, est.bucketEnc)
		results.check("C03", runEu.State == "done" && alg == "AES256" && kARN == "" && !bk,
			fmt.Sprintf("undo approved by bob; %s; bucket default is AES256 again", runEu),
			fmt.Sprintf("%s; alg=%s key=%q bucket_key=%v", runEu, alg, kARN, bk))
	} else {
		results.fail("C03", "skipped because C02 failed")
	}

	// ---- D01: verify disagrees, the undo has real work ----
	px.setLie(keyID(est.keyV1), func() bool { return verifying(db, est.keyV1) })
	mark = px.mark()
	propV1 := h.propose("alice", aV1, typRot)
	runV1 := e.approveToRun("bob", propV1)
	bentV1 := px.lied() // read before setLie resets the counter
	px.setLie("", nil)
	rotOn, _ = est.rotation(t, est.keyV1)
	n, ops = px.writesSince(mark, keyID(est.keyV1))
	mm := []string(nil)
	if runV1.Verify != nil {
		mm = runV1.Verify.Mismatches
	}
	results.check("D01", runV1.State == "rolled_back" && runV1.ErrorClass == "verify_failed" && runV1.Verify != nil && !runV1.Verify.OK && !rotOn && slices.Equal(ops, []string{"EnableKeyRotation", "DisableKeyRotation"}),
		fmt.Sprintf("the harness bent %d verify reads to say disabled while the key really was on; %s; mismatches %v; writes %v; key is off", bentV1, runV1, mm, ops),
		fmt.Sprintf("%s; mismatches %v; key_on=%v writes=%v lied=%d (the emulator may not return a next rotation date or a period)", runV1, mm, rotOn, ops, bentV1))

	// ---- D02: a second client puts the old default back before verify ----
	hooked := false
	px.setOnWrite(func(op, res string) {
		if op == "PUT:encryption" && res == est.bucketV2 && !hooked {
			hooked = true
			est.putAES(t, est.bucketV2) // the plan's Before state, exactly
		}
	})
	mark = px.mark()
	propV2 := h.propose("alice", aV2, typEnc)
	runV2 := e.approveToRun("bob", propV2)
	px.setOnWrite(nil)
	alg, kARN, _ = est.encryption(t, est.bucketV2)
	n, ops = px.writesSince(mark, est.bucketV2)
	mm = nil
	if runV2.Verify != nil {
		mm = runV2.Verify.Mismatches
	}
	results.check("D02", hooked && runV2.State == "rolled_back" && runV2.ErrorClass == "verify_failed" && runV2.Verify != nil && !runV2.Verify.OK && alg == "AES256" && kARN == "",
		fmt.Sprintf("a second client reset the default after the hub's write; %s; mismatches %v; bucket is AES256; the undo found the prior state already in place (hub writes %d)", runV2, mm, n),
		fmt.Sprintf("hooked=%v %s; mismatches %v; alg=%s key=%q", hooked, runV2, mm, alg, kARN))

	// ---- E01: the kill switch while a forward step is parked ----
	propK1 := h.propose("alice", aK1, typRot)
	mark = px.mark()
	px.armHold("GetKeyRotationStatus") // the first call of the first step
	st, body = h.approve("bob", propK1.ID, propK1.Hash)
	runK1ID := runIDIn(body)
	parked := runK1ID != "" && px.waitHeld(90*time.Second)
	px.disarmHold()
	h.kill() // the held call is dropped here, never forwarded
	h.start("KRYPTKEEPER_ACTIONS_DISABLED=true")
	runK1, done := h.waitRun(runK1ID, runLimit)
	rotOn, _ = est.rotation(t, est.keyK1)
	n, _ = px.writesSince(mark, keyID(est.keyK1))
	results.check("E01", parked && done && runK1.State == "rolled_back" && runK1.ErrorClass == "kill_switch" && len(runK1.Steps) == 0 && n == 0 && !rotOn,
		fmt.Sprintf("the first step was parked at the provider, the hub killed and restarted with KRYPTKEEPER_ACTIONS_DISABLED=true; %s; 0 writes forwarded; key still off", runK1),
		fmt.Sprintf("approve %d parked=%v done=%v %s; writes=%d key_on=%v", st, parked, done, runK1, n, rotOn))

	// ---- E02: with the switch set, nothing new starts ----
	pr := h.propose("alice", aRef, typRot)
	_, sbody := h.call("alice", http.MethodGet, "/actions/settings", nil)
	ks, _ := dig(asMap(sbody), "data", "settings", "kill_switch").(bool)
	if !ks {
		ks, _ = dig(asMap(sbody), "data", "kill_switch").(bool)
	}
	results.check("E02", pr.Status == http.StatusConflict && strings.Contains(string(pr.Body), "not_enabled") && ks,
		"a new proposal answers 409 not_enabled while the hub runs with the switch set; GET /actions/settings reports kill_switch true",
		fmt.Sprintf("propose %d %s; kill_switch=%v; settings=%s", pr.Status, trunc(pr.Body), ks, trunc(sbody)))

	// ---- E03: the switch is set while a run is rolling back ----
	h.kill()
	h.start() // back to normal
	px.setLie(keyID(est.keyK2), func() bool { return verifying(db, est.keyK2) })
	mark = px.mark()
	propK2 := h.propose("alice", aK2, typRot)
	px.armHold("DisableKeyRotation") // the undo's write
	st, body = h.approve("bob", propK2.ID, propK2.Hash)
	runK2ID := runIDIn(body)
	parked = runK2ID != "" && px.waitHeld(5*time.Minute)
	px.disarmHold()
	px.setLie("", nil)
	mid, _ := h.run(runK2ID)
	onMid, _ := est.rotation(t, est.keyK2)
	h.kill()
	h.start("KRYPTKEEPER_ACTIONS_DISABLED=true")
	runK2, done := h.waitRun(runK2ID, runLimit)
	rotOn, _ = est.rotation(t, est.keyK2)
	n, ops = px.writesSince(mark, keyID(est.keyK2))
	results.check("E03", parked && mid.State == "rolling_back" && onMid && done && runK2.State == "rolled_back" && !rotOn && slices.Equal(ops, []string{"EnableKeyRotation", "DisableKeyRotation"}),
		fmt.Sprintf("verify failed, the undo write was parked while the key was still on, the hub was restarted with the switch set; %s; the rollback finished and the key is off; writes %v", runK2, ops),
		fmt.Sprintf("approve %d parked=%v mid={%s} key_on_at_park=%v; final %s done=%v key_on=%v writes=%v", st, parked, mid, onMid, runK2, done, rotOn, ops))
	h.kill()
	h.start()

	// ---- F: refusals, each leaving nothing behind ----
	runsBefore, wmark := h.runCount(), px.mark()
	hashOld, _, _ := h.dryRun("alice", aRef, typRot)
	time.Sleep(50 * time.Millisecond)
	p1 := h.propose("alice", aRef, typRot)
	if p1.ID == "" || p1.Hash == "" || p1.Hash == hashOld {
		t.Fatalf("refusal setup: proposal %d %s (old hash %q new %q)", p1.Status, trunc(p1.Body), hashOld, p1.Hash)
	}
	s, b := h.approve("alice", p1.ID, p1.Hash)
	results.check("F01", s == http.StatusForbidden, "alice approving her own proposal answers 403: "+errCode(b), fmt.Sprintf("status %d %s", s, trunc(b)))
	s, b = h.approve("agent", p1.ID, p1.Hash)
	results.check("F02", s == http.StatusForbidden, "the mcp-agent role approving answers 403: "+errCode(b), fmt.Sprintf("status %d %s", s, trunc(b)))
	sStale, bStale := h.approve("bob", p1.ID, hashOld)
	sNone, bNone := h.approve("bob", p1.ID, "")
	results.check("F03", sStale == http.StatusConflict && sNone == http.StatusBadRequest,
		fmt.Sprintf("bob presenting the hash of an earlier dry run answers 409 (%s); presenting none answers 400 (%s)", errCode(bStale), errCode(bNone)),
		fmt.Sprintf("stale hash %d %s; no hash %d %s", sStale, trunc(bStale), sNone, trunc(bNone)))
	st1 := h.pendingStatus(p1.ID)
	rotOn, _ = est.rotation(t, est.keyRef)
	untouched1 := st1 == "pending" && h.runCount() == runsBefore && px.anyWritesSince(wmark) == 0 && !rotOn
	_, _ = h.reject("bob", p1.ID)

	p2 := h.propose("alice", aRef, typRot)
	editErr := editPlan(db, p2.ID)
	s, b = h.approve("bob", p2.ID, p2.Hash)
	results.check("F04", editErr == nil && s == http.StatusConflict,
		"after the stored plan was edited (hash left alone), bob presenting the original hash answers 409: "+errCode(b),
		fmt.Sprintf("edit error %v; status %d %s", editErr, s, trunc(b)))
	st2 := h.pendingStatus(p2.ID)
	rotOn, _ = est.rotation(t, est.keyRef)
	untouched2 := st2 == "pending" && h.runCount() == runsBefore && px.anyWritesSince(wmark) == 0 && !rotOn
	_, _ = h.reject("bob", p2.ID)
	results.check("F05", untouched1 && untouched2,
		fmt.Sprintf("after each refusal the proposal was still pending, runs stayed at %d, 0 writes were forwarded, the key is off", runsBefore),
		fmt.Sprintf("p1 %s untouched=%v; p2 %s untouched=%v (runs now %d, were %d, writes %d)", st1, untouched1, st2, untouched2, h.runCount(), runsBefore, px.anyWritesSince(wmark)))

	// ---- G: the leak check ----
	leakCheck(t, h, px, tg, marker, creds.SecretAccessKey, []string{run1.ID, runV1.ID, runK2.ID})
}

// scenario carries what the run helpers need.
type scenario struct {
	t   *testing.T
	h   *hub
	px  *proxy
	est *estate
	db  *sql.DB
}

// approveToRun approves a proposal with its plan hash and waits for the run.
func (e *scenario) approveToRun(approver string, p proposal) runView {
	e.t.Helper()
	if p.ID == "" {
		e.t.Fatalf("no proposal to approve: status %d %s", p.Status, trunc(p.Body))
	}
	st, body := e.h.approve(approver, p.ID, p.Hash)
	id := runIDIn(body)
	if (st != http.StatusOK && st != http.StatusAccepted) || id == "" {
		return runView{State: fmt.Sprintf("approve answered %d %s", st, trunc(body))}
	}
	v, _ := e.h.waitRun(id, runLimit)
	return v
}

// undoRun files the undo proposal for a done run, has the second user approve
// it, and waits for the undo's own run.
func (e *scenario) undoRun(proposer, approver, runID string) runView {
	e.t.Helper()
	st, body := e.h.call(proposer, http.MethodPost, "/actions/runs/"+runID+"/undo", nil)
	pid := str(dig(asMap(body), "data", "pending_action_id"))
	hash := str(dig(asMap(body), "data", "plan_hash"))
	if st != http.StatusCreated || pid == "" {
		return runView{State: fmt.Sprintf("undo proposal answered %d %s", st, trunc(body))}
	}
	return e.approveToRun(approver, proposal{ID: pid, Hash: hash, Status: st, Body: body})
}

func pemOf(der []byte) []byte {
	return []byte("-----BEGIN CERTIFICATE-----\n" + wrap64(base64.StdEncoding.EncodeToString(der)) + "\n-----END CERTIFICATE-----\n")
}

func wrap64(s string) string {
	var b strings.Builder
	for len(s) > 64 {
		b.WriteString(s[:64])
		b.WriteByte('\n')
		s = s[64:]
	}
	b.WriteString(s)
	return b.String()
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12] + "..."
	}
	return s
}

func trunc(b []byte) string {
	s := string(b)
	if len(s) > 240 {
		s = s[:240] + "..."
	}
	return s
}

// errCode names a refusal as the hub's error envelope states it: the "error"
// code and the start of the message.
func errCode(b []byte) string {
	m := asMap(b)
	if c := str(m["error"]); c != "" {
		msg := str(m["message"])
		if len(msg) > 80 {
			msg = msg[:80] + "..."
		}
		return c + " (" + msg + ")"
	}
	return trunc(b)
}

// walkFiles reads every regular file under dir except the hub binary.
func walkFiles(dir string) (names []string, data map[string][]byte, err error) {
	data = map[string][]byte{}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return werr
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		data[p] = b
		names = append(names, p)
		return nil
	})
	return names, data, err
}

// leakCheck is the G group. The needles are the planted marker in three
// spellings and the emulator credential's real secret access key. The same
// scans must find known strings (the positive controls), or a clean result
// proves nothing.
func leakCheck(t *testing.T, h *hub, px *proxy, tg target, marker, secretKey string, knownRuns []string) {
	t.Helper()
	needles := []string{marker, base64.StdEncoding.EncodeToString([]byte(marker)), hex.EncodeToString([]byte(marker))}
	if len(secretKey) >= 16 {
		needles = append(needles, secretKey)
	}
	hits := func(hay []byte) []string {
		var out []string
		for i, n := range needles {
			if bytes.Contains(hay, []byte(n)) {
				out = append(out, []string{"marker", "marker(base64)", "marker(hex)", "secret access key"}[min(i, 3)])
			}
		}
		return out
	}

	// Collect what the product answers for the places a secret could ride along.
	h.call("alice", http.MethodGet, "/credentials", nil)
	h.call("alice", http.MethodGet, "/actions/settings", nil)
	h.call("alice", http.MethodGet, "/pending-actions", nil)
	_, runsBody := h.call("alice", http.MethodGet, "/actions/runs?limit=200", nil)
	var runList struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(runsBody, &runList)
	for _, r := range runList.Data {
		h.call("alice", http.MethodGet, "/actions/runs/"+r.ID, nil) // the detail view carries the plan
	}
	audit := h.auditDump()
	api := h.captured()
	h.kill() // let the database settle before the raw read
	names, files, ferr := walkFiles(h.dir)
	logb, _ := os.ReadFile(h.logPath)

	var dbHits []string
	for p, b := range files {
		if x := hits(b); len(x) > 0 {
			dbHits = append(dbHits, filepath.Base(p)+":"+strings.Join(x, "+"))
		}
	}
	results.check("G01", ferr == nil && len(dbHits) == 0 && len(names) > 3,
		fmt.Sprintf("%d files under the data directory scanned as raw bytes (database, -wal, key and CA files): no hit", len(names)),
		fmt.Sprintf("walk error %v; files %d; hits %v", ferr, len(names), dbHits))
	results.check("G02", len(audit) > 0 && len(hits(audit)) == 0,
		fmt.Sprintf("%d bytes of audit rows (every page of GET /audit) scanned: no hit", len(audit)),
		fmt.Sprintf("audit bytes %d; hits %v", len(audit), hits(audit)))
	results.check("G03", len(hits(api)) == 0 && px.needleHits() == 0,
		fmt.Sprintf("%d bytes of API answers (runs with plans, pending actions, settings, credential list, every response of this run) scanned: no hit; the marker was never sent to the provider", len(api)),
		fmt.Sprintf("api hits %v; marker seen in provider traffic %d times", hits(api), px.needleHits()))
	results.check("G04", len(logb) > 0 && len(hits(logb)) == 0,
		fmt.Sprintf("%d bytes of hub log scanned: no hit", len(logb)),
		fmt.Sprintf("log bytes %d; hits %v", len(logb), hits(logb)))

	// Positive controls.
	var allFiles []byte
	for _, p := range names {
		allFiles = append(allFiles, files[p]...)
	}
	runKnown := ""
	for _, id := range knownRuns {
		if id != "" {
			runKnown = id
			break
		}
	}
	credName := bytes.Contains(allFiles, []byte("actions-live-write"))
	runInDB := runKnown != "" && bytes.Contains(allFiles, []byte(runKnown))
	runInAPI := runKnown != "" && bytes.Contains(api, []byte(runKnown))
	auditAct := bytes.Contains(audit, []byte("action.approve")) || bytes.Contains(audit, []byte("action.propose"))
	logRun := runKnown != "" && bytes.Contains(logb, []byte(runKnown))
	writes := px.anyWritesSince(0)
	results.check("G05", credName && runInDB && runInAPI && auditAct && writes > 0,
		fmt.Sprintf("the write credential row exists in the store, %d writes were made under it, and the scanners found a known run id in the database and API answers and an action audit row (run id in the hub log: %v)", writes, logRun),
		fmt.Sprintf("credential name in db=%v; run %q in db=%v api=%v; action audit row=%v; writes=%d", credName, runKnown, runInDB, runInAPI, auditAct, writes))
}
