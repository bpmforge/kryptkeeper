// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package cryptoposture_aws_live_test drives the crypto inventory (W41) end to
// end against AWS's own emulator: it creates one resource per service with the
// real AWS SDK, runs a hub built from this checkout, connects the emulator as a
// source through the hub API and checks assets, relations, findings, reruns,
// retirement and the partial-refresh rule. It runs on the emulator box (the
// Surface), never in pull request CI. Skipped unless KK_LIVE_CRYPTO_AWS=1.
package cryptoposture_aws_live_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	dynamotypes "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/efs"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
)

const (
	region    = "us-east-1"
	hubToken  = "crypto-posture-live-token"
	marker    = "kklive"
	pollEvery = 500 * time.Millisecond
)

// ---- gate: only ever the emulator ----

type target struct {
	endpoint string // https://127.0.0.1:<port>
	host     string // 127.0.0.1:<port>
	caPath   string
	cfg      aws.Config
}

// requireEmulator refuses anything that is not AWS's emulator on loopback: the
// harness creates and deletes resources, so a mistaken real endpoint must stop
// here. The emulator answers /__admin/health; AWS does not.
func requireEmulator(t *testing.T) target {
	t.Helper()
	if os.Getenv("KK_LIVE_CRYPTO_AWS") != "1" {
		t.Skip("set KK_LIVE_CRYPTO_AWS=1 (see run.sh) to run against aws-emulator")
	}
	endpoint := os.Getenv("AWS_ENDPOINT_URL")
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		t.Fatalf("AWS_ENDPOINT_URL %q must be the emulator on loopback; refusing to run", endpoint)
	}
	caPath := os.Getenv("AWS_CA_BUNDLE")
	if caPath == "" {
		t.Fatal("AWS_CA_BUNDLE must name the emulator's CA")
	}
	client := httpsClient(t, caPath)
	resp, err := client.Get(endpoint + "/__admin/health")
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

func httpsClient(t *testing.T, caPath string) *http.Client {
	t.Helper()
	raw, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		t.Fatalf("%s holds no certificate", caPath)
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
}

// ---- the emulator side: one resource per service ----

type estate struct {
	cmk, noRotation, signing string // key ids
	bucketKMS, bucketS3      string
	bucketPlain              string
	volumeKMS, volumePlain   string
	dbKMS                    string
	tableOwned, tableKMS     string
	secretKMS, secretDefault string
	queueKMS, queueManaged   string
	topicKMS, topicPlain     string
	fsKMS                    string
	arns                     map[string]string // name -> ARN or id the hub should report
}

func seed(t *testing.T, tg target) *estate {
	t.Helper()
	ctx := context.Background()
	e := &estate{arns: map[string]string{}}
	k := kms.NewFromConfig(tg.cfg)
	mk := func(spec kmstypes.KeySpec, usage kmstypes.KeyUsageType, desc string) string {
		out, err := k.CreateKey(ctx, &kms.CreateKeyInput{KeySpec: spec, KeyUsage: usage, Description: aws.String(desc)})
		if err != nil {
			t.Fatalf("CreateKey %s: %v", desc, err)
		}
		return aws.ToString(out.KeyMetadata.Arn)
	}
	e.cmk = mk(kmstypes.KeySpecSymmetricDefault, kmstypes.KeyUsageTypeEncryptDecrypt, marker+"-cmk")
	if _, err := k.EnableKeyRotation(ctx, &kms.EnableKeyRotationInput{KeyId: aws.String(e.cmk)}); err != nil {
		t.Fatalf("EnableKeyRotation: %v", err)
	}
	e.noRotation = mk(kmstypes.KeySpecSymmetricDefault, kmstypes.KeyUsageTypeEncryptDecrypt, marker+"-norot")
	e.signing = mk(kmstypes.KeySpecRsa2048, kmstypes.KeyUsageTypeSignVerify, marker+"-sign")
	for name, arn := range map[string]string{marker + "-app": e.cmk, marker + "-norot": e.noRotation, marker + "-sign": e.signing} {
		if _, err := k.CreateAlias(ctx, &kms.CreateAliasInput{AliasName: aws.String("alias/" + name), TargetKeyId: aws.String(arn)}); err != nil {
			t.Fatalf("CreateAlias %s: %v", name, err)
		}
	}

	s := s3.NewFromConfig(tg.cfg, func(o *s3.Options) { o.UsePathStyle = true })
	bucket := func(name string, rule *s3types.ServerSideEncryptionByDefault) string {
		if _, err := s.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(name)}); err != nil {
			t.Fatalf("CreateBucket %s: %v", name, err)
		}
		switch {
		case rule != nil:
			_, err := s.PutBucketEncryption(ctx, &s3.PutBucketEncryptionInput{Bucket: aws.String(name), ServerSideEncryptionConfiguration: &s3types.ServerSideEncryptionConfiguration{
				Rules: []s3types.ServerSideEncryptionRule{{ApplyServerSideEncryptionByDefault: rule}}}})
			if err != nil {
				t.Fatalf("PutBucketEncryption %s: %v", name, err)
			}
		default:
			if _, err := s.DeleteBucketEncryption(ctx, &s3.DeleteBucketEncryptionInput{Bucket: aws.String(name)}); err != nil {
				t.Logf("KNOWN: the emulator cannot remove default encryption from %s (%v); the unencrypted-bucket finding is not provable here", name, err)
			}
		}
		return name
	}
	e.bucketKMS = bucket(marker+"-kms", &s3types.ServerSideEncryptionByDefault{SSEAlgorithm: s3types.ServerSideEncryptionAwsKms, KMSMasterKeyID: aws.String(e.cmk)})
	e.bucketS3 = bucket(marker+"-s3", &s3types.ServerSideEncryptionByDefault{SSEAlgorithm: s3types.ServerSideEncryptionAes256})
	e.bucketPlain = bucket(marker+"-plain", nil)

	c := ec2.NewFromConfig(tg.cfg)
	vol := func(encrypted bool, key string) string {
		in := &ec2.CreateVolumeInput{AvailabilityZone: aws.String(region + "a"), Size: aws.Int32(1), Encrypted: aws.Bool(encrypted)}
		if key != "" {
			in.KmsKeyId = aws.String(key)
		}
		out, err := c.CreateVolume(ctx, in)
		if err != nil {
			t.Fatalf("CreateVolume: %v", err)
		}
		return aws.ToString(out.VolumeId)
	}
	e.volumeKMS, e.volumePlain = vol(true, e.cmk), vol(false, "")

	r := rds.NewFromConfig(tg.cfg)
	if _, err := r.CreateDBInstance(ctx, &rds.CreateDBInstanceInput{
		DBInstanceIdentifier: aws.String(marker + "-db"), DBInstanceClass: aws.String("db.t3.micro"), Engine: aws.String("postgres"),
		MasterUsername: aws.String("kk"), MasterUserPassword: aws.String("kk-live-" + time.Now().Format("150405")), AllocatedStorage: aws.Int32(20),
		StorageEncrypted: aws.Bool(true), KmsKeyId: aws.String(e.cmk),
	}); err != nil {
		t.Fatalf("CreateDBInstance: %v", err)
	}
	e.dbKMS = marker + "-db"

	d := dynamodb.NewFromConfig(tg.cfg)
	table := func(name string, sse *dynamotypes.SSESpecification) string {
		_, err := d.CreateTable(ctx, &dynamodb.CreateTableInput{
			TableName: aws.String(name), BillingMode: dynamotypes.BillingModePayPerRequest, SSESpecification: sse,
			AttributeDefinitions: []dynamotypes.AttributeDefinition{{AttributeName: aws.String("id"), AttributeType: dynamotypes.ScalarAttributeTypeS}},
			KeySchema:            []dynamotypes.KeySchemaElement{{AttributeName: aws.String("id"), KeyType: dynamotypes.KeyTypeHash}},
		})
		if err != nil {
			t.Fatalf("CreateTable %s: %v", name, err)
		}
		return name
	}
	e.tableOwned = table(marker+"-owned", nil)
	e.tableKMS = table(marker+"-kmstable", &dynamotypes.SSESpecification{Enabled: aws.Bool(true), SSEType: dynamotypes.SSETypeKms, KMSMasterKeyId: aws.String(e.cmk)})

	sm := secretsmanager.NewFromConfig(tg.cfg)
	secret := func(name, key string) string {
		in := &secretsmanager.CreateSecretInput{Name: aws.String(name), SecretString: aws.String("kk-live-placeholder")}
		if key != "" {
			in.KmsKeyId = aws.String(key)
		}
		out, err := sm.CreateSecret(ctx, in)
		if err != nil {
			t.Fatalf("CreateSecret %s: %v", name, err)
		}
		return aws.ToString(out.ARN)
	}
	e.secretKMS, e.secretDefault = secret(marker+"-secret-kms", e.cmk), secret(marker+"-secret-default", "")

	q := sqs.NewFromConfig(tg.cfg)
	queue := func(name string, attrs map[string]string) string {
		out, err := q.CreateQueue(ctx, &sqs.CreateQueueInput{QueueName: aws.String(name), Attributes: attrs})
		if err != nil {
			t.Fatalf("CreateQueue %s: %v", name, err)
		}
		return aws.ToString(out.QueueUrl)
	}
	e.queueKMS = queue(marker+"-q-kms", map[string]string{"KmsMasterKeyId": e.cmk})
	e.queueManaged = queue(marker+"-q-managed", map[string]string{"SqsManagedSseEnabled": "true"})

	n := sns.NewFromConfig(tg.cfg)
	topic := func(name string, attrs map[string]string) string {
		out, err := n.CreateTopic(ctx, &sns.CreateTopicInput{Name: aws.String(name), Attributes: attrs})
		if err != nil {
			t.Fatalf("CreateTopic %s: %v", name, err)
		}
		return aws.ToString(out.TopicArn)
	}
	e.topicKMS = topic(marker+"-t-kms", map[string]string{"KmsMasterKeyId": e.cmk})
	e.topicPlain = topic(marker+"-t-plain", nil)

	f := efs.NewFromConfig(tg.cfg)
	fs, err := f.CreateFileSystem(ctx, &efs.CreateFileSystemInput{CreationToken: aws.String(marker + "-fs"), Encrypted: aws.Bool(true), KmsKeyId: aws.String(e.cmk)})
	if err != nil {
		t.Fatalf("CreateFileSystem: %v", err)
	}
	e.fsKMS = aws.ToString(fs.FileSystemId)
	t.Cleanup(func() { cleanup(tg, e) })
	return e
}

// cleanup removes what the harness made; the emulator is throwaway, so this is
// best effort and silent.
func cleanup(tg target, e *estate) {
	ctx := context.Background()
	s := s3.NewFromConfig(tg.cfg, func(o *s3.Options) { o.UsePathStyle = true })
	for _, b := range []string{e.bucketKMS, e.bucketS3, e.bucketPlain} {
		_, _ = s.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(b)})
	}
	c := ec2.NewFromConfig(tg.cfg)
	for _, v := range []string{e.volumeKMS, e.volumePlain} {
		_, _ = c.DeleteVolume(ctx, &ec2.DeleteVolumeInput{VolumeId: aws.String(v)})
	}
	d := dynamodb.NewFromConfig(tg.cfg)
	for _, name := range []string{e.tableOwned, e.tableKMS} {
		_, _ = d.DeleteTable(ctx, &dynamodb.DeleteTableInput{TableName: aws.String(name)})
	}
	q := sqs.NewFromConfig(tg.cfg)
	for _, u := range []string{e.queueKMS, e.queueManaged} {
		_, _ = q.DeleteQueue(ctx, &sqs.DeleteQueueInput{QueueUrl: aws.String(u)})
	}
	n := sns.NewFromConfig(tg.cfg)
	for _, a := range []string{e.topicKMS, e.topicPlain} {
		_, _ = n.DeleteTopic(ctx, &sns.DeleteTopicInput{TopicArn: aws.String(a)})
	}
	k := kms.NewFromConfig(tg.cfg)
	for _, id := range []string{e.cmk, e.noRotation, e.signing} {
		_, _ = k.ScheduleKeyDeletion(ctx, &kms.ScheduleKeyDeletionInput{KeyId: aws.String(id), PendingWindowInDays: aws.Int32(7)})
	}
}

// ---- a proxy that can refuse one service, and records every Host it sees ----

type refusingProxy struct {
	srv     *httptest.Server
	denyEFS atomic.Bool
	mu      sync.Mutex
	hosts   map[string]int
}

func newProxy(t *testing.T, tg target) *refusingProxy {
	t.Helper()
	upstream, _ := url.Parse(tg.endpoint)
	rp := httputil.NewSingleHostReverseProxy(upstream)
	rp.Transport = httpsClient(t, tg.caPath).Transport
	p := &refusingProxy{hosts: map[string]int{}}
	p.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.hosts[r.Host]++
		p.mu.Unlock()
		if p.denyEFS.Load() && strings.Contains(r.Header.Get("Authorization"), "/elasticfilesystem/") {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("x-amzn-ErrorType", "AccessDeniedException")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"ErrorCode":"AccessDeniedException","Message":"refused by the harness"}`)
			return
		}
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

// ---- the hub ----

type hub struct {
	base string
	cmd  *exec.Cmd
}

func startHub(t *testing.T, tg target, proxy *refusingProxy) *hub {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "kryptkeeper")
	build := exec.Command("go", "build", "-o", bin, "./cmd/kryptkeeper")
	build.Dir = repoRoot(t)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build hub: %v\n%s", err, out)
	}
	// The hub trusts the emulator's CA and the proxy's certificate, nothing else.
	ca, _ := os.ReadFile(tg.caPath)
	bundle := append(append([]byte{}, ca...), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxy.srv.Certificate().Raw})...)
	bundlePath := filepath.Join(dir, "trust.pem")
	if err := os.WriteFile(bundlePath, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	proxyHost := strings.TrimPrefix(proxy.srv.URL, "https://")
	cmd := exec.Command(bin)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + dir,
		"APP_BOOTSTRAP_TOKEN=" + hubToken, "AUTH_MODE=bootstrap", "APP_CERTIFICATE_PROVIDER=ca", "KRYPTKEEPER_TLS_DISABLE=true",
		"KRYPTKEEPER_KEYSTORE_PASSPHRASE=crypto-posture-live-keystore-32bytes!", "APP_CREDENTIAL_STORE_PASSPHRASE=crypto-posture-live-cred-32-bytes!!!",
		"KRYPTKEEPER_DATA_DIR=" + dir, "APP_CA_FILE=" + filepath.Join(dir, "cas.json"), "APP_TEMPLATE_FILE=" + filepath.Join(dir, "templates.json"),
		"APP_CERTIFICATE_FILE=" + filepath.Join(dir, "certificates.json"), "APP_AUDIT_FILE=" + filepath.Join(dir, "audit.json"),
		"APP_CERTS_SUMMARY_FILE=" + filepath.Join(dir, "certs_summary.json"), "KRYPTKEEPER_BOOTSTRAP_CREATE_ROOT=true", "KRYPTKEEPER_CA_NAME=Live Root",
		"APP_BIND_ADDR=127.0.0.1", fmt.Sprintf("PORT=%d", port),
		"SSL_CERT_FILE=" + bundlePath,
		// Only the emulator and the harness proxy may be named as an endpoint.
		"KRYPTKEEPER_CRYPTO_SOURCE_ENDPOINT_ALLOW=" + tg.host + "," + proxyHost,
	}
	logPath := filepath.Join(dir, "hub.log")
	logFile, _ := os.Create(logPath)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h := &hub{base: fmt.Sprintf("http://127.0.0.1:%d", port), cmd: cmd}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		if t.Failed() {
			if b, err := os.ReadFile(logPath); err == nil {
				t.Logf("hub log tail:\n%s", tail(b, 4000))
			}
		}
	})
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := http.Get(h.base + "/readyz"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return h
			}
		}
		time.Sleep(pollEvery)
	}
	t.Fatalf("hub not ready on %s", h.base)
	return nil
}

func tail(b []byte, n int) string {
	if len(b) > n {
		b = b[len(b)-n:]
	}
	return string(b)
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for ; dir != "/"; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
	}
	t.Fatal("go.mod not found")
	return ""
}

func (h *hub) do(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rdr = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, h.base+"/api/v1"+path, rdr)
	req.Header.Set("Authorization", "Bearer "+hubToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

type asset struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	NativeID     string         `json:"native_id"`
	Kind         string         `json:"kind"`
	Subtype      string         `json:"subtype"`
	Encryption   string         `json:"encryption"`
	Custody      string         `json:"custody"`
	State        string         `json:"state"`
	FirstSeenAt  string         `json:"first_seen_at"`
	LastSeenAt   string         `json:"last_seen_at"`
	Active       bool           `json:"currently_active"`
	RotationOn   *bool          `json:"rotation_enabled"`
	FindingCount int            `json:"finding_count"`
	Attributes   map[string]any `json:"attributes"`
}

func (h *hub) assets(t *testing.T, query string) []asset {
	t.Helper()
	var all []asset
	cursor := ""
	for range 50 {
		status, body := h.do(t, http.MethodGet, "/crypto/assets?limit=500&"+query+"&cursor="+cursor, nil)
		if status != http.StatusOK {
			t.Fatalf("list assets: %d %s", status, body)
		}
		var out struct {
			Data struct {
				Assets []asset `json:"assets"`
				Next   string  `json:"next_cursor"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		all = append(all, out.Data.Assets...)
		if out.Data.Next == "" {
			return all
		}
		cursor = out.Data.Next
	}
	t.Fatal("assets did not page out")
	return nil
}

type source struct {
	ID         string `json:"id"`
	Status     string `json:"last_status"`
	ErrorClass string `json:"last_error_class"`
	Running    bool   `json:"running"`
	LastRunAt  string `json:"last_run_at"`
}

func (h *hub) refresh(t *testing.T, id string) source {
	t.Helper()
	before := h.source(t, id).LastRunAt
	if status, body := h.do(t, http.MethodPost, "/crypto/sources/"+id+"/refresh", nil); status != http.StatusAccepted {
		t.Fatalf("refresh: %d %s", status, body)
	}
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		s := h.source(t, id)
		if !s.Running && s.LastRunAt != "" && s.LastRunAt != before {
			return s
		}
		time.Sleep(pollEvery)
	}
	t.Fatal("refresh did not finish")
	return source{}
}

func (h *hub) source(t *testing.T, id string) source {
	t.Helper()
	status, body := h.do(t, http.MethodGet, "/crypto/sources/"+id, nil)
	if status != http.StatusOK {
		t.Fatalf("get source: %d %s", status, body)
	}
	var out struct {
		Data source `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	return out.Data
}

func (h *hub) connect(t *testing.T, tg target, endpoint, name string) string {
	t.Helper()
	creds, err := tg.cfg.Credentials.Retrieve(context.Background())
	if err != nil {
		t.Fatalf("emulator credentials: %v", err)
	}
	status, body := h.do(t, http.MethodPost, "/credentials", map[string]any{
		"name": name + "-cred", "credential_type": "cloud_iam",
		"payload": map[string]string{"access_key_id": creds.AccessKeyID, "secret_access_key": creds.SecretAccessKey, "session_token": creds.SessionToken},
	})
	if status != http.StatusCreated && status != http.StatusOK {
		t.Fatalf("create credential: %d %s", status, body)
	}
	var cred struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &cred); err != nil || cred.Data.ID == "" {
		t.Fatalf("credential id: %v %s", err, body)
	}
	status, body = h.do(t, http.MethodPost, "/crypto/sources", map[string]any{
		"provider": "aws", "name": name, "scope": map[string]any{"regions": []string{region}},
		"credential_ref": cred.Data.ID, "endpoint_url": endpoint, "schedule_minutes": 10080,
	})
	if status != http.StatusCreated {
		t.Fatalf("create source: %d %s", status, body)
	}
	var src struct {
		Data source `json:"data"`
	}
	if err := json.Unmarshal(body, &src); err != nil {
		t.Fatal(err)
	}
	return src.Data.ID
}

func find(assets []asset, subtype, name string) *asset {
	for i := range assets {
		if assets[i].Subtype == subtype && (strings.Contains(assets[i].Name, name) || strings.Contains(assets[i].NativeID, name)) {
			return &assets[i]
		}
	}
	return nil
}

// ---- the proof ----

func TestCryptoPostureOnTheEmulator(t *testing.T) {
	tg := requireEmulator(t)
	e := seed(t, tg)
	proxy := newProxy(t, tg)
	h := startHub(t, tg, proxy)

	// The first leg talks to the emulator directly, the second through the proxy.
	direct := h.connect(t, tg, tg.endpoint, "emulator-direct")
	if s := h.refresh(t, direct); s.Status != "ok" {
		t.Fatalf("first refresh: %+v", s)
	}
	first := h.assets(t, "")

	t.Run("every service is inventoried with its encryption state", func(t *testing.T) {
		for _, want := range []struct{ subtype, name, encryption string }{
			{"aws-kms-key", marker + "-app", ""}, {"aws-kms-key", marker + "-norot", ""}, {"aws-kms-key", marker + "-sign", ""},
			{"s3-bucket", marker + "-kms", "kms"}, {"s3-bucket", marker + "-s3", "provider_default"},
			{"ebs-volume", e.volumeKMS, "kms"}, {"rds-instance", e.dbKMS, "kms"},
			{"dynamodb-table", marker + "-owned", "provider_default"}, {"dynamodb-table", marker + "-kmstable", "kms"},
			{"secretsmanager-secret", marker + "-secret-kms", "kms"}, {"secretsmanager-secret", marker + "-secret-default", "provider_default"},
			{"sqs-queue", marker + "-q-kms", "kms"}, {"sqs-queue", marker + "-q-managed", "provider_default"},
			{"sns-topic", marker + "-t-kms", "kms"}, {"sns-topic", marker + "-t-plain", "none"},
			{"efs-filesystem", e.fsKMS, "kms"},
		} {
			a := find(first, want.subtype, want.name)
			if a == nil {
				t.Errorf("%s %s: not inventoried", want.subtype, want.name)
				continue
			}
			if want.encryption != "" && a.Encryption != want.encryption {
				t.Errorf("%s %s: encryption %q, want %q", want.subtype, want.name, a.Encryption, want.encryption)
			}
		}
	})

	t.Run("a key shows what it protects", func(t *testing.T) {
		app := find(first, "aws-kms-key", marker+"-app")
		if app == nil {
			t.Fatal("key missing")
		}
		status, body := h.do(t, http.MethodGet, "/crypto/assets/"+app.ID, nil)
		if status != http.StatusOK {
			t.Fatalf("detail: %d %s", status, body)
		}
		var d struct {
			Data struct {
				Relations []struct {
					Direction, Relation, Subtype string
				} `json:"relations"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &d); err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, r := range d.Data.Relations {
			if r.Direction == "out" && r.Relation == "protects" {
				got[r.Subtype] = true
			}
		}
		for _, sub := range []string{"s3-bucket", "ebs-volume", "rds-instance", "dynamodb-table", "secretsmanager-secret", "sqs-queue", "sns-topic", "efs-filesystem"} {
			if !got[sub] {
				t.Errorf("the key does not protect a %s (protects %v)", sub, got)
			}
		}
	})

	t.Run("findings", func(t *testing.T) {
		status, body := h.do(t, http.MethodGet, "/crypto/findings", nil)
		if status != http.StatusOK {
			t.Fatalf("findings: %d %s", status, body)
		}
		var out struct {
			Data struct {
				Findings []struct{ Code, AssetID string } `json:"findings"`
			} `json:"data"`
		}
		_ = json.Unmarshal(body, &out)
		codes := map[string]int{}
		for _, f := range out.Data.Findings {
			codes[f.Code]++
		}
		if codes["key.rotation_disabled"] == 0 {
			t.Errorf("key.rotation_disabled not raised for the key without rotation: %v", codes)
		}
		if codes["resource.unencrypted"] == 0 {
			t.Errorf("resource.unencrypted not raised (the plain SNS topic): %v", codes)
		}
		t.Logf("findings raised on the emulator: %v", codes)
	})

	t.Run("a rerun adds nothing", func(t *testing.T) {
		if s := h.refresh(t, direct); s.Status != "ok" {
			t.Fatalf("rerun: %+v", s)
		}
		again := h.assets(t, "")
		if len(again) != len(first) {
			t.Fatalf("rerun changed the count: %d then %d", len(first), len(again))
		}
		byID := map[string]asset{}
		for _, a := range first {
			byID[a.ID] = a
		}
		for _, a := range again {
			was, ok := byID[a.ID]
			if !ok || was.FirstSeenAt != a.FirstSeenAt || a.LastSeenAt < was.LastSeenAt {
				t.Errorf("%s changed identity or went back in time: %+v then %+v", a.Name, was, a)
			}
		}
	})

	t.Run("a removed resource is retired", func(t *testing.T) {
		s := s3.NewFromConfig(tg.cfg, func(o *s3.Options) { o.UsePathStyle = true })
		if _, err := s.DeleteBucket(context.Background(), &s3.DeleteBucketInput{Bucket: aws.String(e.bucketS3)}); err != nil {
			t.Fatalf("delete bucket: %v", err)
		}
		if s := h.refresh(t, direct); s.Status != "ok" {
			t.Fatalf("refresh after delete: %+v", s)
		}
		if find(h.assets(t, ""), "s3-bucket", marker+"-s3") != nil {
			t.Error("the deleted bucket is still active")
		}
		gone := find(h.assets(t, "state=retired"), "s3-bucket", marker+"-s3")
		if gone == nil || gone.Active {
			t.Errorf("the deleted bucket is not listed as retired: %+v", gone)
		}
	})

	t.Run("a failed service retires nothing", func(t *testing.T) {
		viaProxy := h.connect(t, tg, proxy.srv.URL, "emulator-via-proxy")
		if s := h.refresh(t, viaProxy); s.Status != "ok" {
			t.Fatalf("proxy refresh: %+v", s)
		}
		before := h.assets(t, "source="+viaProxy)
		if find(before, "efs-filesystem", e.fsKMS) == nil {
			t.Fatal("the filesystem is missing before the failure")
		}
		// Remove another resource, then refuse EFS: the run is partial, so the
		// deleted topic must stay active too (partial retires nothing).
		n := sns.NewFromConfig(tg.cfg)
		if _, err := n.DeleteTopic(context.Background(), &sns.DeleteTopicInput{TopicArn: aws.String(e.topicPlain)}); err != nil {
			t.Fatalf("delete topic: %v", err)
		}
		proxy.denyEFS.Store(true)
		s := h.refresh(t, viaProxy)
		if s.Status != "partial" || s.ErrorClass != "access_denied" {
			t.Fatalf("a refused service must make the run partial: %+v", s)
		}
		after := h.assets(t, "source="+viaProxy)
		if len(after) != len(before) {
			t.Fatalf("a partial refresh changed the inventory: %d then %d", len(before), len(after))
		}
		if find(after, "efs-filesystem", e.fsKMS) == nil || find(after, "sns-topic", marker+"-t-plain") == nil {
			t.Error("a partial refresh retired assets")
		}
		proxy.denyEFS.Store(false)
		if s := h.refresh(t, viaProxy); s.Status != "ok" {
			t.Fatalf("recovery: %+v", s)
		}
		if find(h.assets(t, "source="+viaProxy), "sns-topic", marker+"-t-plain") != nil {
			t.Error("the deleted topic stayed active after a complete run")
		}
	})

	t.Run("no request was built from a hostname in a response", func(t *testing.T) {
		proxy.mu.Lock()
		defer proxy.mu.Unlock()
		proxyHost := strings.TrimPrefix(proxy.srv.URL, "https://")
		for host, n := range proxy.hosts {
			if host != proxyHost {
				t.Errorf("%d requests named %q instead of the configured endpoint", n, host)
			}
		}
		if len(proxy.hosts) == 0 {
			t.Error("the proxy saw no traffic")
		}
	})

	t.Log("NOT PROVABLE ON THE EMULATOR: GetEbsDefaultKmsKeyId answers 501 (covered by the unit fixture for a default-encrypted volume).")
	t.Log("NOT PROVABLE ON THE EMULATOR: a default-encrypted volume carries no KmsKeyId (covered by the unit fixture).")
	t.Log("NOT PROVABLE ON THE EMULATOR: GetKeyRotationStatus succeeds on an asymmetric key (the collector never asks).")
	t.Log("NOT PROVABLE ON THE EMULATOR: LastRotatedDate is set on an unfinished rotation (stuck rotation is read from version stages).")
}
