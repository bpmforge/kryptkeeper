// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package aws

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/smithy-go"

	inv "kryptkeeper/internal/cryptoinventory"
)

// SubtypeK8sCluster is shared by every provider's managed cluster (D-364).
const SubtypeK8sCluster = "k8s-cluster"

// eksService is the SigV4 signing name of Amazon EKS, which is also the host
// label (eks.{region}.amazonaws.com).
const eksService = "eks"

const eksMaxBody = 8 << 20

var clusterNameRe = regexp.MustCompile(`^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$`)

// eksAPI is everything the collector can ask EKS. The module for the EKS SDK
// client is not a dependency of the hub, so the two read calls are signed REST
// requests (ListClusters, DescribeCluster); nothing else is reachable.
type eksAPI interface {
	ListClusters(ctx context.Context, nextToken string) (names []string, next string, err error)
	DescribeCluster(ctx context.Context, name string) (eksCluster, error)
}

// eksCluster is the part of DescribeCluster's answer the collector reads.
type eksCluster struct {
	Name             string `json:"name"`
	ARN              string `json:"arn"`
	Version          string `json:"version"`
	Status           string `json:"status"`
	PlatformVersion  string `json:"platformVersion"`
	EncryptionConfig []struct {
		Provider struct {
			KeyARN string `json:"keyArn"`
		} `json:"provider"`
		Resources []string `json:"resources"`
	} `json:"encryptionConfig"`
}

// eksError carries the status and the service's error type; it satisfies
// smithy.APIError so the shared denied and classify helpers apply.
type eksError struct {
	status int
	code   string
	path   string
}

func (e *eksError) Error() string                 { return fmt.Sprintf("EKS %s: HTTP %d %s", e.path, e.status, e.code) }
func (e *eksError) ErrorCode() string             { return e.code }
func (e *eksError) ErrorMessage() string          { return "" }
func (e *eksError) ErrorFault() smithy.ErrorFault { return smithy.FaultUnknown }

type eksREST struct {
	http   *http.Client
	base   *url.URL
	region string
	creds  sdk.CredentialsProvider
	now    func() time.Time
}

func eksBase(region string) string {
	suffix := ".amazonaws.com"
	if partition(region) == "aws-cn" {
		suffix = ".amazonaws.com.cn"
	}
	return "https://eks." + region + suffix
}

// connectEKS builds the REST reader with the same configuration, egress guard
// and credentials as the SDK clients of the other services.
func connectEKS(ctx context.Context, src inv.Source, creds inv.Credentials, region string) (eksAPI, error) {
	cfg, err := awsConfig(ctx, src, creds, region)
	if err != nil {
		return nil, err
	}
	raw := eksBase(region)
	if cfg.BaseEndpoint != nil && *cfg.BaseEndpoint != "" {
		raw = strings.TrimRight(*cfg.BaseEndpoint, "/")
	}
	base, err := url.Parse(raw)
	if err != nil || base.Host == "" || base.User != nil {
		return nil, &inv.ClassedError{Class: inv.ClassInvalidSource, Err: errors.New("invalid EKS endpoint")}
	}
	return &eksREST{http: httpClient(src), base: base, region: region, creds: cfg.Credentials, now: time.Now}, nil
}

var emptyPayloadHash = func() string { h := sha256.Sum256(nil); return hex.EncodeToString(h[:]) }()

func (e *eksREST) get(ctx context.Context, path string, q url.Values, out any) error {
	u := *e.base
	u.Path = strings.TrimRight(e.base.Path, "/") + path
	u.RawPath = ""
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	cred, err := e.creds.Retrieve(ctx)
	if err != nil {
		return &inv.ClassedError{Class: inv.ClassCredential, Err: errors.New("no usable AWS credentials")}
	}
	req.Header.Set("Accept", "application/json")
	if err := v4.NewSigner().SignHTTP(ctx, cred, req, emptyPayloadHash, eksService, e.region, e.now()); err != nil {
		return err
	}
	resp, err := e.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, eksMaxBody+1))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		// The body is not echoed: only the error type the service names.
		code := resp.Header.Get("X-Amzn-Errortype")
		if i := strings.IndexAny(code, ":#"); i >= 0 {
			code = code[:i]
		}
		if code == "" && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
			code = "AccessDeniedException"
		}
		return &eksError{status: resp.StatusCode, code: code, path: path}
	}
	if len(body) > eksMaxBody || json.Unmarshal(body, out) != nil {
		return fmt.Errorf("unreadable response from EKS %s", path)
	}
	return nil
}

func (e *eksREST) ListClusters(ctx context.Context, nextToken string) ([]string, string, error) {
	q := url.Values{"maxResults": {"100"}}
	if nextToken != "" {
		q.Set("nextToken", nextToken)
	}
	var out struct {
		Clusters  []string `json:"clusters"`
		NextToken string   `json:"nextToken"`
	}
	if err := e.get(ctx, "/clusters", q, &out); err != nil {
		return nil, "", err
	}
	return out.Clusters, out.NextToken, nil
}

func (e *eksREST) DescribeCluster(ctx context.Context, name string) (eksCluster, error) {
	var out struct {
		Cluster eksCluster `json:"cluster"`
	}
	if err := e.get(ctx, "/clusters/"+url.PathEscape(name), nil, &out); err != nil {
		return eksCluster{}, err
	}
	return out.Cluster, nil
}

// defaultEnvelopeMinor is the first Kubernetes minor EKS envelope-encrypts all
// API data, Secrets included, with an AWS-owned key when the customer names none.
// https://docs.aws.amazon.com/eks/latest/userguide/envelope-encryption.html
const defaultEnvelopeMinor = 28

func k8sMinor(version string) (int, bool) {
	major, minor, ok := strings.Cut(version, ".")
	if !ok || major != "1" {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(minor))
	return n, err == nil
}

// secretsKey is the customer key an EKS cluster encrypts Secrets with; the
// resources list is deprecated and defaults to secrets, so an empty list counts.
func (c eksCluster) secretsKey() string {
	for _, e := range c.EncryptionConfig {
		covers := len(e.Resources) == 0
		for _, r := range e.Resources {
			covers = covers || r == "secrets"
		}
		if covers && e.Provider.KeyARN != "" {
			return e.Provider.KeyARN
		}
	}
	return ""
}

func (r *run) clusters(ctx context.Context, api eksAPI, keys *keyIndex) error {
	var names []string
	token := ""
	for range maxPages {
		page, next, err := api.ListClusters(ctx, token)
		if err != nil {
			return err
		}
		names = append(names, page...)
		if next == "" || next == token {
			break
		}
		token = next
	}
	var failed error
	for _, name := range names {
		if !clusterNameRe.MatchString(name) {
			failed = errors.New("EKS listed a cluster name that is not valid; it was skipped")
			continue
		}
		c, err := api.DescribeCluster(ctx, name)
		a := inv.Asset{Kind: inv.KindResource, Subtype: SubtypeK8sCluster, Name: name, Attributes: inv.Attributes{}}
		a.NativeID = c.ARN
		if a.NativeID == "" {
			a.NativeID = "arn:" + partition(r.region) + ":eks:" + r.region + ":" + r.account + ":cluster/" + name
		}
		a.Attributes["managed"], a.Attributes["provider"] = true, "aws-eks"
		if err != nil {
			if !denied(err) {
				// Leaving the cluster out keeps its stored facts: the run is partial.
				failed = err
				continue
			}
			a.NativeID = "arn:" + partition(r.region) + ":eks:" + r.region + ":" + r.account + ":cluster/" + name
			a.Encryption = inv.EncryptionUnknown
			a.Attributes["secrets_encryption"] = "unknown"
			a.Attributes["unreadable"] = []string{"encryption"}
			r.add(a)
			continue
		}
		a.Attributes["kubernetes_version"] = c.Version
		a.State = c.Status
		switch key := c.secretsKey(); {
		case key != "":
			a.Attributes["secrets_encryption"] = "kms"
			a.Attributes["kms_key"] = keys.resolve(key)
			r.protected(a, keys, key)
		default:
			minor, ok := k8sMinor(c.Version)
			switch {
			case !ok:
				a = unreadable(a)
				a.Attributes["secrets_encryption"] = "unknown"
			case minor >= defaultEnvelopeMinor:
				a = providerOwned(a)
				a.Attributes["secrets_encryption"] = "provider_default"
			default:
				a = unencrypted(a)
				a.Attributes["secrets_encryption"] = "off"
			}
			r.add(a)
		}
	}
	return failed
}
