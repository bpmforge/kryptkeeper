// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package aws

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	inv "kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
)

// SubtypeKey is the subtype of an AWS KMS key.
const SubtypeKey = "aws-kms-key"

// maxAliases bounds the alias names kept on one key.
const maxAliases = 20

// keyIndex resolves the ways AWS services name a key to the key's ARN.
type keyIndex struct {
	account, region string
	byID            map[string]string // key id -> arn
	aliases         map[string]string // alias name -> key id
	custody         map[string]string // arn -> custody
}

func newKeyIndex(account, region string) *keyIndex {
	return &keyIndex{account: account, region: region, byID: map[string]string{}, aliases: map[string]string{}, custody: map[string]string{}}
}

func partition(region string) string {
	switch {
	case strings.HasPrefix(region, "cn-"):
		return "aws-cn"
	case strings.HasPrefix(region, "us-gov-"):
		return "aws-us-gov"
	default:
		return "aws"
	}
}

func (k *keyIndex) arn(resource string) string {
	return "arn:" + partition(k.region) + ":kms:" + k.region + ":" + k.account + ":" + resource
}

// resolve turns a key id, key ARN, alias name or alias ARN into the id the key
// asset has. A key that was not listed keeps the most exact name there is, and
// the store records it as not visible.
func (k *keyIndex) resolve(ref string) string {
	switch {
	case ref == "":
		return ""
	case strings.HasPrefix(ref, "arn:") && strings.Contains(ref, ":key/"):
		return ref
	case strings.HasPrefix(ref, "arn:") && strings.Contains(ref, ":alias/"):
		name := ref[strings.Index(ref, ":alias/")+1:]
		if arn := k.byID[k.aliases[name]]; arn != "" && strings.HasPrefix(ref, k.arn("")) {
			return arn
		}
		return ref
	case strings.HasPrefix(ref, "alias/"):
		if arn := k.byID[k.aliases[ref]]; arn != "" {
			return arn
		}
		return k.arn(ref)
	case strings.HasPrefix(ref, "arn:"):
		return ref
	default:
		if arn := k.byID[ref]; arn != "" {
			return arn
		}
		return k.arn("key/" + ref)
	}
}

// custodyOf says who holds the key a resource names. Unlisted aws/ aliases are
// still AWS managed keys.
func (k *keyIndex) custodyOf(ref string) string {
	if c := k.custody[k.resolve(ref)]; c != "" {
		return c
	}
	if strings.Contains(ref, "alias/aws/") {
		return inv.CustodyProviderManaged
	}
	return ""
}

func stamp(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func custody(m *types.KeyMetadata) string {
	switch {
	case m.KeyManager == types.KeyManagerTypeAws:
		return inv.CustodyProviderManaged
	case m.Origin == types.OriginTypeExternal:
		return inv.CustodyImported
	case m.Origin == types.OriginTypeAwsCloudhsm:
		return inv.CustodyHSM
	case m.Origin == types.OriginTypeExternalKeyStore:
		return inv.CustodyExternal
	default:
		return inv.CustodyCustomerManaged
	}
}

// keys lists the region's KMS keys with their rotation, policy and grant facts.
func (r *run) keys(ctx context.Context, api kmsAPI, index *keyIndex, now time.Time) error {
	var ids []types.KeyListEntry
	if err := pages(func(token *string) (*string, error) {
		out, err := api.ListKeys(ctx, &kms.ListKeysInput{Marker: token})
		if err != nil {
			return nil, err
		}
		ids = append(ids, out.Keys...)
		if !out.Truncated {
			return nil, nil
		}
		return out.NextMarker, nil
	}); err != nil {
		return err
	}
	names := map[string][]string{} // key id -> alias names
	aliasErr := pages(func(token *string) (*string, error) {
		out, err := api.ListAliases(ctx, &kms.ListAliasesInput{Marker: token})
		if err != nil {
			return nil, err
		}
		for _, a := range out.Aliases {
			name, target := sdk.ToString(a.AliasName), sdk.ToString(a.TargetKeyId)
			if name != "" && target != "" {
				index.aliases[name] = target
				names[target] = append(names[target], name)
			}
		}
		if !out.Truncated {
			return nil, nil
		}
		return out.NextMarker, nil
	})
	var failed error
	if aliasErr != nil {
		failed = aliasErr
	}
	for _, entry := range ids {
		id, arn := sdk.ToString(entry.KeyId), sdk.ToString(entry.KeyArn)
		if arn == "" {
			arn = index.arn("key/" + id)
		}
		index.byID[id] = arn
		asset, err := r.key(ctx, api, id, arn, names[id], now)
		if err != nil {
			// Leaving the key out keeps its stored facts: the run is partial.
			failed = err
			continue
		}
		index.custody[asset.NativeID] = asset.Custody
		r.add(asset)
	}
	return failed
}

func (r *run) key(ctx context.Context, api kmsAPI, id, arn string, aliases []string, now time.Time) (inv.Asset, error) {
	slices.Sort(aliases)
	if len(aliases) > maxAliases {
		aliases = aliases[:maxAliases]
	}
	name := id
	if len(aliases) > 0 {
		name = aliases[0]
	}
	asset := inv.Asset{
		Kind: inv.KindKey, NativeID: arn, Name: name, Subtype: SubtypeKey,
		Attributes: inv.Attributes{"key_id": id, "location": r.region},
	}
	if len(aliases) > 0 {
		asset.Attributes["aliases"] = aliases
	}
	out, err := api.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: &id})
	if err != nil {
		if !denied(err) {
			return inv.Asset{}, err
		}
		// The key's policy hides it from the collector: say so.
		asset.State, asset.PQCReadiness = inv.StateNotVisible, cryptopolicy.Unknown
		asset.Attributes["unreadable"] = []string{"key"}
		return asset, nil
	}
	m := out.KeyMetadata
	if m == nil {
		asset.State, asset.PQCReadiness = inv.StateNotVisible, cryptopolicy.Unknown
		return asset, nil
	}
	judged := cryptopolicy.Default().Evaluate(string(m.KeySpec), cryptopolicy.Parameters{}, now)
	asset.Algorithm = string(m.KeySpec)
	asset.StrengthBits = judged.StrengthBits
	asset.PQCReadiness = judged.Quantum
	asset.Usage = string(m.KeyUsage)
	asset.State = string(m.KeyState)
	asset.Custody = custody(m)
	if a := sdk.ToString(m.AWSAccountId); a != "" {
		asset.Account = a
	}
	asset.Attributes["origin"] = string(m.Origin)
	asset.Attributes["key_manager"] = string(m.KeyManager)
	asset.Attributes["multi_region"] = sdk.ToBool(m.MultiRegion)
	for attr, t := range map[string]*time.Time{"created_at": m.CreationDate, "deletion_date": m.DeletionDate, "valid_to": m.ValidTo} {
		if s := stamp(t); s != "" {
			asset.Attributes[attr] = s
		}
	}

	var unreadable []string
	// AWS rotates symmetric encryption keys it generated; it refuses the
	// question for anything else.
	if m.KeySpec == types.KeySpecSymmetricDefault && m.Origin == types.OriginTypeAwsKms {
		rot, err := api.GetKeyRotationStatus(ctx, &kms.GetKeyRotationStatusInput{KeyId: &id})
		switch {
		case err == nil:
			asset.RotationEnabled = sdk.Bool(rot.KeyRotationEnabled)
			if rot.RotationPeriodInDays != nil {
				days := int(*rot.RotationPeriodInDays)
				asset.RotationDays = &days
			}
			if s := stamp(rot.NextRotationDate); s != "" {
				asset.Attributes["next_rotation_at"] = s
			}
		case denied(err):
			unreadable = append(unreadable, "rotation")
		case apiCode(err) != "KMSInvalidStateException" && apiCode(err) != "UnsupportedOperationException":
			return inv.Asset{}, err
		}
	}
	// AWS writes the policy of its own keys; there is nothing to act on.
	if m.KeyManager != types.KeyManagerTypeAws {
		facts := inv.Attributes{}
		policy, err := api.GetKeyPolicy(ctx, &kms.GetKeyPolicyInput{KeyId: &id, PolicyName: sdk.String("default")})
		switch {
		case err == nil:
			any_, cross, ok := policyFacts(sdk.ToString(policy.Policy), asset.Account)
			if !ok {
				unreadable = append(unreadable, "policy")
				break
			}
			facts["policy_allows_any_principal"], facts["policy_cross_account"] = any_, cross
		case denied(err):
			unreadable = append(unreadable, "policy")
		default:
			return inv.Asset{}, err
		}
		count, cross := 0, false
		err = pages(func(token *string) (*string, error) {
			out, err := api.ListGrants(ctx, &kms.ListGrantsInput{KeyId: &id, Marker: token})
			if err != nil {
				return nil, err
			}
			for _, g := range out.Grants {
				count++
				if other := accountOf(sdk.ToString(g.GranteePrincipal)); other != "" && other != asset.Account {
					cross = true
				}
			}
			if !out.Truncated {
				return nil, nil
			}
			return out.NextMarker, nil
		})
		switch {
		case err == nil:
			facts["grant_count"], facts["grant_cross_account"] = count, cross
		case denied(err):
			unreadable = append(unreadable, "grants")
		case apiCode(err) != "KMSInvalidStateException":
			return inv.Asset{}, err
		}
		for k, v := range facts {
			asset.Attributes[k] = v
		}
	}
	if len(unreadable) > 0 {
		asset.Attributes["unreadable"] = unreadable
	}
	return asset, nil
}

// accountOf is the account a principal belongs to, or "" for a service or an
// unrecognised form.
func accountOf(principal string) string {
	if len(principal) == 12 && strings.Trim(principal, "0123456789") == "" {
		return principal
	}
	parts := strings.SplitN(principal, ":", 6)
	if len(parts) == 6 && parts[0] == "arn" && len(parts[4]) == 12 {
		return parts[4]
	}
	return ""
}

// oneOrMany reads the IAM grammar's "string or list of strings".
type oneOrMany []string

func (o *oneOrMany) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*o = oneOrMany{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*o = many
	return nil
}

type statement struct {
	Effect       string                                `json:"Effect"`
	Principal    json.RawMessage                       `json:"Principal"`
	NotPrincipal json.RawMessage                       `json:"NotPrincipal"`
	Action       oneOrMany                             `json:"Action"`
	NotAction    oneOrMany                             `json:"NotAction"`
	Condition    map[string]map[string]json.RawMessage `json:"Condition"`
}

// narrowingKeys restrict who may call to less than a whole account.
var narrowingKeys = []string{
	"kms:viaservice", "aws:principalarn", "aws:principalorgid", "aws:principalorgpaths", "aws:sourcearn",
	"aws:sourceaccount", "aws:sourceorgid", "aws:sourcevpc", "aws:sourcevpce", "aws:sourceip", "aws:userid", "aws:username",
	"kms:grantisforawsresource",
}

// narrows reports a positive condition that limits the callers.
func (s statement) narrows() bool {
	for operator, keys := range s.Condition {
		op := strings.ToLower(operator)
		if strings.Contains(op, "not") || strings.HasSuffix(op, "ifexists") || op == "null" {
			continue
		}
		for key := range keys {
			k := strings.ToLower(key)
			if slices.Contains(narrowingKeys, k) || strings.HasPrefix(k, "aws:principaltag/") {
				return true
			}
		}
	}
	return false
}

// uses reports whether the statement allows more than reading the key's
// description.
func (s statement) uses() bool {
	if len(s.NotAction) > 0 {
		return true
	}
	return slices.ContainsFunc(s.Action, func(a string) bool {
		a = strings.ToLower(a)
		return !strings.HasPrefix(a, "kms:describe") && !strings.HasPrefix(a, "kms:get") && !strings.HasPrefix(a, "kms:list")
	})
}

// policyFacts derives the two facts kept from a key policy. The document is
// read here and dropped.
func policyFacts(document, account string) (anyPrincipal, crossAccount, ok bool) {
	var doc struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if json.Unmarshal([]byte(document), &doc) != nil || len(doc.Statement) == 0 {
		return false, false, false
	}
	var statements []statement
	if json.Unmarshal(doc.Statement, &statements) != nil {
		var one statement
		if json.Unmarshal(doc.Statement, &one) != nil {
			return false, false, false
		}
		statements = []statement{one}
	}
	for _, s := range statements {
		if !strings.EqualFold(s.Effect, "Allow") {
			continue
		}
		wildcard := len(s.NotPrincipal) > 0
		var principals []string
		if len(s.Principal) > 0 {
			var one string
			if json.Unmarshal(s.Principal, &one) == nil {
				principals = []string{one}
			} else {
				var kinds map[string]oneOrMany
				if json.Unmarshal(s.Principal, &kinds) != nil {
					return false, false, false
				}
				principals = kinds["AWS"]
			}
		}
		for _, p := range principals {
			if p == "*" {
				wildcard = true
				continue
			}
			if other := accountOf(p); other != "" && account != "" && other != account {
				crossAccount = true
			}
		}
		if wildcard && s.uses() && !s.narrows() {
			anyPrincipal = true
		}
	}
	return anyPrincipal, crossAccount, true
}
