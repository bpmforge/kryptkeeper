// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"kryptkeeper/internal/privexec"
)

// W43-10 (D-356, D-208): the least-privilege calculator. It turns the access
// graph and the recorded install posture into the smallest access that still
// renews each item, as text an operator can review. It executes nothing, reads
// no credential payload and never proposes changing file owners: a changed
// owner can stop the service reading its own key, so access is granted with a
// POSIX ACL instead.

// PrivilegePlanVersion is the format version stored with snapshots (D-356).
const PrivilegePlanVersion = 1

// PostureLookup says whether an ordinary account can read an item without
// privilege, from what the last scan recorded.
type PostureLookup interface {
	ReadableWithoutPrivilege(h AccessHost, it AccessItem) bool
}

// ModePosture reads the recorded file mode: only a world-readable file counts.
// The scanning account's own groups are not recorded, so group access is not
// assumed; the plan errs towards helper mode.
type ModePosture struct{}

// ReadableWithoutPrivilege implements PostureLookup.
func (ModePosture) ReadableWithoutPrivilege(_ AccessHost, it AccessItem) bool {
	return modeWorldReadable(it.Mode)
}

func modeWorldReadable(mode string) bool {
	mode = strings.TrimSpace(mode)
	if len(mode) == 10 { // ls style: -rw-r--r--
		return mode[7] == 'r'
	}
	if mode == "" || len(mode) > 5 {
		return false
	}
	last := mode[len(mode)-1]
	if last < '0' || last > '7' {
		return false
	}
	return (last-'0')&4 != 0
}

// PlanHost is the proposal for one account on one host.
type PlanHost struct {
	TargetID            string        `json:"target_id"`
	TargetName          string        `json:"target_name"`
	Platform            string        `json:"platform"`
	CurrentCredentialID string        `json:"current_credential_id"`
	CurrentClass        string        `json:"current_class,omitempty"`
	ProposedAccount     string        `json:"proposed_account,omitempty"`
	ProposedClass       string        `json:"proposed_class,omitempty"`
	Items               []AccessItem  `json:"items"`
	Commands            []PlanCommand `json:"commands"`
	Removes             []string      `json:"removes"`
	Guidance            []string      `json:"guidance"`
	NotLabProven        bool          `json:"not_lab_proven,omitempty"`
}

// PlanCommand is text for an operator to review and run; Kryptkeeper runs none of it.
type PlanCommand struct {
	Purpose string `json:"purpose"`
	Text    string `json:"text"`
}

// PlanConnector is advice for a service login.
type PlanConnector struct {
	Kind                string `json:"kind"`
	ID                  string `json:"id"`
	Name                string `json:"name"`
	CurrentCredentialID string `json:"current_credential_id"`
	Advice              string `json:"advice"`
	CheckWithVendor     bool   `json:"check_with_vendor"`
}

// PlanCloud is the read-only policy for one cloud crypto source.
type PlanCloud struct {
	SourceID     string   `json:"source_id"`
	Provider     string   `json:"provider"`
	Name         string   `json:"name"`
	CredentialID string   `json:"credential_id"`
	PolicyName   string   `json:"policy_name"`
	Policy       string   `json:"policy"`
	Findings     []string `json:"findings"`
}

// PlanSummary counts the plan.
type PlanSummary struct {
	Accounts          int      `json:"accounts"`
	Hosts             int      `json:"hosts"`
	StandingSuperuser int      `json:"standing_superuser"`
	HostsLosingRoot   int      `json:"hosts_losing_root"`
	ItemsCovered      int      `json:"items_covered"`
	Removals          []string `json:"removals"`
}

// PrivilegePlan is the whole proposal for a tenant.
type PrivilegePlan struct {
	PlanVersion  int             `json:"plan_version"`
	Tenant       string          `json:"tenant"`
	GeneratedAt  string          `json:"generated_at"`
	Hosts        []PlanHost      `json:"hosts"`
	Connectors   []PlanConnector `json:"connectors"`
	CloudSources []PlanCloud     `json:"cloud_sources"`
	Summary      PlanSummary     `json:"summary"`
}

var (
	planUserRE    = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	planPathRE    = regexp.MustCompile(`^/[A-Za-z0-9._/+@-]*$`)
	planDNSLabel  = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
	planNonUserRE = regexp.MustCompile(`[^a-z0-9_-]+`)
)

// helperReload is the helper's config-test and reload table (the case arms in
// privexec.HelperScript): install server type -> verb arguments.
var helperReload = map[string][2]string{
	"nginx":   {"config-test nginx", "reload nginx"},
	"apache":  {"config-test apache", "reload apache2"},
	"haproxy": {"config-test haproxy", "reload haproxy"},
	"tomcat":  {"config-test tomcat", "reload tomcat"},
}

func isSuperClass(c string) bool {
	return c == privexec.ClassRoot || c == privexec.ClassSudoAll || c == privexec.ClassSudoBroad || c == "admin"
}

func proposedAccountName(targetName string) string {
	n := planNonUserRE.ReplaceAllString(strings.ToLower(strings.TrimSpace(targetName)), "-")
	n = strings.Trim(n, "-_")
	if n == "" {
		n = "scan"
	}
	name := "kk-" + n
	if len(name) > 32 {
		name = strings.TrimRight(name[:32], "-_")
	}
	return name
}

// ComputePrivilegePlan is deterministic for a given graph and now: every list
// is sorted, so a snapshot can be hashed.
func ComputePrivilegePlan(g AccessGraph, posture PostureLookup, now time.Time) PrivilegePlan {
	if posture == nil {
		posture = ModePosture{}
	}
	p := PrivilegePlan{
		PlanVersion: PrivilegePlanVersion, Tenant: g.Tenant, GeneratedAt: now.UTC().Format(time.RFC3339),
		Hosts: []PlanHost{}, Connectors: []PlanConnector{}, CloudSources: []PlanCloud{}, Summary: PlanSummary{Removals: []string{}},
	}
	p.Summary.Accounts = len(g.Accounts)
	covered := map[string]bool{}
	removals := map[[2]string]int{}

	for _, a := range g.Accounts {
		superHosts := 0
		for _, h := range a.Hosts {
			ph := planHost(a, h, posture)
			p.Hosts = append(p.Hosts, ph)
			for _, it := range ph.Items {
				covered[accessItemKey(it.Type, it.ID)] = true
			}
			if h.PrivilegeClass == privexec.ClassRoot || h.PrivilegeClass == privexec.ClassSudoAll {
				superHosts++
			}
			if isSuperClass(h.PrivilegeClass) && !isSuperClass(ph.ProposedClass) {
				p.Summary.HostsLosingRoot++
				removals[[2]string{a.Name, h.PrivilegeClass}]++
			}
		}
		// A bootstrap credential inside its window is meant to be broad (D-357).
		if superHosts > 0 && a.BootstrapState != BootstrapStateActive {
			p.Summary.StandingSuperuser++
		}
		for _, c := range a.Connectors {
			p.Connectors = append(p.Connectors, PlanConnector{
				Kind: c.Kind, ID: c.ID, Name: c.Name, CurrentCredentialID: a.CredentialID,
				Advice: connectorAdvice(c), CheckWithVendor: true,
			})
		}
		for _, s := range a.CryptoSources {
			p.CloudSources = append(p.CloudSources, cloudPlan(a, s))
		}
	}

	sort.Slice(p.Hosts, func(i, j int) bool {
		a, b := p.Hosts[i], p.Hosts[j]
		if a.TargetName != b.TargetName {
			return a.TargetName < b.TargetName
		}
		if a.TargetID != b.TargetID {
			return a.TargetID < b.TargetID
		}
		return a.CurrentCredentialID < b.CurrentCredentialID
	})
	sort.Slice(p.Connectors, func(i, j int) bool {
		a, b := p.Connectors[i], p.Connectors[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.CurrentCredentialID < b.CurrentCredentialID
	})
	sort.Slice(p.CloudSources, func(i, j int) bool {
		a, b := p.CloudSources[i], p.CloudSources[j]
		if a.SourceID != b.SourceID {
			return a.SourceID < b.SourceID
		}
		return a.CredentialID < b.CredentialID
	})
	p.Summary.Hosts = len(p.Hosts)
	p.Summary.ItemsCovered = len(covered)
	for k, n := range removals {
		p.Summary.Removals = append(p.Summary.Removals, fmt.Sprintf("%s holds %s on %d hosts: needed on 0", k[0], k[1], n))
	}
	sort.Strings(p.Summary.Removals)
	return p
}

func planHost(a AccessAccount, h AccessHost, posture PostureLookup) PlanHost {
	ph := PlanHost{
		TargetID: h.TargetID, TargetName: h.TargetName, Platform: h.Platform,
		CurrentCredentialID: a.CredentialID, CurrentClass: h.PrivilegeClass,
		Items: append([]AccessItem{}, h.Items...), Commands: []PlanCommand{}, Removes: []string{}, Guidance: []string{},
	}
	switch h.Platform {
	case AccessPlatformLinux:
		planLinux(&ph, h, posture)
	case AccessPlatformWindows:
		planWindows(&ph, h)
	case AccessPlatformKubernetes:
		planKubernetes(&ph, h)
	default:
		ph.Guidance = append(ph.Guidance, "This target is an appliance or service reached through its own API; limit the account to that API's certificate role. See the connector advice for the vendor's narrowest role.")
	}
	if isSuperClass(h.PrivilegeClass) && !isSuperClass(ph.ProposedClass) {
		ph.Removes = append(ph.Removes, fmt.Sprintf("standing %s on %s", h.PrivilegeClass, h.Host))
	}
	return ph
}

func planLinux(ph *PlanHost, h AccessHost, posture PostureLookup) {
	user := proposedAccountName(h.TargetName)
	ph.ProposedAccount = user
	managed := h.InstallMode == "ssh"

	readable := len(h.Items) > 0
	var needRead []AccessItem // items the account cannot read unprivileged
	for _, it := range h.Items {
		if !posture.ReadableWithoutPrivilege(h, it) {
			readable = false
			needRead = append(needRead, it)
		}
	}
	if !managed && readable {
		ph.ProposedClass = privexec.ClassNone
		ph.Guidance = append(ph.Guidance, "Every recorded path is readable by an ordinary account, so the scan needs no sudo rule. Remove any sudo rights the account holds.")
		if h.PrivilegeClass == privexec.ClassHelper {
			ph.Removes = append(ph.Removes, "the helper sudo rule on "+h.Host+" (not needed)")
		}
		return
	}

	ph.ProposedClass = privexec.ClassHelper
	sudoers, err := privexec.Sudoers(user, privexec.ModeHelper, "", nil)
	if err != nil {
		ph.Guidance = append(ph.Guidance, "No sudoers text could be rendered for "+user+": "+err.Error())
		return
	}
	file := "/etc/sudoers.d/kryptkeeper-" + user
	ph.Commands = append(ph.Commands,
		PlanCommand{"Create the account (key login only)", "sudo useradd -m " + user},
		PlanCommand{"Install the pinned helper", fmt.Sprintf("sudo install -m 0755 -o root -g root kryptkeeper-helper %s", privexec.DefaultHelperPath)},
		PlanCommand{"Check the helper hash", fmt.Sprintf("sha256sum %s   # must print %s", privexec.DefaultHelperPath, privexec.HelperSHA256())},
		PlanCommand{"Sudoers drop-in, saved as " + file, sudoers},
		PlanCommand{"Lock down and validate the drop-in", fmt.Sprintf("sudo chmod 0440 %s && sudo visudo -cf %s", file, file)},
	)
	scan := "Under helper mode sudo runs only the pinned helper. Its scan verbs are list, stat, read-cert and listeners; it writes nothing."
	if len(h.Items) == 0 {
		scan += " No files are recorded for this host yet, so helper mode is proposed until a scan shows every path is readable without privilege."
	} else if !managed {
		scan += " At least one recorded path is not world-readable, so the scan needs the helper."
	}
	ph.Guidance = append(ph.Guidance, scan)

	if managed {
		ph.Guidance = append(ph.Guidance, "Renewal adds the helper's install, backup, restore, discard, config-test and reload verbs.")
		if rl, ok := helperReload[h.ServerType]; ok {
			ph.Commands = append(ph.Commands,
				PlanCommand{"Config test through the helper", "sudo " + privexec.DefaultHelperPath + " " + rl[0]},
				PlanCommand{"Reload through the helper", "sudo " + privexec.DefaultHelperPath + " " + rl[1]})
		} else {
			ph.Guidance = append(ph.Guidance, "The install server type is not in the helper's reload table, so no config-test or reload command is proposed.")
		}
		seen := map[string]bool{}
		for _, it := range needRead {
			svc := it.ServiceName
			if svc == "" {
				svc = it.ServiceTech
			}
			switch {
			case it.ServiceUID == nil:
				// No process was seen reading the file, so the account is a guess;
				// a wrong name makes setfacl fail or grants the wrong account.
				if svc != "" {
					ph.Guidance = append(ph.Guidance, fmt.Sprintf("Confirm which account %s reads %s as. If it is not root, grant it read access with setfacl -m u:<account>:r on that file.", svc, path.Base(it.Path)))
				}
				continue
			case *it.ServiceUID == 0:
				continue // a root process reads the file whatever its mode
			}
			key := it.Path + "\x00" + strconv.Itoa(*it.ServiceUID)
			if seen[key] {
				continue
			}
			seen[key] = true
			if !planPathRE.MatchString(it.Path) || strings.Contains(it.Path, "..") {
				ph.Guidance = append(ph.Guidance, "The path for one item cannot be used in a command; grant its service read access by hand.")
				continue
			}
			ph.Commands = append(ph.Commands, PlanCommand{
				Purpose: fmt.Sprintf("Keep %s (uid %d) able to read %s", orDefaultString(svc, "the service"), *it.ServiceUID, path.Base(it.Path)),
				Text:    fmt.Sprintf("sudo setfacl -m u:%d:r %s", *it.ServiceUID, it.Path),
			})
		}
		ph.Guidance = append(ph.Guidance, "Grant access with the ACL commands above. Do not change file owners: the service may then stop reading its own key.")
	}
}

// planWindows states only what the W45-09 lab record proved
// (docs/release/LIVE_RESULTS_WINRM_NONADMIN_v1.7.md). A command shell cannot
// use a JEA session configuration, so no JEA endpoint is proposed for
// Kryptkeeper's own account; a client for it is a 2.0 design question.
func planWindows(ph *PlanHost, h AccessHost) {
	ph.ProposedAccount = proposedAccountName(h.TargetName)
	ph.ProposedClass = "limited"
	ph.Commands = append(ph.Commands, PlanCommand{
		Purpose: "Grant discovery to one standard account (run elevated on the host; -WhatIf first, -Undo reverses it)",
		Text:    ".\\Enable-KryptkeeperDiscovery.ps1 -Account '" + ph.ProposedAccount + "'",
	})
	ph.Guidance = append(ph.Guidance,
		"Use a standard account for discovery, not a local administrator. The script docs/ops/windows/Enable-KryptkeeperDiscovery.ps1 grants that one account Remote Management Users membership, its own WinRM service entry and, for BitLocker, rights on one WMI namespace. It adds the account to no administrator group.",
		"A standard account reads certificate stores and, with the namespace grant, BitLocker volume state. It cannot read service identities or the IIS service state: those show as not readable, and the scan records the privilege class as limited.",
		"Installs need rights a standard account lacks (staging directory, machine certificate store, bindings). Use the Windows agent, which is already a service with a narrow job, or keep an administrator account for the install step only and give discovery the standard account.",
		"No JEA endpoint is proposed: Kryptkeeper's WinRM client opens a command shell, which cannot be bound to a session configuration, and a role capability does not restrict what that shell starts. See docs/ops/WINRM_ENABLEMENT.md.",
	)
}

func planKubernetes(ph *PlanHost, h AccessHost) {
	user := proposedAccountName(h.TargetName)
	ph.ProposedAccount = user
	ph.ProposedClass = "namespaced_role"
	byNS := map[string][]string{}
	for _, it := range h.Items {
		ns, name, ok := strings.Cut(it.Path, "/")
		if !ok || !planDNSLabel.MatchString(ns) || !planDNSLabel.MatchString(name) {
			continue
		}
		byNS[ns] = append(byNS[ns], name)
	}
	if len(byNS) == 0 {
		ph.Guidance = append(ph.Guidance, "No named Secrets are recorded for this target, so no Role is proposed. The Role must list the Secrets by name (get, update, patch) in one namespace.")
		return
	}
	nss := make([]string, 0, len(byNS))
	for ns := range byNS {
		nss = append(nss, ns)
	}
	sort.Strings(nss)
	for _, ns := range nss {
		names := dedupeSorted(byNS[ns])
		quoted := make([]string, len(names))
		for i, n := range names {
			quoted[i] = `"` + n + `"`
		}
		yaml := fmt.Sprintf(`apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: %[1]s
  namespace: %[2]s
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: [%[3]s]
    verbs: ["get", "update", "patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: %[1]s
  namespace: %[2]s
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: %[1]s
subjects:
  - kind: ServiceAccount
    name: %[1]s
    namespace: %[2]s
`, user, ns, strings.Join(quoted, ", "))
		ph.Commands = append(ph.Commands, PlanCommand{Purpose: "Role and RoleBinding for the named Secrets in namespace " + ns, Text: yaml})
	}
	ph.Guidance = append(ph.Guidance, "Replace any cluster-wide or cluster-admin binding this account holds with the Role above.")
}

func dedupeSorted(in []string) []string {
	sort.Strings(in)
	out := in[:0]
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

func connectorAdvice(c AccessConnectorRef) string {
	switch c.Kind {
	case AccessRefIssuer:
		return "Give the account only the role that requests and revokes certificates for the profile this connector uses; no user, policy or CA administration."
	case AccessRefInventorySource:
		return "Give the account read-only access to the issued-certificate list; no issue or revoke role."
	case AccessRefITSM:
		return "Give the account the role that creates and updates tickets in the one project or table Kryptkeeper writes to; no administrator role."
	case AccessRefSCEP:
		return "Give the app registration only the permission to validate SCEP challenges for the named profile."
	case AccessRefNotification:
		return "Give the account the narrowest role that can post to the one destination the rule alerts."
	case AccessRefCredentialSource:
		return "Give the login a read-only policy on the one path prefix Kryptkeeper reads, with no list, write or delete outside it."
	case AccessRefKubeCluster:
		return "Bind the token to a namespaced Role on the named Secrets instead of a cluster-wide role."
	}
	return "Use the vendor's narrowest role for this purpose."
}

// The read-only policies are the ones published in docs/ops/CRYPTO_POSTURE.md
// (W41-12); a test keeps them free of decrypt, get-secret and object-read.
const awsReadOnlyPolicy = `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "KryptkeeperCryptoInventoryRead",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "kms:ListKeys", "kms:ListAliases", "kms:DescribeKey",
        "kms:GetKeyRotationStatus", "kms:GetKeyPolicy", "kms:ListGrants",
        "s3:ListAllMyBuckets", "s3:GetEncryptionConfiguration",
        "ec2:DescribeVolumes", "ec2:GetEbsEncryptionByDefault", "ec2:GetEbsDefaultKmsKeyId",
        "rds:DescribeDBInstances", "rds:DescribeDBClusters",
        "dynamodb:ListTables", "dynamodb:DescribeTable",
        "secretsmanager:ListSecrets", "secretsmanager:ListSecretVersionIds",
        "sqs:ListQueues", "sqs:GetQueueAttributes",
        "sns:ListTopics", "sns:GetTopicAttributes",
        "elasticfilesystem:DescribeFileSystems"
      ],
      "Resource": "*"
    }
  ]
}`

const azureReadOnlyPolicy = `Grant the principal read access only.
At the subscription: the /read actions for Microsoft.KeyVault/vaults, Microsoft.Storage/storageAccounts, Microsoft.Compute/disks, Microsoft.Compute/diskEncryptionSets and Microsoft.Sql/servers (including encryptionProtector).
In each vault: key list, get and getrotationpolicy (access policy), or the data action Microsoft.KeyVault/vaults/keys/read (RBAC).
Not the key operations (sign, decrypt, wrap, unwrap).`

const gcpReadOnlyPolicy = `Custom role with these permissions only:
resourcemanager.projects.get, cloudkms.locations.list, cloudkms.keyRings.list, cloudkms.cryptoKeys.list, cloudkms.cryptoKeys.get,
storage.buckets.list, storage.buckets.get, compute.disks.list, bigquery.datasets.get, bigquery.datasets.list, cloudsql.instances.list.`

func cloudPlan(a AccessAccount, s AccessSourceRef) PlanCloud {
	pc := PlanCloud{SourceID: s.SourceID, Provider: s.Provider, Name: s.Name, CredentialID: a.CredentialID, Findings: []string{}}
	switch s.Provider {
	case "aws":
		pc.PolicyName, pc.Policy = "KryptkeeperCryptoInventoryRead", awsReadOnlyPolicy
	case "azure":
		pc.PolicyName, pc.Policy = "Kryptkeeper crypto inventory read-only", azureReadOnlyPolicy
	case "gcp":
		pc.PolicyName, pc.Policy = "Kryptkeeper crypto inventory read-only", gcpReadOnlyPolicy
	}
	// The payload is never read, so the credential type stands in: a cloud_iam
	// credential holds a stored key or client secret, which does not expire on its own.
	if a.Type == CredentialTypeCloudIAM {
		pc.Findings = append(pc.Findings, "The source uses a stored access key that does not expire. Prefer an assumed role or a federated, short-lived token.")
	}
	return pc
}
