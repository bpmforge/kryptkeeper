// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/privexec"
)

var fixedNow = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

func graphFor(t *testing.T, creds []OutboundCredentialMeta, targets []AccessTargetRow, files []AccessFileRow, extra func(*fakeAccessDeps)) AccessGraph {
	t.Helper()
	d := fakeAccessDeps{creds: creds, targets: targets, files: files}
	if extra != nil {
		extra(&d)
	}
	g, err := BuildAccessGraph(context.Background(), d, "t")
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func sshCred(id string) OutboundCredentialMeta {
	return OutboundCredentialMeta{ID: id, Name: "key-" + id, CredentialType: "ssh_key", Tenant: "t", Source: "local"}
}

func cmdText(h PlanHost) string {
	var b strings.Builder
	for _, c := range h.Commands {
		b.WriteString(c.Text + "\n")
	}
	return b.String()
}

func TestLeastPrivilegePostureTable(t *testing.T) {
	cases := []struct {
		name      string
		install   string
		server    string
		files     []AccessFileRow
		class     string
		wantCmd   []string
		wantNoCmd []string
	}{
		{"scan only readable", "agent", "", []AccessFileRow{{ID: "f1", Path: "/etc/ssl/a.pem", Kind: "pem", Mode: "644", Fingerprints: []string{"fp1"}}}, "none", nil, []string{"sudoers", "useradd"}},
		{"scan only ls-style mode", "agent", "", []AccessFileRow{{ID: "f1", Path: "/etc/ssl/a.pem", Kind: "pem", Mode: "-rw-r--r--"}}, "none", nil, nil},
		{"root-owned 0600 key", "agent", "", []AccessFileRow{{ID: "f1", Path: "/etc/ssl/a.key", Kind: "key", Mode: "600", Owner: "root"}}, "helper", []string{"visudo -cf", privexec.DefaultHelperPath, "NOPASSWD: " + privexec.DefaultHelperPath}, []string{"setfacl", "reload"}},
		{"no files recorded", "agent", "", nil, "helper", []string{"visudo -cf"}, nil},
		{"managed nginx", "ssh", "nginx", []AccessFileRow{{ID: "f1", Path: "/etc/nginx/tls.key", Kind: "key", Mode: "600", Owner: "root", ServiceName: "nginx", ServiceUID: intPtr(33)}},
			"helper", []string{privexec.DefaultHelperPath + " reload nginx", privexec.DefaultHelperPath + " config-test nginx", "setfacl -m u:33:r /etc/nginx/tls.key"}, []string{"u:nginx"}},
		{"managed nginx read by root master", "ssh", "nginx", []AccessFileRow{{ID: "f1", Path: "/etc/nginx/tls.key", Kind: "key", Mode: "600", Owner: "root", ServiceName: "nginx", ServiceUID: intPtr(0)}},
			"helper", []string{privexec.DefaultHelperPath + " reload nginx"}, []string{"setfacl"}},
		{"managed nginx, no process seen", "ssh", "nginx", []AccessFileRow{{ID: "f1", Path: "/etc/nginx/tls.key", Kind: "key", Mode: "600", Owner: "root", ServiceTech: "nginx"}},
			"helper", []string{privexec.DefaultHelperPath + " reload nginx"}, []string{"setfacl -m"}},
		{"managed readable still helper", "ssh", "haproxy", []AccessFileRow{{ID: "f1", Path: "/etc/ssl/a.pem", Kind: "pem", Mode: "644"}}, "helper", []string{" reload haproxy"}, []string{"setfacl"}},
		{"managed unknown server", "ssh", "weird", []AccessFileRow{{ID: "f1", Path: "/etc/ssl/a.key", Kind: "key", Mode: "600"}}, "helper", nil, []string{"reload"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for i := range tc.files {
				tc.files[i].Tenant, tc.files[i].TargetID = "t", "t1"
			}
			g := graphFor(t, []OutboundCredentialMeta{sshCred("c1")},
				[]AccessTargetRow{{ID: "t1", Name: "Web Server 01", Host: "h", Tenant: "t", InstallMode: tc.install, InstallServerType: tc.server, CredentialRef: "c1", LastPrivilegeClass: "root"}}, tc.files, nil)
			plan := ComputePrivilegePlan(g, nil, fixedNow)
			if len(plan.Hosts) != 1 {
				t.Fatalf("hosts = %d", len(plan.Hosts))
			}
			h := plan.Hosts[0]
			if h.ProposedClass != tc.class {
				t.Fatalf("class = %q want %q", h.ProposedClass, tc.class)
			}
			if h.ProposedAccount != "kk-web-server-01" {
				t.Fatalf("account = %q", h.ProposedAccount)
			}
			text := cmdText(h)
			for _, w := range tc.wantCmd {
				if !strings.Contains(text, w) {
					t.Errorf("commands lack %q:\n%s", w, text)
				}
			}
			for _, w := range tc.wantNoCmd {
				if strings.Contains(text, w) {
					t.Errorf("commands contain %q:\n%s", w, text)
				}
			}
			if len(h.Removes) == 0 || plan.Summary.HostsLosingRoot != 1 || plan.Summary.StandingSuperuser != 1 {
				t.Fatalf("root removal not reported: %+v %+v", h.Removes, plan.Summary)
			}
			raw, _ := json.Marshal(plan)
			if strings.Contains(strings.ToLower(string(raw)), "chown") {
				t.Fatal("plan mentions chown")
			}
		})
	}
}

func TestLeastPrivilegeSudoersIsHelperRenderer(t *testing.T) {
	g := graphFor(t, []OutboundCredentialMeta{sshCred("c1")},
		[]AccessTargetRow{{ID: "t1", Name: "db", Host: "h", Tenant: "t", InstallMode: "agent", CredentialRef: "c1"}},
		[]AccessFileRow{{ID: "f1", Tenant: "t", TargetID: "t1", Path: "/etc/ssl/a.key", Kind: "key", Mode: "600"}}, nil)
	h := ComputePrivilegePlan(g, nil, fixedNow).Hosts[0]
	want, err := privexec.Sudoers("kk-db", privexec.ModeHelper, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range h.Commands {
		if c.Text == want {
			found = true
		}
	}
	if !found {
		t.Fatal("sudoers text is not the privexec helper rendering")
	}
}

func TestLeastPrivilegeReloadTableMatchesHelper(t *testing.T) {
	for typ, verbs := range helperReload {
		for _, v := range verbs {
			arg := strings.Fields(v)[1]
			if !strings.Contains(privexec.HelperScript, arg) {
				t.Errorf("%s: helper script does not know %q", typ, arg)
			}
		}
	}
}

func TestLeastPrivilegeModeParsing(t *testing.T) {
	for mode, want := range map[string]bool{"644": true, "0644": true, "600": false, "640": false, "0": false, "": false, "junk": false, "-rw-------": false, "-rw-r--r--": true, "4755": true} {
		if got := modeWorldReadable(mode); got != want {
			t.Errorf("%q = %v want %v", mode, got, want)
		}
	}
}

type neverReadable struct{}

func (neverReadable) ReadableWithoutPrivilege(AccessHost, AccessItem) bool { return false }

func TestLeastPrivilegeCustomPostureLookup(t *testing.T) {
	g := graphFor(t, []OutboundCredentialMeta{sshCred("c1")},
		[]AccessTargetRow{{ID: "t1", Name: "x", Host: "h", Tenant: "t", InstallMode: "agent", CredentialRef: "c1"}},
		[]AccessFileRow{{ID: "f1", Tenant: "t", TargetID: "t1", Path: "/a.pem", Kind: "pem", Mode: "644"}}, nil)
	if c := ComputePrivilegePlan(g, neverReadable{}, fixedNow).Hosts[0].ProposedClass; c != "helper" {
		t.Fatalf("class = %q", c)
	}
}

func TestLeastPrivilegeWindowsKubernetesCloudConnectors(t *testing.T) {
	win := OutboundCredentialMeta{ID: "w", Name: "win", CredentialType: CredentialTypeWindowsPassword, Tenant: "t", Source: "local"}
	cloud := OutboundCredentialMeta{ID: "cl", Name: "cloudkey", CredentialType: CredentialTypeCloudIAM, Tenant: "t", Source: "local"}
	kube := OutboundCredentialMeta{ID: "k", Name: "kube", CredentialType: "api_token", Tenant: "t", Source: "local"}
	g := graphFor(t, []OutboundCredentialMeta{win, cloud, kube}, []AccessTargetRow{
		{ID: "tw", Name: "iis1", Host: "w1", Tenant: "t", InstallMode: "iis", CredentialRef: "w", LastPrivilegeClass: "admin"},
		{ID: "tk", Name: "cluster", Host: "k1", Tenant: "t", InstallMode: "k8s", CredentialRef: "k", LastPrivilegeClass: ""},
	}, []AccessFileRow{
		{ID: "s1", Tenant: "t", TargetID: "tk", Host: "k1", Path: "prod/tls-a", Kind: "pem"},
		{ID: "s2", Tenant: "t", TargetID: "tk", Host: "k1", Path: "prod/tls-b", Kind: "pem"},
		{ID: "s3", Tenant: "t", TargetID: "tk", Host: "k1", Path: "stage/tls-c", Kind: "pem"},
		{ID: "s4", Tenant: "t", TargetID: "tk", Host: "k1", Path: "BAD NS/x", Kind: "pem"},
	}, func(d *fakeAccessDeps) {
		d.refs = []AccessReferenceRow{{Kind: AccessRefITSM, ID: "i1", Name: "jira", Tenant: "t", CredentialRef: "cl"}}
		d.csrcs = []AccessCryptoSourceRow{
			{ID: "sa", Tenant: "t", Provider: "aws", Name: "a", CredentialRef: "cl"},
			{ID: "sb", Tenant: "t", Provider: "azure", Name: "b", CredentialRef: "cl"},
			{ID: "sc", Tenant: "t", Provider: "gcp", Name: "c", CredentialRef: "cl"},
		}
	})
	p := ComputePrivilegePlan(g, nil, fixedNow)
	byTarget := map[string]PlanHost{}
	for _, h := range p.Hosts {
		byTarget[h.TargetID] = h
	}
	w := byTarget["tw"]
	if w.NotLabProven || w.Platform != AccessPlatformWindows || len(w.Guidance) < 3 || len(w.Removes) != 1 || len(w.Commands) != 1 {
		t.Fatalf("windows host = %+v", w)
	}
	all := strings.Join(w.Guidance, "\n") + w.Commands[0].Text
	if !strings.Contains(w.Commands[0].Text, "Enable-KryptkeeperDiscovery.ps1 -Account 'kk-iis1'") || strings.Contains(all, "gMSA") || strings.Contains(strings.ToLower(all), "create a jea") {
		t.Fatalf("windows guidance = %q", all)
	}
	k := byTarget["tk"]
	if len(k.Commands) != 2 {
		t.Fatalf("k8s commands = %d", len(k.Commands))
	}
	prod := k.Commands[0].Text
	if !strings.Contains(prod, `resourceNames: ["tls-a", "tls-b"]`) || !strings.Contains(prod, `verbs: ["get", "update", "patch"]`) || !strings.Contains(prod, "namespace: prod") || strings.Contains(prod, "stage") {
		t.Fatalf("prod role:\n%s", prod)
	}
	if !strings.Contains(prod, "kind: RoleBinding") || strings.Contains(prod, "ClusterRole") {
		t.Fatalf("binding:\n%s", prod)
	}
	if len(p.Connectors) != 1 || !p.Connectors[0].CheckWithVendor || p.Connectors[0].Advice == "" {
		t.Fatalf("connectors = %+v", p.Connectors)
	}
	if len(p.CloudSources) != 3 {
		t.Fatalf("cloud = %+v", p.CloudSources)
	}
	for _, c := range p.CloudSources {
		if c.Policy == "" || len(c.Findings) != 1 || !strings.Contains(c.Findings[0], "does not expire") {
			t.Fatalf("cloud plan = %+v", c)
		}
		for _, banned := range []string{"kms:Decrypt", "GetSecretValue", "s3:GetObject"} {
			if strings.Contains(c.Policy, banned) {
				t.Fatalf("%s policy grants %s", c.Provider, banned)
			}
		}
	}
	if p.Summary.Accounts != 3 || p.Summary.HostsLosingRoot != 1 {
		t.Fatalf("summary = %+v", p.Summary)
	}
}

func TestLeastPrivilegeSummaryAndDeterminism(t *testing.T) {
	var targets []AccessTargetRow
	var files []AccessFileRow
	for _, n := range []string{"c", "a", "b"} {
		targets = append(targets, AccessTargetRow{ID: "t" + n, Name: "host-" + n, Host: n, Tenant: "t", InstallMode: "agent", CredentialRef: "c1", LastPrivilegeClass: "root"})
		files = append(files, AccessFileRow{ID: "f" + n, Tenant: "t", TargetID: "t" + n, Path: "/etc/ssl/x.pem", Kind: "pem", Mode: "644"})
	}
	bootstrap := sshCred("c2")
	bootstrap.BootstrapState = BootstrapStateActive
	targets = append(targets, AccessTargetRow{ID: "tz", Name: "z", Host: "z", Tenant: "t", CredentialRef: "c2", LastPrivilegeClass: "root"})
	g := graphFor(t, []OutboundCredentialMeta{sshCred("c1"), bootstrap}, targets, files, nil)
	p1, _ := json.Marshal(ComputePrivilegePlan(g, nil, fixedNow))
	p2, _ := json.Marshal(ComputePrivilegePlan(g, nil, fixedNow))
	if !reflect.DeepEqual(p1, p2) {
		t.Fatal("plan is not deterministic")
	}
	p := ComputePrivilegePlan(g, nil, fixedNow)
	if p.PlanVersion != 1 || p.Summary.Accounts != 2 || p.Summary.Hosts != 4 || p.Summary.HostsLosingRoot != 4 {
		t.Fatalf("summary = %+v", p.Summary)
	}
	// The active bootstrap credential is broad on purpose and not counted as standing.
	if p.Summary.StandingSuperuser != 1 {
		t.Fatalf("standing = %d", p.Summary.StandingSuperuser)
	}
	wantRem := []string{"key-c1 holds root on 3 hosts: needed on 0", "key-c2 holds root on 1 hosts: needed on 0"}
	if !reflect.DeepEqual(p.Summary.Removals, wantRem) {
		t.Fatalf("removals = %v", p.Summary.Removals)
	}
	names := []string{}
	for _, h := range p.Hosts {
		names = append(names, h.TargetName)
	}
	if strings.Join(names, ",") != "host-a,host-b,host-c,z" {
		t.Fatalf("order = %v", names)
	}
}

func TestLeastPrivilegeAccountNameSanitised(t *testing.T) {
	for in, want := range map[string]string{"": "kk-scan", "Web 01!": "kk-web-01", "---": "kk-scan", strings.Repeat("a", 60): "kk-" + strings.Repeat("a", 29)} {
		got := proposedAccountName(in)
		if got != want || !planUserRE.MatchString(got) {
			t.Errorf("%q -> %q want %q", in, got, want)
		}
	}
}
