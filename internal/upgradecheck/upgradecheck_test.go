// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package upgradecheck

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func run(t *testing.T, scope Scope, c ...Check) Report {
	t.Helper()
	var r Registry
	r.Register(c...)
	return r.Run(context.Background(), scope)
}

func names(rep Report, id string) []string {
	for _, f := range rep.Findings {
		if f.ID == id {
			return f.Names
		}
	}
	return nil
}

func TestChannelRemovedRules(t *testing.T) {
	c := ChannelRemovedRules(func(context.Context) ([]RuleRef, error) {
		return []RuleRef{
			{Name: "marked", Channel: "plugin", Target: "kryptkeeper.other/c", Tenant: "a", ChannelRemoved: true},
			{Name: "by-target", Channel: "plugin", Target: OpsgeniePluginID + "/cred-1", Tenant: "a"},
			{Name: "chat", Channel: "plugin", Target: "kryptkeeper.teams/cred-2", Tenant: "a"},
			{Name: "mail", Channel: "email", Target: OpsgeniePluginID + "/x", Tenant: "a"},
			{Name: "other-tenant", Channel: "plugin", Target: OpsgeniePluginID + "/c", Tenant: "b"},
		}, nil
	})
	got := names(run(t, Scope{Tenant: "a"}, c), IDChannelRemoved)
	if len(got) != 2 || got[0] != "by-target" || got[1] != "marked" {
		t.Fatalf("tenant a: %v", got)
	}
	if got := names(run(t, Scope{All: true}, c), IDChannelRemoved); len(got) != 3 {
		t.Fatalf("all: %v", got)
	}
}

func TestNewChecksNameThemselvesWhenTheirSourceIsMissing(t *testing.T) {
	for _, c := range []Check{ChannelRemovedRules(nil), NoSecondApprover(nil), ActSourcesWithoutWriteCredential(nil)} {
		rep := run(t, Scope{All: true}, c)
		if len(rep.Findings) != 0 || len(rep.Unchecked) != 1 || rep.Unchecked[0] != c.ID {
			t.Errorf("%s: %+v", c.ID, rep)
		}
	}
}

func TestNoSecondApproverNeedsTwo(t *testing.T) {
	c := NoSecondApprover(func(context.Context) ([]ActionTenant, error) {
		return []ActionTenant{{Tenant: "", Approvers: 1}, {Tenant: "acme", Approvers: 0}, {Tenant: "globex", Approvers: 2}}, nil
	})
	got := names(run(t, Scope{All: true}, c), IDNoSecondAppr)
	if len(got) != 2 || got[0] != "acme (0 approvers)" || got[1] != "default (1 approver)" {
		t.Fatalf("got %v", got)
	}
	if got := names(run(t, Scope{Tenant: "acme"}, c), IDNoSecondAppr); len(got) != 1 {
		t.Fatalf("tenant scope: %v", got)
	}
}

func TestActSourcesWithoutWriteCredential(t *testing.T) {
	c := ActSourcesWithoutWriteCredential(func(context.Context) ([]ActSourceRef, error) {
		return []ActSourceRef{{Name: "aws-prod", Tenant: "a"}, {Name: "gcp", Tenant: "a", HasWriteCredential: true}}, nil
	})
	if got := names(run(t, Scope{All: true}, c), IDActNoWriteCred); len(got) != 1 || got[0] != "aws-prod" {
		t.Fatalf("got %v", got)
	}
}

func TestKeyInventoryCallers(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC) }
	var since time.Time
	c := KeyInventoryCallers(func(_ context.Context, _ Scope, s time.Time) ([]KeyCaller, error) {
		since = s
		return []KeyCaller{{KeyID: "k1", Tenant: "a"}, {KeyID: "k2", Tenant: "b"}}, nil
	}, now)
	rep := run(t, Scope{Tenant: "a"}, c)
	if got := names(rep, IDKeyInventory); len(got) != 1 || got[0] != "k1" {
		t.Fatalf("got %v", got)
	}
	if want := now().Add(-30 * 24 * time.Hour); !since.Equal(want) {
		t.Errorf("since %v, want %v", since, want)
	}
	nilSrc := run(t, Scope{All: true}, KeyInventoryCallers(nil, now))
	if len(nilSrc.Findings) != 0 || len(nilSrc.Unchecked) != 0 {
		t.Errorf("nil source must report nothing: %+v", nilSrc)
	}
}

func TestPlainHTTPAgentsByBuild(t *testing.T) {
	c := PlainHTTPAgents(func(context.Context) ([]AgentRef, error) {
		return []AgentRef{
			{"old", "1.0.9"}, {"edge", "v1.1.0"}, {"fixed", "1.1.1"}, {"new", "v1.7.0-rc1"},
			{"silent", ""}, {"dev", "dev"}, {"pre", "0.9.0"},
		}, nil
	})
	got := names(run(t, Scope{All: true}, c), IDPlainHTTPAgent)
	if strings.Join(got, ",") != "edge,old,pre,silent" {
		t.Fatalf("got %v", got)
	}
	if rep := run(t, Scope{Tenant: "a"}, c); len(rep.Findings) != 0 {
		t.Errorf("agents are instance-wide: tenant scope must not see them: %+v", rep)
	}
}

func TestRetiredSignerPlugins(t *testing.T) {
	c := RetiredSignerPlugins(func(context.Context) ([]PluginRef, error) {
		return []PluginRef{
			{"p.old", "1.0.0", "gone"}, {"p.ok", "1.0.0", "live"}, {"p.community", "2.0.0", ""},
		}, nil
	}, func() map[string]bool { return map[string]bool{"live": true} })
	got := names(run(t, Scope{All: true}, c), IDRetiredSigner)
	if len(got) != 1 || got[0] != "p.old@1.0.0" {
		t.Fatalf("got %v", got)
	}
	if rep := run(t, Scope{Tenant: "a"}, c); len(rep.Findings) != 0 {
		t.Errorf("plugins are instance-wide: %+v", rep)
	}
}

func TestForeignCredentialConnectors(t *testing.T) {
	c := ForeignCredentialConnectors(func(context.Context) ([]ConnectorRef, error) {
		return []ConnectorRef{
			{Name: "own", Tenant: "a", HasCredential: true, CredentialFound: true, CredentialTenant: "a", CredentialTypeOK: true},
			{Name: "foreign", Tenant: "a", HasCredential: true, CredentialFound: true, CredentialTenant: "b", CredentialTypeOK: true},
			{Name: "wrong-type", Tenant: "a", HasCredential: true, CredentialFound: true, CredentialTenant: "a"},
			{Name: "legacy-blank", Tenant: "", HasCredential: true, CredentialFound: true, CredentialTenant: "default", CredentialTypeOK: true},
			{Name: "no-cred", Tenant: "a"},
			{Name: "dangling", Tenant: "a", HasCredential: true},
			{Name: "theirs", Tenant: "b", HasCredential: true, CredentialFound: true, CredentialTenant: "a", CredentialTypeOK: true},
		}, nil
	})
	got := names(run(t, Scope{Tenant: "a"}, c), IDForeignCred)
	if strings.Join(got, ",") != "foreign,wrong-type" {
		t.Fatalf("tenant a: %v", got)
	}
	if got := names(run(t, Scope{All: true}, c), IDForeignCred); len(got) != 3 {
		t.Fatalf("all: %v", got)
	}
}

func TestRunErrorsAreReportedNotHidden(t *testing.T) {
	boom := Check{ID: "boom", List: func(context.Context, Scope) ([]Item, error) { return nil, errors.New("db down") }}
	rep := run(t, Scope{All: true}, boom)
	if len(rep.Unchecked) != 1 || rep.Unchecked[0] != "boom" || len(rep.Findings) != 0 {
		t.Fatalf("%+v", rep)
	}
}

func TestNamesAreCleanedDedupedAndCapped(t *testing.T) {
	c := Check{ID: "x", List: func(context.Context, Scope) ([]Item, error) {
		items := []Item{{Name: "a\x1b[31mred\nline"}, {Name: " dup "}, {Name: "dup"}, {Name: ""}, {Name: strings.Repeat("é", 200)}}
		for i := 0; i < 80; i++ {
			items = append(items, Item{Name: fmt.Sprintf("n%03d", i)})
		}
		return items, nil
	}}
	f := run(t, Scope{All: true}, c).Findings[0]
	if f.Count != 83 || len(f.Names) != 50 {
		t.Fatalf("count %d names %d", f.Count, len(f.Names))
	}
	for _, n := range f.Names {
		if strings.ContainsAny(n, "\x1b\n") || len([]rune(n)) > 80 {
			t.Errorf("unclean name %q", n)
		}
	}
}

func TestEmptyReportIsNotNil(t *testing.T) {
	rep := (&Registry{}).Run(context.Background(), Scope{All: true})
	if rep.Findings == nil || rep.Unchecked == nil {
		t.Fatal("slices must marshal as [] not null")
	}
}
