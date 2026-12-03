// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"testing"

	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/hostcrypto"
)

// W45-15 live VM run: the target-storage ingest wrote actor_type "discovery"
// (and SCIM wrote "scim"), neither in the audit_log CHECK, so on SQLite the
// row was refused and only logged. The vocabulary is user, api_key, system,
// agent, workload.
var validAuditActorTypes = map[string]bool{"user": true, "api_key": true, "system": true, "agent": true, "workload": true}

func TestAuditActorTypeLiteralsAreInVocabulary(t *testing.T) {
	seen := 0
	for _, path := range nonTestGoFiles(t, ".") {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		check := func(e ast.Expr) {
			bl, ok := e.(*ast.BasicLit)
			if !ok || bl.Kind != token.STRING {
				return
			}
			seen++
			if v, _ := strconv.Unquote(bl.Value); !validAuditActorTypes[v] {
				t.Errorf("%s: audit actor type %s is not in the audit_log vocabulary; the row would be refused", fset.Position(bl.Pos()), bl.Value)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.KeyValueExpr:
				if k, ok := x.Key.(*ast.Ident); ok && k.Name == "ActorType" {
					check(x.Value)
				}
			case *ast.CallExpr:
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "auditRefresh" && len(x.Args) > 1 {
					check(x.Args[1])
				}
			}
			return true
		})
	}
	if seen < 30 {
		t.Fatalf("scanned only %d actor type literals; the scan is no longer finding the call sites", seen)
	}
}

// The agentless target storage path must land its audit row on the real
// SQLite store, not just on a stub that accepts anything.
func TestTargetStorageAuditRowIsStoredOnSQLite(t *testing.T) {
	h := newBluetoothHarness(t)
	audit := realSQLiteAuditProvider(t)
	ing := newBluetoothIngest(h.svc, audit)
	rep := storageBlock(hostcrypto.StatusOK)
	ing.recordTargetStorage(context.Background(), ManagedTarget{ID: "t1", Name: "linux", Tenant: "tenant-a"}, rep)
	res, err := audit.ListEntries(context.Background(), AuditListQuery{Action: "crypto_source.refresh"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 1 {
		t.Fatalf("crypto_source.refresh rows stored = %d, want 1 (append refused?)", res.Total)
	}
}

func TestCryptoRefreshReportAuditRowIsStoredOnSQLite(t *testing.T) {
	audit := realSQLiteAuditProvider(t)
	report := cryptoRefreshReport(audit)
	for _, trigger := range []string{"schedule", "manual"} {
		report(context.Background(), cryptoinventory.RunReport{Trigger: trigger, Source: cryptoinventory.Source{ID: "s-" + trigger}, Status: cryptoinventory.StatusOK})
	}
	res, err := audit.ListEntries(context.Background(), AuditListQuery{Action: "crypto_source.refresh"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 2 {
		t.Fatalf("rows stored = %d, want 2", res.Total)
	}
}
