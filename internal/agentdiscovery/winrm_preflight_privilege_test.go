// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package agentdiscovery

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kryptkeeper/internal/hostcrypto"
)

func winrmTestdata(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "winrm", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestParseWinPrivilegeClass(t *testing.T) {
	cases := []struct{ file, want string }{
		{"whoami_groups_admin.csv", WinPrivilegeAdmin},
		{"whoami_groups_standard.csv", WinPrivilegeLimited},
		{"whoami_groups_filtered.csv", WinPrivilegeLimited},
	}
	for _, c := range cases {
		if got := ParseWinPrivilegeClass(winrmTestdata(t, c.file)); got != c.want {
			t.Errorf("%s: got %q want %q", c.file, got, c.want)
		}
	}
	for _, junk := range []string{"", "ERROR: Access is denied.", "not,a,listing"} {
		if got := ParseWinPrivilegeClass(junk); got != "" {
			t.Errorf("%q: a failed probe must stay empty, got %q", junk, got)
		}
	}
}

// accountServer answers each command by its text so one Scan reaches every
// reader: whoami (the class), the BitLocker script, anything else empty.
func accountServer(t *testing.T, whoami, bitlocker string) *httptest.Server {
	t.Helper()
	blEnc := xmlEscape(powerShellEncode(hostcrypto.BitLockerScript))
	var out string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		switch {
		case strings.Contains(body, "transfer/Create"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="x"><s:Body><ResourceCreated><ReferenceParameters><SelectorSet><Selector Name="ShellId">S</Selector></SelectorSet></ReferenceParameters></ResourceCreated></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Command"):
			switch {
			case strings.Contains(body, "<rsp:Command>whoami</rsp:Command>"):
				out = whoami
			case strings.Contains(body, blEnc):
				out = bitlocker
			default:
				out = ""
			}
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="x"><s:Body><CommandResponse><CommandId>C</CommandId></CommandResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Receive"):
			_, _ = io.WriteString(w, fmt.Sprintf(`<s:Envelope xmlns:s="x"><s:Body><ReceiveResponse><Stream Name="stdout">%s</Stream><CommandState State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><ExitCode>0</ExitCode></CommandState></ReceiveResponse></s:Body></s:Envelope>`,
				base64.StdEncoding.EncodeToString([]byte(out))))
		default:
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="x"><s:Body/></s:Envelope>`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func scanWith(srv *httptest.Server) AgentlessScanResult {
	shell := NewWSManShell(WinRMConfig{EndpointURL: srv.URL, Username: "u", Password: "p"}, srv.Client())
	return NewAgentlessWinRMScanner(shell, "h").Scan(context.Background())
}

func TestScanRecordsAdministratorClassAndVolumes(t *testing.T) {
	srv := accountServer(t, winrmTestdata(t, "whoami_groups_admin.csv"), fixtureBL(t, "decrypted"))
	res := scanWith(srv)
	if res.PrivilegeClass != WinPrivilegeAdmin {
		t.Fatalf("class %q", res.PrivilegeClass)
	}
	if res.Storage == nil || res.Storage.Status != hostcrypto.StatusOK || len(res.Storage.Volumes) != 2 {
		t.Fatalf("storage %+v", res.Storage)
	}
}

func TestScanStandardUserIsLimitedAndNeverNotEncrypted(t *testing.T) {
	for _, fx := range []string{"access-denied", "volume-denied"} {
		srv := accountServer(t, winrmTestdata(t, "whoami_groups_standard.csv"), fixtureBL(t, fx))
		res := scanWith(srv)
		if res.PrivilegeClass != WinPrivilegeLimited {
			t.Fatalf("%s: class %q", fx, res.PrivilegeClass)
		}
		rep := res.Storage
		if rep == nil || rep.Status != hostcrypto.StatusPartial || !strings.Contains(rep.Detail, "needs an administrator or the BitLocker namespace grant") {
			t.Fatalf("%s: %+v", fx, rep)
		}
		for _, v := range rep.Volumes {
			if v.Encryption != hostcrypto.EncUnknown || !strings.Contains(v.UnknownReason, "needs an administrator") {
				t.Errorf("%s: volume %+v", fx, v)
			}
		}
	}
}

func TestAccessDeniedClassCarriesFixAndNoCredential(t *testing.T) {
	// Recorded in W45-09: HTTP 401 at authentication (not in the group or the
	// RootSDDL) and HTTP 500 WSManFault 5 on Create (group present, RootSDDL not).
	f := newWSManFixture(t, "")
	shell := NewWSManShell(WinRMConfig{EndpointURL: f.srv.URL, Username: "kk-discovery", Password: "hunter2-secret"}, f.srv.Client())
	res := NewAgentlessWinRMScanner(shell, "h").Scan(context.Background())
	if len(res.Errors) != 1 || !strings.Contains(res.Errors[0], WinRMAccessDenied) || !strings.Contains(res.Errors[0], "Remote Management Users") {
		t.Fatalf("401: %v", res.Errors)
	}
	if strings.Contains(res.Errors[0], "hunter2") || strings.Contains(res.Errors[0], "kk-discovery") {
		t.Fatalf("credential in message: %s", res.Errors[0])
	}
	srv := preflightServer(t, "no_shell", "")
	defer srv.Close()
	got := runPreflight(t, srv)
	if got.Level != PreflightNoShell || got.ErrorClass != WinRMAccessDenied {
		t.Fatalf("%+v", got)
	}
	res = scanWith(srv)
	if len(res.Errors) != 1 || !strings.Contains(res.Errors[0], WinRMAccessDenied) || !strings.Contains(res.Errors[0], "RootSDDL does not admit") {
		t.Fatalf("500/5: %v", res.Errors)
	}
}
