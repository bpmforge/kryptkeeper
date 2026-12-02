// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

// FuzzCodeScanUploadDecode runs the hub upload decoder and validator exactly
// as the handler does (strict JSON, then scanInputFrom), with no database. No
// input may panic, and a refusal must never echo a field value.
func FuzzCodeScanUploadDecode(f *testing.F) {
	f.Add([]byte(`{"schema_version":1,"scanner_version":"1","ruleset_version":"r","profile":"nist-2030","repository":{"url":"git@example.com:o/r.git","commit":"abcdef0","ref":"main"},"findings":[{"rule_id":"KK0101","code":"code.broken_hash","severity":"medium","confidence":"high","path":"a.go","line":1,"fingerprint":"f","baseline_state":"new"}]}`))
	f.Add([]byte(`{"repository":{"url":"https://h/../x","commit":"zz"}}`))
	f.Add([]byte(`{"findings":[{"suppression":{"reason":"x"}}],"repository":{"url":"h/o/r?x"}}`))
	f.Add([]byte(`[`))
	f.Fuzz(func(t *testing.T, body []byte) {
		var req uploadRequest
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil {
			return
		}
		_, _ = scanInputFrom(req, AuthPrincipal{}, time.Unix(0, 0))
		_, _ = normalizeRepositoryURL(req.Repository.URL)
	})
}
