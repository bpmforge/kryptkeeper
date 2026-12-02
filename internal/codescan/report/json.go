// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package report renders a scan Result for people and pipelines. Result has
// no field that can hold source text, so neither renderer can leak it (D-346).
package report

import (
	"bytes"
	"encoding/json"
	"io"

	"kryptkeeper/internal/codescan"
)

// WriteJSON writes res indented, in struct field order, with a trailing newline.
func WriteJSON(w io.Writer, res *codescan.Result) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}
