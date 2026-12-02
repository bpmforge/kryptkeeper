// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package btposture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func FuzzBondRecord(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join("testdata", "info", "*.info"))
	for _, p := range files {
		if b, err := os.ReadFile(p); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte("[LongTermKey]\nAuthenticated=true\nEncSize=99\n[PeripheralLongTermKey]\n=\n[\n]"))
	f.Fuzz(func(t *testing.T, data []byte) {
		fields, err := ParseInfo(strings.NewReader(string(data)))
		if err != nil {
			return
		}
		// Whatever the input, what survives must be valid for the report.
		b := Bond{
			DeviceRef: strings.Repeat("a", 32), Technologies: fields.technologies, AddressType: fields.addressType,
			MajorClass: majorClass(fields.class), ClassicKeyType: fields.classicKeyType, PINLength: fields.pinLength,
			LEKeyType: fields.leKeyType, LEEncSize: fields.leEncSize, PeripheralKeyType: fields.periKeyType, PeripheralEncSize: fields.periEncSize,
		}
		if err := (Report{Status: StatusOK, Bonds: []Bond{b}}).Validate(); err != nil {
			t.Fatalf("parsed fields fail validation: %v", err)
		}
	})
}

func FuzzMgmtResponse(f *testing.F) {
	f.Add(controllerBytes([6]byte{1, 2, 3, 4, 5, 6}, 12, settingSecureCon, settingSSP))
	f.Add(pkt(1, 0, 4, 0, 0, 1, 2, 3))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if ci, err := DecodeControllerInfo(data); err == nil {
			var a Adapter
			applySettings(&a, ci)
			if err := (Report{Status: StatusOK, Adapters: []Adapter{a}}).Validate(); err != nil {
				t.Fatalf("decoded adapter fails validation: %v", err)
			}
		}
		decodeIndexList(data)
		mgmtReply(data, 4, 0)
	})
}
