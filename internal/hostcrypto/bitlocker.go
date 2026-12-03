// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// W44-04 (D-363): Windows BitLocker over WMI. Only the read-only status
// methods of Win32_EncryptableVolume are used. The methods that return a
// recovery password, an external key or a key package are never called, and
// the script drops the key protector ids, so nothing secret can reach the
// output (a test scans this package's source for any other method name).
//
// Documentation, checked 2026-12-02:
//   class and properties (DeviceID, DriveLetter, VolumeType 0 system, 1 fixed,
//   2 removable):  https://learn.microsoft.com/windows/win32/secprov/win32-encryptablevolume
//   GetProtectionStatus (0 off, 1 on, 2 unknown):
//     https://learn.microsoft.com/windows/win32/secprov/getprotectionstatus-win32-encryptablevolume
//   GetConversionStatus (out ConversionStatus 0..5, EncryptionPercentage; in PrecisionFactor):
//     https://learn.microsoft.com/windows/win32/secprov/getconversionstatus-win32-encryptablevolume
//   GetEncryptionMethod (0 none, 1..4 AES, 5 hardware, 6 XTS-AES 128, 7 XTS-AES 256):
//     https://learn.microsoft.com/windows/win32/secprov/getencryptionmethod-win32-encryptablevolume
//   GetLockStatus (0 unlocked, 1 locked):
//     https://learn.microsoft.com/windows/win32/secprov/getlockstatus-win32-encryptablevolume
//   GetKeyProtectors (in KeyProtectorType, 0 = all; out the protector ids) and
//   GetKeyProtectorType (0 other, 1 TPM, 2 external key, 3 numerical password, 4 TPM+PIN,
//   5 TPM+startup key, 6 TPM+PIN+startup key, 7 public key, 8 passphrase, 9 TPM certificate,
//   10 CNG protector):
//     https://learn.microsoft.com/windows/win32/secprov/getkeyprotectors-win32-encryptablevolume
//     https://learn.microsoft.com/windows/win32/secprov/getkeyprotectortype-win32-encryptablevolume
//
// The class needs an administrator account or the namespace grant the W45-09
// lab found (Enable Account + Execute Methods + Remote Enable, mask 0x23, on
// MicrosoftVolumeEncryption): a denial is never read as "not encrypted". Behaviour that cannot be proven off a Windows host is tagged
// "W44-16-verify" for the lab run.

// Fixed phrases (Report.Detail and Volume.UnknownReason are never host data).
const (
	bitLockerNeedsAdmin  = "BitLocker status needs an administrator or the BitLocker namespace grant (see docs/ops/WINRM_ENABLEMENT.md)"
	bitLockerNoNamespace = "BitLocker is not available on this edition"
	bitLockerUnreadable  = "BitLocker status could not be read"
	bitLockerEmpty       = "BitLocker listed no volumes"
	bitLockerWindowsOnly = "BitLocker is read on Windows only"
)

const (
	blMarker   = "KKBL"
	blMaxBytes = 1 << 20
)

// BitLockerScript is the one fixed PowerShell script both the agent and the
// agentless WinRM path run. No hub value is ever interpolated into it. It
// prints tab-separated lines: BEGIN, then one V line per volume (drive letter
// or "-", DeviceID, VolumeType, protection, conversion, percent, method, lock,
// protector type codes, denied flag; "?" for a value a method refused), or one
// ERR line, then END.
const BitLockerScript = `$ErrorActionPreference='Stop';$T=[char]9;` +
	`$ns='root\CIMV2\Security\MicrosoftVolumeEncryption';$script:d=0;` +
	`function M($v,$m,$a){try{$r=Invoke-CimMethod -InputObject $v -MethodName $m -Arguments $a;` +
	`if($r.ReturnValue -eq 0){$r}else{if($r.ReturnValue -eq 2147942405){$script:d=1};$null}}` +
	`catch{if($_.Exception.Message -match 'denied'){$script:d=1};$null}};` +
	`function F($x){if($null -eq $x){'?'}else{[string]$x}};` +
	`Write-Output ('KKBL'+$T+'BEGIN'+$T+'1');$vols=$null;` +
	`try{$vols=@(Get-CimInstance -Namespace $ns -ClassName Win32_EncryptableVolume)}` +
	`catch{$x=$_.Exception;$n=[string]$x.NativeErrorCode;` +
	`$w='failed';if($n -eq 'InvalidNamespace' -or $n -eq 'InvalidClass'){$w='nonamespace'}` +
	`elseif($n -eq 'AccessDenied' -or $x.Message -match 'denied'){$w='denied'};` +
	`Write-Output ('KKBL'+$T+'ERR'+$T+$w)};` +
	`if($null -ne $vols){foreach($v in $vols){$script:d=0;` +
	`$p=M $v 'GetProtectionStatus' @{};$c=M $v 'GetConversionStatus' @{PrecisionFactor=[uint32]0};` +
	`$e=M $v 'GetEncryptionMethod' @{};$l=M $v 'GetLockStatus' @{};` +
	`$pt=@();$k=M $v 'GetKeyProtectors' @{KeyProtectorType=[uint32]0};` +
	`if($k){foreach($i in @($k.VolumeKeyProtectorID)){$y=M $v 'GetKeyProtectorType' @{VolumeKeyProtectorID=$i};` +
	`if($y){$pt+=[string]$y.KeyProtectorType}}};` +
	`$dl=[string]$v.DriveLetter;if(-not $dl){$dl='-'};$tl=$pt -join ',';if(-not $tl){$tl='-'};` +
	`Write-Output (@('KKBL','V',$dl,[string]$v.DeviceID,(F $v.VolumeType),(F $p.ProtectionStatus),` +
	`(F $c.ConversionStatus),(F $c.EncryptionPercentage),(F $e.EncryptionMethod),(F $l.LockStatus),$tl,[string]$script:d) -join $T)}};` +
	`Write-Output ('KKBL'+$T+'END')`

var (
	reBLDrive  = regexp.MustCompile(`^[A-Za-z]:$`)
	reBLDevice = regexp.MustCompile(`^\\\\\?\\Volume(\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\})\\?$`)
	reBLNum    = regexp.MustCompile(`^(\?|[0-9]{1,3})$`)
)

// blCipher maps GetEncryptionMethod codes. The doc labels 7 "XTS-AES 256 WITH
// DIFFUSER" in the property table but XTS has no diffuser; the method page
// says XTS_AES_256.
var blCipher = map[int]struct {
	name string
	bits int
}{
	1: {"aes-cbc-128-diffuser", 128},
	2: {"aes-cbc-256-diffuser", 256},
	3: {"aes-cbc-128", 128},
	4: {"aes-cbc-256", 256},
	5: {"hardware", 0},
	6: {"xts-aes-128", 128},
	7: {"xts-aes-256", 256},
}

var blConv = map[int]string{
	0: ConvFullyDecrypted,
	1: ConvFullyEncrypted,
	2: ConvEncrypting,
	3: ConvDecrypting,
	4: ConvEncryptionPaused,
	5: ConvDecryptionPaused,
}

// blUnlock maps GetKeyProtectorType codes; a code the doc does not list
// becomes "other". A TPM certificate (9) is a TPM-bound key, so tpm.
var blUnlock = map[int]string{
	0:  UnlockOther,
	1:  UnlockTPM,
	2:  UnlockExternalKey,
	3:  UnlockRecoveryKey,
	4:  UnlockTPMPIN,
	5:  UnlockTPMStartupKey,
	6:  UnlockTPMPINKey,
	7:  UnlockCertificate,
	8:  UnlockPassphrase,
	9:  UnlockTPM,
	10: UnlockADAccount,
}

// blNum is a status field: -1 for "?" (the method refused), else the value.
func blNum(s string, max int) (int, error) {
	if !reBLNum.MatchString(s) {
		return 0, fmt.Errorf("bad number %q", s)
	}
	if s == "?" {
		return -1, nil
	}
	n, _ := strconv.Atoi(s)
	if n > max {
		return 0, fmt.Errorf("number %d out of range", n)
	}
	return n, nil
}

// ParseBitLocker reads BitLockerScript's output. A denial, a missing
// namespace and an empty list are reports, not errors; malformed or truncated
// output is an error, so a half-read host is never taken for a clean one.
func ParseBitLocker(raw []byte) (Report, error) {
	if len(raw) > blMaxBytes {
		return Report{}, errors.New("bitlocker output is too large")
	}
	var rep Report
	begun, ended := false, false
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimRight(line, "\r")
		f := strings.Split(line, "\t")
		if f[0] != blMarker {
			continue // host noise outside the framing
		}
		if ended {
			return Report{}, errors.New("bitlocker output continues after END")
		}
		if len(f) < 2 {
			return Report{}, errors.New("bitlocker line has no kind")
		}
		switch f[1] {
		case "BEGIN":
			if begun || len(f) != 3 || f[2] != "1" {
				return Report{}, errors.New("bitlocker output has a bad BEGIN line")
			}
			begun = true
		case "END":
			ended = true
		case "ERR":
			if !begun || len(f) != 3 {
				return Report{}, errors.New("bitlocker ERR line is malformed")
			}
			switch f[2] {
			case "denied":
				rep.Status, rep.Detail = StatusPartial, bitLockerNeedsAdmin
			case "nonamespace":
				rep.Status, rep.Detail = StatusUnsupported, bitLockerNoNamespace
			case "failed":
				rep.Status, rep.Detail = StatusFailed, bitLockerUnreadable
			default:
				return Report{}, fmt.Errorf("unknown bitlocker error kind %q", f[2])
			}
		case "V":
			if !begun {
				return Report{}, errors.New("bitlocker volume before BEGIN")
			}
			if len(rep.Volumes) >= MaxVolumes {
				return Report{}, errors.New("too many bitlocker volumes")
			}
			v, err := parseBLVolume(f)
			if err != nil {
				return Report{}, err
			}
			rep.Volumes = append(rep.Volumes, v)
		default:
			return Report{}, fmt.Errorf("unknown bitlocker line kind %q", f[1])
		}
	}
	if !begun || !ended {
		return Report{}, errors.New("bitlocker output is incomplete")
	}
	if rep.Status != "" {
		if len(rep.Volumes) > 0 {
			return Report{}, errors.New("bitlocker output has both an error and volumes")
		}
		return rep, nil
	}
	if len(rep.Volumes) == 0 {
		// Empty without an error: say so rather than let an ok report retire
		// volumes the account could not see (D-323).
		return Report{Status: StatusPartial, Detail: bitLockerEmpty}, nil
	}
	rep.Status = StatusOK
	for _, v := range rep.Volumes {
		if v.Encryption == EncUnknown {
			rep.Status = StatusPartial
			rep.Detail = firstNonEmpty(v.UnknownReason, bitLockerUnreadable)
			if v.UnknownReason == bitLockerNeedsAdmin {
				break
			}
		}
	}
	return rep, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func parseBLVolume(f []string) (Volume, error) {
	if len(f) != 12 {
		return Volume{}, fmt.Errorf("bitlocker volume line has %d fields", len(f))
	}
	var v Volume
	switch {
	case f[2] == "-":
	case reBLDrive.MatchString(f[2]):
		v.Mount = strings.ToUpper(f[2])
	default:
		return Volume{}, errors.New("bitlocker drive letter is malformed")
	}
	dm := reBLDevice.FindStringSubmatch(f[3])
	if dm == nil {
		return Volume{}, errors.New("bitlocker device id is malformed")
	}
	guid := dm[1]
	if v.Mount == "" {
		v.Mount = `\\?\Volume` + guid
	}
	vtype, err := blNum(f[4], 2)
	if err != nil || vtype < 0 {
		return Volume{}, errors.New("bitlocker volume type is malformed")
	}
	v.Role = [...]string{RoleOS, RoleData, RoleRemovable}[vtype]
	prot, e1 := blNum(f[5], 2)
	conv, e2 := blNum(f[6], 5)
	pct, e3 := blNum(f[7], 100)
	meth, e4 := blNum(f[8], 99)
	lock, e5 := blNum(f[9], 1)
	if err := errors.Join(e1, e2, e3, e4, e5); err != nil {
		return Volume{}, err
	}
	var unlock []string
	if f[10] != "-" {
		seen := map[string]bool{}
		for _, p := range strings.Split(f[10], ",") {
			n, err := blNum(p, 99)
			if err != nil || n < 0 {
				return Volume{}, errors.New("bitlocker protector type is malformed")
			}
			u, ok := blUnlock[n]
			if !ok {
				u = UnlockOther
			}
			if !seen[u] {
				seen[u] = true
				unlock = append(unlock, u)
			}
		}
		if len(unlock) > 16 {
			return Volume{}, errors.New("too many bitlocker protector types")
		}
	}
	if f[11] != "0" && f[11] != "1" {
		return Volume{}, errors.New("bitlocker denied flag is malformed")
	}
	denied := f[11] == "1"

	locked := lock == 1
	encrypted := prot == 1 || locked || (conv >= 1 && conv <= 5)
	switch {
	case encrypted:
		v.Encryption = EncHostFDE
	case prot == 0 && conv == 0:
		v.Encryption = EncNone
		return v, nil
	default:
		// Never "not encrypted" on a refusal.
		v.Encryption = EncUnknown
		v.UnknownReason = bitLockerUnreadable
		if denied {
			v.UnknownReason = bitLockerNeedsAdmin
		}
		return v, nil
	}

	l := Layer{Format: LayerBitLocker, UUID: guid, Cipher: "unknown", Unlock: unlock}
	if c, ok := blCipher[meth]; ok {
		l.Cipher, l.KeyBits = c.name, c.bits
	}
	if prot == 0 || prot == 1 {
		on := prot == 1
		l.ProtectionOn = &on
	}
	if s, ok := blConv[conv]; ok {
		l.ConversionState = s
	}
	if pct >= 0 && conv >= 0 {
		l.ConversionPercent = &pct
	}
	if lock >= 0 {
		l.Locked = &locked
	}
	v.Layers = []Layer{l}
	return v, nil
}

// bitLockerRunner runs powershell with the given arguments and returns stdout.
type bitLockerRunner func(ctx context.Context, args ...string) ([]byte, error)

// EncodePowerShell is the -EncodedCommand form of a script (UTF-16LE, base64).
func EncodePowerShell(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 0, 2*len(u))
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	return base64.StdEncoding.EncodeToString(b)
}

// collectBitLocker is the agent's reader with the process runner injected.
func collectBitLocker(ctx context.Context, run bitLockerRunner) Report {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	out, err := run(ctx, "-NoProfile", "-NonInteractive", "-EncodedCommand", EncodePowerShell(BitLockerScript))
	rep, perr := ParseBitLocker(bytes.TrimSpace(out))
	if perr != nil {
		_ = err // the process error text can carry host paths; the phrase is fixed
		rep = Report{Status: StatusFailed, Detail: bitLockerUnreadable}
	}
	rep.CollectedAt = time.Now().UTC().Format(time.RFC3339)
	return rep
}
