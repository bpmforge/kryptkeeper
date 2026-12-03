# Live results: agentless WinRM with a standard user (W45-09), v1.7

- Date: 2026-12-03. Ticket: W45-09, the lab spike behind D-374. No product code changed.
- Hosts: Windows Server 2022 Standard (build 20348), Windows Server 2025 Standard (build 26100) and Windows 11 Enterprise (build 26300), all domain members, reached over WinRM HTTP 5985 with sealed NTLM (the path the client uses for `http://` endpoints). Not covered: the HTTPS and Basic path.
- Accounts: one local standard user, `kk-discovery`, and one existing domain account that is a member of Domain Users only. Both were tried at every step on every host. The administrator baseline was a domain administrator (member of the local Administrators group).
- Client: the product's own `PreflightWinRM`, `WSManShell` and `AgentlessWinRMScanner` (certificate enumeration, posture script, BitLocker reader), built from the working tree of branch `feat/v1.7-scheduled-scans` into a scratch copy outside the repository, plus a raw WS-Management client for the session configuration tries.
- Servers had the BitLocker feature installed (one restart) before the matrix, so the BitLocker namespace exists there. Without it, every server read ends `unsupported` ("not available on this edition"), for administrators too.
- Clean-up: every host was rolled back to its hypervisor snapshot, started, and compared with the state saved before the first change (RootSDDL, WMI namespace descriptors, local users, every local group's members, PowerShell session configurations, BitLocker feature state, `LocalAccountTokenFilterPolicy`, WinRM service and shell settings, firewall rule count). The comparison was empty on all three. The snapshots are deleted. See "Clean-up".

## Result in one paragraph

The 1.6 finding is explained and fixed by two grants. A standard user needs **Remote Management Users** membership (step A) **and** the service `RootSDDL` entry for that group (step B). All three editions ship a `RootSDDL` without it, servers included, so B is needed everywhere. Step A alone gives `HTTP 500`, WSManFault code 5 on the `Create`, exactly what W44-16 saw. After A+B a standard user opens the command shell and certificate enumeration returns the same certificates as an administrator. The posture script runs to its end marker but its service section is empty. The BitLocker reader answers `ERR denied` (no volumes) until the account has **Enable Account + Execute Methods + Remote Enable** on `root\cimv2\Security\MicrosoftVolumeEncryption`; with all three the standard user reads the same volume state as the administrator. Remote Enable on `root\cimv2` (step C) changed nothing the product reads.

## Matrix

Identical on all three editions and for both accounts unless a row says otherwise. Steps are cumulative as in the spec. "S0" is the account created and in no group.

| Step | Grant | Shell | Certificates (admin) | Posture script | BitLocker reader |
|---|---|---|---|---|---|
| S0 | none | HTTP 401 at authentication, no SOAP fault | not run | not run | not run |
| A | Remote Management Users | `Create` refused: HTTP 500, WSManFault code 5 "Access is denied" | not run | not run | not run |
| B | + RootSDDL entry for the group | opens, Medium integrity token | 25 (25) Win11, 28 (28) Server 2022, 20 (20) Server 2025 | runs to the end marker; services section empty (admin 14 / 14 / 12) | `ERR denied`: no volumes; product status `partial`, "needs an administrator account" |
| C | + Remote Enable on `root\cimv2` | same as B | same | same | same |
| D | + Remote Enable (0x20) on the BitLocker namespace | same as B | same | same | `ERR denied` (unchanged) |
| D2 | + Enable Account + Execute Methods (mask 0x23) on the BitLocker namespace | same as B | same | same | works: one volume, same values as the administrator |

Administrator baseline, before the matrix and again after it: preflight `install`, High integrity, certificates 25 / 28 / 20, posture services 14 / 14 / 12, BitLocker `ok` with one volume. The baseline did not move.

Other observations:

- E1 (grants kept, group membership removed): HTTP 401 again. The group is required, not only the descriptors.
- Per-bit BitLocker ablation, namespace descriptor reset between tries (same on all three editions): 0x1 denied, 0x2 denied, 0x3 denied, 0x20 denied, 0x22 denied, **0x21 enumerates the volume but every method answers denied** (the script's per-volume denied flag: values `?`, flag 1), **0x23 full read**. All three bits are needed. The 0x21 case is the only one that produces the per-volume "unknown" the guide describes; the scan itself was not re-run for it.
- BitLocker values at 0x23: Win11 `C:` fully encrypted (device encryption, protection off), reported as `host_fde`; both servers `C:` not encrypted (`none`). The standard user's raw output equals the administrator's.
- `whoami /groups`, Administrators line (S-1-5-32-544): **absent** for every standard user on every host and step. For the administrator it is `Mandatory group, Enabled by default, Enabled group, Group owner` (enabled), with `S-1-16-12288` (High). The standard user's integrity label is `S-1-16-8192` (Medium). The `deny-only` form was not seen: it belongs to a filtered local administrator, which does not get a WinRM session over NTLM here (W44-16 saw HTTP 401 for one) and was not retested.
- `LocalAccountTokenFilterPolicy` was not touched. It was already `1` on the Windows 11 host and absent on the servers; standard users behaved the same on all three, as the spec's trap predicts.
- Default descriptors: all three editions had `RootSDDL` `O:NSG:BAD:P(A;;GA;;;BA)(A;;GR;;;IU)S:P(AU;FA;GA;;;WD)(AU;SA;GXGW;;;WD)`, no `RM` entry. On both servers the default PowerShell remoting endpoints (`microsoft.powershell`, `microsoft.powershell32`, `microsoft.powershell.workflow`) already list Remote Management Users in their own descriptors; the command shell is gated by `RootSDDL`.
- One certificate in the `CA` store fails to parse (`unparseable cert in CA`) on all three hosts, for the administrator and the standard user alike. It is not a privilege effect.

## Faults

Copied from the client with host names and addresses removed.

| Where | Operation | HTTP | Fault |
|---|---|---|---|
| S0 (not in the group) | authenticate | 401 | no SOAP body; the product reports `unauthenticated` |
| A (group only) | `http://schemas.xmlsoap.org/ws/2004/09/transfer/Create` on the cmd shell resource | 500 | WSManFault code 5, "Access is denied."; the product reports `no_shell` |
| E1 (group removed again) | authenticate | 401 | as S0 |

The fault subcode for step A was not captured: the product's client keeps the WSManFault code and message, not the SOAP subcode, and the hosts were rolled back before a raw capture was added. Session-configuration faults, with subcodes, are below.

## What a standard user cannot read

With the smallest grant set below:

- **Services.** The Service Control Manager refuses the account: `Get-Service` fails ("Cannot open Service Control Manager") and `Win32_Service` answers Access denied. The posture script therefore cannot map listening ports to services and their logon accounts, and its service section is empty although the script finishes. The empty section is indistinguishable from "no listeners" in its output. Granting Enable Account + Execute Methods + Remote Enable on `root\StandardCimv2` makes `Get-NetTCPConnection` work (21 to 23 listeners in the lab) but does not help the service mapping.
- **IIS state.** `Get-Service W3SVC` fails for the same reason, so the certificate script reports `W3SVC=absent` on servers where IIS is running (the administrator sees `Running`). The install recommendation that follows from it is wrong for a standard user.
- **BitLocker** without the namespace grant (see the ablation).
- **Not distinguished in this lab:** `netsh http show sslcert` (no http.sys bindings exist on these hosts, so the administrator's output is empty too), the private-key file listing (the administrator finds no key files either) and the IIS site configuration (no HTTPS bindings). A standard user could list `ProgramData\Microsoft\Crypto` (6 / 29 / 42 files); whether the key ACLs are readable was not exercised.
- The certificate stores `My`, `Root`, `CA` and `TrustedPublisher` read as the administrator's do, with no extra grant.

## Smallest set of grants

Same on Windows Server 2022, Windows Server 2025 and Windows 11:

| Need | Grants |
|---|---|
| Open the shell, enumerate certificates, run the posture script (service section empty) | A + B |
| Plus BitLocker status | A + B + Enable Account, Execute Methods and Remote Enable on `root\cimv2\Security\MicrosoftVolumeEncryption`, for the account, this namespace only |
| Not needed | step C (`root\cimv2`), and Remote Enable alone on the BitLocker namespace |
| Not obtainable | service identities and the IIS service state (Service Control Manager) |

Servers also need the BitLocker feature installed for the namespace to exist.

### Grant (run elevated on the target)

```powershell
# $Account: a local user ("kk-discovery") or DOMAIN\user
$ErrorActionPreference = 'Stop'
$sid = (New-Object Security.Principal.NTAccount $Account).Translate([Security.Principal.SecurityIdentifier])

# A
Add-LocalGroupMember -Group 'Remote Management Users' -Member $Account -ErrorAction SilentlyContinue

# B: new sessions only; nothing restarts
$root = (Get-Item WSMan:\localhost\Service\RootSDDL).Value
if ($root -notmatch '\(A;;GA;;;RM\)') {
    Set-Item WSMan:\localhost\Service\RootSDDL -Value ($root -replace 'S:P\(', '(A;;GA;;;RM)S:P(') -Force
}

# D: Enable Account 0x1 + Execute Methods 0x2 + Remote Enable 0x20, this namespace only
$ns = 'root\cimv2\Security\MicrosoftVolumeEncryption'
$r  = Invoke-WmiMethod -Path "\\.\${ns}:__SystemSecurity=@" -Name GetSD
$sd = New-Object Security.AccessControl.RawSecurityDescriptor ([byte[]]$r.SD), 0
$ace = New-Object Security.AccessControl.CommonAce ([Security.AccessControl.AceFlags]::None), ([Security.AccessControl.AceQualifier]::AccessAllowed), 0x23, $sid, $false, $null
$sd.DiscretionaryAcl.InsertAce($sd.DiscretionaryAcl.Count, $ace)
$b = New-Object byte[] $sd.BinaryLength; $sd.GetBinaryForm($b, 0)
(Invoke-WmiMethod -Path "\\.\${ns}:__SystemSecurity=@" -Name SetSD -ArgumentList (, $b)).ReturnValue   # 0 = success
```

### Undo

```powershell
$ErrorActionPreference = 'Stop'
$sid = (New-Object Security.Principal.NTAccount $Account).Translate([Security.Principal.SecurityIdentifier])

$ns = 'root\cimv2\Security\MicrosoftVolumeEncryption'
$r  = Invoke-WmiMethod -Path "\\.\${ns}:__SystemSecurity=@" -Name GetSD
$sd = New-Object Security.AccessControl.RawSecurityDescriptor ([byte[]]$r.SD), 0
for ($i = $sd.DiscretionaryAcl.Count - 1; $i -ge 0; $i--) {
    if ($sd.DiscretionaryAcl[$i].SecurityIdentifier.Value -eq $sid.Value) { $sd.DiscretionaryAcl.RemoveAce($i) }
}
$b = New-Object byte[] $sd.BinaryLength; $sd.GetBinaryForm($b, 0)
(Invoke-WmiMethod -Path "\\.\${ns}:__SystemSecurity=@" -Name SetSD -ArgumentList (, $b)).ReturnValue

# only if no other account relies on the RootSDDL entry
Set-Item WSMan:\localhost\Service\RootSDDL -Value ((Get-Item WSMan:\localhost\Service\RootSDDL).Value -replace '\(A;;GA;;;RM\)', '') -Force
Remove-LocalGroupMember -Group 'Remote Management Users' -Member $Account -ErrorAction SilentlyContinue
```

Verified on Windows 11: before the grant HTTP 401; after it, shell opens, 25 certificates, BitLocker `ok`; after the undo, HTTP 401 again. Cautions the lab found:

- The undo removes **every** ACE of that account in the namespace. An account that already had a grant there loses it. Save the descriptor first (`GetSD`, base64) and decide whether to restore it or run the undo.
- Re-serialising a descriptor with `SetSD` can change its bytes without changing its meaning (the Windows 11 `root\cimv2` descriptor read back with the same SDDL but different bytes). Compare SDDL strings, not base64, after an undo.
- Verifying the `RootSDDL` after `Set-Item` is enough; it does not drop the administrator's own session.

## The session configuration question

**Can a command shell be bound to a named session configuration? No.**

- Documentation: Microsoft describes a session configuration as the endpoint a PowerShell session connects to ("Every PowerShell session (PSSession) uses a session configuration, also known as an endpoint ... users can select a session configuration"), chosen with `-ConfigurationName` ([Register-PSSessionConfiguration](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/register-pssessionconfiguration)). The `winrs` reference lists no option that selects a configuration or endpoint; it names `shell/cmd` as the command shell's resource alias ([winrs](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/winrs)).
- Lab (a JEA endpoint registered with `RestrictedRemoteServer`, a virtual run-as account and a one-cmdlet role capability for the test account), `Create` with the cmd-shell body and the resource URI `http://schemas.microsoft.com/powershell/<name>`:
  - the product's own envelope, as the test account: HTTP 500, WSManFault code 2152991687 (0x80540BC7), no message text; as an administrator against the default PowerShell endpoint URI: the same code; as an administrator against the JEA endpoint: code 5 (the endpoint's own descriptor admits only the test account);
  - a minimal `Create` without the product's option set, as the test account: HTTP 500, `s:Receiver` / `w:InternalError`, WSManFault code 3221225477 (0xC0000005), for both the JEA endpoint and the default PowerShell endpoint;
  - a URI that names no configuration: HTTP 500, `s:Sender` / `a:DestinationUnreachable`, code 2150858811, "The resource URI is missing or it has an incorrect format".
  The registered URI is found (it does not answer `DestinationUnreachable`) but the plugin behind it does not create a command shell. Documentation and lab agree.

**Does a JEA role capability apply to anything started from a command shell? No.**

- Lab, the same account through the product's command shell: `powershell.exe` starts in `FullLanguage` under the account's own identity, no virtual account, no role restriction. Through a PowerShell remoting client into the JEA endpoint the same account gets `NoLanguage` ("The syntax is not supported by this runspace"), `Get-Date` works, `Get-Process` and `whoami` are "not recognized", and only the default restricted command set plus the role capability is visible.
- Documentation: the restrictions belong to the session type and role capabilities of the endpoint the user connects to ([session configurations](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/session-configurations)); a standard run-as or a user who reaches the host another way is not restricted, and JEA "doesn't protect against" users with other access ([security considerations](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations)).
- Consequence: a JEA endpoint cannot be what limits the command shell Kryptkeeper opens. A standard account that is admitted to the command shell can start any program its own token allows; the grants above are what bound it.

**Smallest client change that reaches a JEA endpoint.** The client would have to speak the PowerShell remoting protocol (MS-PSRP) on top of the WS-Management it already has: create the shell on the `.../powershell/<configuration>` resource with the PSRP creation data (session capability and runspace pool initialisation fragments), send each script as a pipeline-create fragment, and read the output and error streams back from the receive responses, which carry base64 PSRP fragments holding CLIXML. The SOAP envelope, the sealed NTLM session and the HTTPS path can be reused. Rough size: a PSRP fragment and CLIXML reader and writer plus the pool and pipeline state machine, on the order of 1,500 to 2,500 lines of Go with tests, plus a way to name the configuration per target. It would run the BitLocker and posture reads as cmdlets (a role capability would have to expose them), not as `powershell -EncodedCommand`. A JEA virtual account joins the local Administrators group by default, so an endpoint that runs the existing scripts unmodified would make the standard user effectively an administrator for those commands; restricting the account's groups is the endpoint author's job. Not built or tried.

Lab note: registering the configuration from inside a WinRM-hosted PowerShell session restarted WinRM and left the service stopped; it had to be started through the hypervisor's guest agent. Register and unregister endpoints from a console or the guest agent, not over WinRM.

## Consequences for W45-10 and W45-11

- The privilege class command can read the Administrators SID line of `whoami /groups`: present and enabled means `admin`, absent means `limited`. The integrity label agrees in every case seen (High versus Medium).
- A standard user's BitLocker read without the namespace grant is `ERR denied` for the whole class, not per volume, and the product records it as `partial` with the administrator-needed phrase. The per-volume denied flag only occurs with partial grants (0x21).
- A standard user's posture script completes with empty service data and the certificate script reports IIS as absent. W45-10 should treat both as "not readable" for a `limited` account, not as findings.
- `WINRM_ENABLEMENT.md` step 3b is right that `RootSDDL` is the second gate but is wrong that servers pass without B; it also does not mention the BitLocker namespace. `HOST_ENCRYPTION.md`'s "every volume Unknown with a reason" holds only with a partial namespace grant.

## Not done

- HTTPS listener with Basic authentication was not tried; every run used HTTP with sealed NTLM.
- The SOAP fault subcode for step A.
- A filtered (non-built-in) local administrator and the `deny-only` Administrators line.
- A standard user against an encrypted volume on a server (only the Windows 11 volume is encrypted), against http.sys bindings, key-file ACLs or IIS HTTPS bindings (none exist on the lab hosts).
- A full product scan with the 0x21 partial grant.
- Service Control Manager access for a standard user (not attempted; it is a machine-wide descriptor change outside this ticket).

## Clean-up

The hypervisor snapshot taken before any change was rolled back on all three hosts, the hosts were started and WinRM answered, and the saved state was compared again: RootSDDL, the descriptors of `root\cimv2` and the BitLocker namespace (byte for byte), local users, every local group's members, PowerShell session configurations (the lab endpoint and its role module are gone), BitLocker feature state (servers back to Disabled), `LocalAccountTokenFilterPolicy`, WinRM service and shell settings, plugin list and firewall rule count. The comparison was empty on all three; only the list of running services was excluded, because it differs between any two boots. `kk-discovery` no longer exists. The domain account was only added to the local Remote Management Users group of each host and that is gone with the rollback; nothing on the domain controller was created, changed or deleted (its user count and the account's group membership are as before). The snapshots are deleted. No other virtual machine was touched.

## Shipped script and preflight proof (W45-15)

- Date: 2026-12-03. One lab host: Windows Server 2025 Standard, a member server, WinRM over HTTP 5985 with sealed NTLM. The BitLocker feature was installed first (one restart), so the namespace existed; one volume, not encrypted.
- Script: `docs/ops/windows/Enable-KryptkeeperDiscovery.ps1`, copied to the host over WinRM and run elevated for the local standard user `kk-discovery`, created for the run. Client: the product's `PreflightWinRM`, `WSManShell` and `AgentlessWinRMScanner`, built from the working tree.
- State saved before the first change and compared after each undo: RootSDDL, the descriptors of `root\cimv2` and the BitLocker namespace (byte for byte), local users and every local group's members, PowerShell session configurations, BitLocker feature state, `LocalAccountTokenFilterPolicy`, WinRM service and shell settings, firewall rule count.

### Result

The default mode works: membership in Remote Management Users plus a `RootSDDL` Allow entry for the account's own SID (no group entry) opens the shell. `-RootSddlForGroup` also works and was tried; it is not needed, so the design rule "grant nothing to a wider group" holds in the default. That switch admits every member of the group, and the script warns when it is used.

| State | Preflight | Shell | Scan |
|---|---|---|---|
| Account in no group | `unauthenticated`, class `WINRM_ACCESS_DENIED`, HTTP 401 | refused at authentication | none |
| Group membership only | `no_shell`, class `WINRM_ACCESS_DENIED`, HTTP 500, WSManFault 5 "Access is denied" | `Create` refused | none |
| Script, default mode | `discover` (standard token) | opens | 20 certificates (administrator: 20), privilege class `limited`, posture script completes with no service data, BitLocker `ok`, one volume (`C:` not encrypted), same as the administrator |
| Script, `-SkipBitLocker` | `discover` | opens | same certificates, `limited`, BitLocker `partial` with no volumes and "needs an administrator": never "not encrypted" |
| Script, `-RootSddlForGroup` | `discover` | opens | `limited`, BitLocker `ok` |
| Administrator (local, token not filtered) | `install` | opens | 20 certificates, privilege class `admin`, IIS state `Running`, 12 services, BitLocker `ok` |

The operator text for a refused shell, as the product renders it: `WINRM_ACCESS_DENIED (HTTP 401): the account is not in Remote Management Users or is not authorised by the WinRM service RootSDDL (a wrong password looks the same on the wire); see docs/ops/WINRM_ENABLEMENT.md` and, for group-only, `WINRM_ACCESS_DENIED (HTTP 500): the account is in Remote Management Users but the WinRM service RootSDDL does not admit that group; ...`. The 401 preflight detail still says the RootSDDL must grant "that group"; the account's own entry also satisfies it.

### Script behaviour

- `-WhatIf` lists the three changes and writes nothing: no state file, and the host state equals the saved state.
- A second run changes nothing ("already a member", "already has an entry", "already holds the rights") and the state file keeps its record of what the first run added.
- `-Undo` restored the saved state exactly: RootSDDL, both namespace descriptors (byte for byte), group membership and everything else compared; the only difference from the saved state was the test user itself. The state file was removed. The same held after the `-SkipBitLocker` and `-RootSddlForGroup` runs.
- Two defects found and fixed in the script: the text `"Refusing $v: ..."` was a PowerShell parse error (`$v:` read as a drive), so the script did not load at all; and the BitLocker namespace read ran under `-WhatIf` suppression, so the preview wrongly reported the namespace as absent. Under `-WhatIf` PowerShell still prints one "Set Alias" line per CIM alias on first module load; cosmetic, not changed.

### Not proven

- Only Windows Server 2025 was run; Server 2022 and Windows 11 were not repeated with the shipped script.
- The administrator comparison used a temporary local administrator with `LocalAccountTokenFilterPolicy` set to 1, not the built-in Administrator or a domain account; its probe is the baseline for `admin`.
- Domain accounts (`DOMAIN\user`), HTTPS/Basic, and a UAC-filtered administrator (`deny-only` line) were not run.

### Clean-up

The host was rolled back to the snapshot taken before the BitLocker feature install and every other change, started, and the saved state compared again: identical except the two items that mark the earlier state (the BitLocker feature back to Disabled and the namespace absent again, as before the install). The test users, the script copy and the state files are gone, and the snapshot is deleted. No other virtual machine was touched.
