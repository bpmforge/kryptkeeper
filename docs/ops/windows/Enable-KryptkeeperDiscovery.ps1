<#
.SYNOPSIS
  Lets one named, non-administrator account run Kryptkeeper's agentless WinRM
  discovery on this host, and nothing wider than that account.

.DESCRIPTION
  Applies exactly the grants the W45-09 lab record found necessary
  (docs/release/LIVE_RESULTS_WINRM_NONADMIN_v1.7.md):

    A  the account joins the local "Remote Management Users" group
       (the only group change the script makes)
    B  an Allow entry for the ACCOUNT's own SID in the WinRM service RootSDDL
       (-RootSddlForGroup uses the group's entry instead; see its warning)
    D  Enable Account + Execute Methods + Remote Enable (mask 0x23) for the
       account on root\cimv2\Security\MicrosoftVolumeEncryption only
       (skipped by -SkipBitLocker)

  The account is not made an administrator. It still cannot read service
  identities or the IIS service state; the scan reports those as not readable.
  Run in an elevated Windows PowerShell 5.1 session on the target host.
  The script never enables WinRM, never installs the BitLocker feature, never
  touches another account and refuses to run on a domain controller.

  Before the first change the original RootSDDL and the original namespace
  descriptor are saved to a state file; -Undo restores them.

.PARAMETER Account
  The one account to grant: a local user ("kk-discovery") or DOMAIN\user.

.PARAMETER Undo
  Reverse what a previous run recorded in the state file.

.PARAMETER SkipBitLocker
  Do not grant the BitLocker namespace rights. BitLocker then reads as
  unknown ("needs an administrator") for this account.

.PARAMETER RootSddlForGroup
  Fallback: add the RootSDDL entry for the Remote Management Users GROUP
  instead of the account. EVERY member of that group becomes admitted to the
  WinRM service. The account-SID entry worked in the W45-15 lab, so this should not be needed.

.PARAMETER StatePath
  Where the state file is kept. Default: next to this script.

.EXAMPLE
  .\Enable-KryptkeeperDiscovery.ps1 -Account 'CORP\svc-kk-discovery' -WhatIf
  .\Enable-KryptkeeperDiscovery.ps1 -Account 'CORP\svc-kk-discovery'
  .\Enable-KryptkeeperDiscovery.ps1 -Account 'CORP\svc-kk-discovery' -Undo
#>
#Requires -Version 5.1
#Requires -PSEdition Desktop
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^([A-Za-z0-9._-]{1,63}\\)?[A-Za-z0-9._$-]{1,64}$|^S-1-5-21-[0-9-]{1,100}$')]
    [string]$Account,

    [switch]$Undo,
    [switch]$SkipBitLocker,
    [switch]$RootSddlForGroup,

    [string]$StatePath
)

Set-StrictMode -Version 3
$ErrorActionPreference = 'Stop'

$RmGroupSid   = 'S-1-5-32-580'                  # Remote Management Users
$NsPath       = '\\.\root\cimv2\Security\MicrosoftVolumeEncryption:__SystemSecurity=@'
$NsMask       = 0x23                            # Enable Account 0x1 + Execute Methods 0x2 + Remote Enable 0x20
$RootMask     = 0x10000000                      # GA, same mask as the built-in Administrators entry
$AllowQual    = [System.Security.AccessControl.AceQualifier]::AccessAllowed
$NoFlags      = [System.Security.AccessControl.AceFlags]::None
$InheritOnly  = [int][System.Security.AccessControl.AceFlags]::InheritOnly

function Say([string]$text) { Write-Host $text }

function Test-Elevated {
    $p = New-Object System.Security.Principal.WindowsPrincipal ([System.Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Resolve-AccountSid([string]$name) {
    if ($name -match '^S-1-') {
        if (-not $Undo) { throw 'A raw SID is accepted only with -Undo.' }
        return New-Object System.Security.Principal.SecurityIdentifier $name
    }
    $nt = New-Object System.Security.Principal.NTAccount $name
    return $nt.Translate([System.Security.Principal.SecurityIdentifier])
}

# The grant is for one account. Refuse a SID that names a group or a built-in
# identity so a typo cannot widen it.
function Assert-NarrowSid($sid) {
    $v = $sid.Value
    if ($v -match '^S-1-(1-0|5-(2|4|7|11|18|19|20)|5-32-\d+)$') { throw "Refusing ${v}: not a single account." }
    if ($v -match '^S-1-5-21-[0-9-]+-(\d+)$' -and [int]$Matches[1] -lt 1000) { throw "Refusing ${v}: a well-known domain or built-in identity, not a discovery account." }
    if ($v -notmatch '^S-1-5-(21|80)-') { throw "Refusing ${v}: not a local or domain account SID." }
}

function Get-RootSddl { return [string](Get-Item WSMan:\localhost\Service\RootSDDL).Value }

function New-Sd([string]$sddl) { return New-Object System.Security.AccessControl.RawSecurityDescriptor $sddl }

function Test-AllowAce($sd, $sid, [int]$mask) {
    $acc = 0
    if ($null -eq $sd.DiscretionaryAcl) { return $false }
    foreach ($ace in $sd.DiscretionaryAcl) {
        if ($ace -is [System.Security.AccessControl.CommonAce] -and
            $ace.AceQualifier -eq $AllowQual -and
            $ace.SecurityIdentifier.Value -eq $sid.Value -and
            (([int]$ace.AceFlags -band $InheritOnly) -eq 0)) {
            $acc = $acc -bor $ace.AccessMask
        }
    }
    return (($acc -band $mask) -eq $mask)
}

function Add-AllowAce($sd, $sid, [int]$mask) {
    if ($null -eq $sd.DiscretionaryAcl) { throw 'The descriptor has no DACL; refusing to create one.' }
    $ace = New-Object System.Security.AccessControl.CommonAce $NoFlags, $AllowQual, $mask, $sid, $false, $null
    $sd.DiscretionaryAcl.InsertAce($sd.DiscretionaryAcl.Count, $ace)
}

# Removes the one entry this script added (same SID, mask, qualifier, flags).
function Remove-AllowAce($sd, $sid, [int]$mask) {
    $acl = $sd.DiscretionaryAcl
    for ($i = $acl.Count - 1; $i -ge 0; $i--) {
        $a = $acl[$i]
        if ($a -is [System.Security.AccessControl.CommonAce] -and $a.AceQualifier -eq $AllowQual -and
            $a.SecurityIdentifier.Value -eq $sid.Value -and $a.AccessMask -eq $mask -and $a.AceFlags -eq $NoFlags) {
            $acl.RemoveAce($i)
            return $true
        }
    }
    return $false
}

function Get-Sddl($sd) { return $sd.GetSddlForm([System.Security.AccessControl.AccessControlSections]::All) }

# A rewritten descriptor must keep every existing entry and gain exactly one.
function Assert-OneAdded([string]$beforeSddl, [string]$afterSddl) {
    $b = New-Sd $beforeSddl
    $a = New-Sd $afterSddl
    if ($a.DiscretionaryAcl.Count -ne $b.DiscretionaryAcl.Count + 1) { throw 'Safety check failed: the new descriptor does not add exactly one entry.' }
    $sb = 0; $sa = 0
    if ($null -ne $b.SystemAcl) { $sb = $b.SystemAcl.Count }
    if ($null -ne $a.SystemAcl) { $sa = $a.SystemAcl.Count }
    if ($sa -ne $sb) { throw 'Safety check failed: the audit entries changed.' }
    foreach ($old in $b.DiscretionaryAcl) {
        $found = $false
        foreach ($new in $a.DiscretionaryAcl) {
            if ($new.GetType() -eq $old.GetType() -and $new.SecurityIdentifier.Value -eq $old.SecurityIdentifier.Value -and
                $new.AccessMask -eq $old.AccessMask -and $new.AceQualifier -eq $old.AceQualifier) { $found = $true; break }
        }
        if (-not $found) { throw 'Safety check failed: an existing entry would be lost.' }
    }
}

function Get-NsSd {
    # A read: it must run under -WhatIf, or the namespace looks absent and the preview lies.
    $r = Invoke-WmiMethod -Path $NsPath -Name GetSD -WhatIf:$false
    if ($r.ReturnValue -ne 0) { throw "GetSD returned $($r.ReturnValue)." }
    return [byte[]]$r.SD
}

function Set-NsSd([byte[]]$bytes) {
    $r = Invoke-WmiMethod -Path $NsPath -Name SetSD -ArgumentList (, $bytes)
    if ($r.ReturnValue -ne 0) { throw "SetSD returned $($r.ReturnValue)." }
}

function Test-NsPresent {
    try { [void](Get-NsSd); return $true } catch { return $false }
}

function Get-RmGroup { return Get-LocalGroup -SID $RmGroupSid }

function Test-RmMember($sid) {
    foreach ($m in (Get-LocalGroupMember -Group (Get-RmGroup))) {
        if ($null -ne $m.SID -and $m.SID.Value -eq $sid.Value) { return $true }
    }
    return $false
}

function Save-State($state) {
    $tmp = $StatePath + '.tmp'
    $state | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $tmp -Encoding UTF8
    Move-Item -LiteralPath $tmp -Destination $StatePath -Force
}

function Read-State { return Get-Content -LiteralPath $StatePath -Raw -Encoding UTF8 | ConvertFrom-Json }

function Show-Change([string]$what, [string]$before, [string]$after) {
    Say ("  {0}" -f $what)
    Say ("    before: {0}" -f $before)
    Say ("    after:  {0}" -f $after)
}

# ------------------------------------------------------------------ main
try {
    if (-not (Test-Elevated)) { throw 'Run this script from an elevated PowerShell session (Run as administrator).' }
    $role = (Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole
    if ($role -ge 4) { throw 'This host is a domain controller. The script does not change domain controllers.' }

    $sid = Resolve-AccountSid $Account
    if (-not $Undo) { Assert-NarrowSid $sid }

    if ([string]::IsNullOrEmpty($StatePath)) {
        if ([string]::IsNullOrEmpty($PSScriptRoot)) { throw 'Pass -StatePath: the script is not running from a file.' }
        $StatePath = Join-Path $PSScriptRoot ('kryptkeeper-discovery-' + $sid.Value + '.state.json')
    }

    Say ("Account {0} ({1})" -f $Account, $sid.Value)
    Say ("State file {0}" -f $StatePath)

    if (-not $Undo) {
        # ---------------------------------------------------------- apply
        if (-not (Test-Path WSMan:\localhost\Service)) { throw 'WinRM is not configured on this host. Follow docs/ops/WINRM_ENABLEMENT.md first.' }

        $state = $null
        if (Test-Path -LiteralPath $StatePath) {
            $state = Read-State
            if ($state.sid -ne $sid.Value) { throw 'The state file belongs to a different account.' }
        } else {
            $state = [ordered]@{
                version = 1; account = $Account; sid = $sid.Value; createdUtc = (Get-Date).ToUniversalTime().ToString('o')
                group = [ordered]@{ added = $false; name = '' }
                root = [ordered]@{ added = $false; mode = ''; aceSid = ''; before = ''; after = '' }
                namespace = [ordered]@{ added = $false; before = ''; beforeSddl = ''; afterSddl = '' }
            }
        }
        $changed = $false

        # A: group membership
        $grp = Get-RmGroup
        if (Test-RmMember $sid) {
            Say ("A  already a member of '{0}': no change." -f $grp.Name)
        } elseif ($PSCmdlet.ShouldProcess($grp.Name, "add $Account")) {
            Add-LocalGroupMember -Group $grp -Member $Account
            if (-not (Test-RmMember $sid)) { throw 'The account is not a member after the add.' }
            $state.group.added = $true; $state.group.name = $grp.Name
            Show-Change 'A  Remote Management Users membership' 'not a member' 'member'
            Save-State $state; $changed = $true
        }

        # B: RootSDDL
        $rootBefore = Get-RootSddl
        $rootSd = New-Sd $rootBefore
        $rmSid = New-Object System.Security.Principal.SecurityIdentifier $RmGroupSid
        if (Test-AllowAce $rootSd $rmSid $RootMask) {
            Say 'B  RootSDDL already admits the Remote Management Users group on this host: no change made or recorded.'
        } elseif (-not $RootSddlForGroup -and (Test-AllowAce $rootSd $sid $RootMask)) {
            Say 'B  RootSDDL already has an entry for the account: no change.'
        } else {
            $aceSid = $sid
            if ($RootSddlForGroup) {
                $aceSid = $rmSid
                Write-Warning 'RootSddlForGroup: every member of Remote Management Users becomes admitted to the WinRM service on this host.'
            }
            if ($PSCmdlet.ShouldProcess('WSMan:\localhost\Service\RootSDDL', "add an Allow entry for $($aceSid.Value)")) {
                $state.root.before = $rootBefore; $state.root.aceSid = $aceSid.Value
                $state.root.mode = $(if ($RootSddlForGroup) { 'group' } else { 'account' })
                Save-State $state
                Add-AllowAce $rootSd $aceSid $RootMask
                $rootAfter = Get-Sddl $rootSd
                Assert-OneAdded $rootBefore $rootAfter
                Set-Item -Path WSMan:\localhost\Service\RootSDDL -Value $rootAfter -Force -Confirm:$false
                $readBack = Get-RootSddl
                if (-not (Test-AllowAce (New-Sd $readBack) $aceSid $RootMask)) { throw 'RootSDDL does not contain the new entry after the write.' }
                $state.root.after = $readBack; $state.root.added = $true
                Show-Change 'B  WinRM RootSDDL' $rootBefore $readBack
                Save-State $state; $changed = $true
            }
        }

        # D: BitLocker namespace
        if ($SkipBitLocker) {
            Say 'D  skipped (-SkipBitLocker): BitLocker will read as needing an administrator.'
        } elseif (-not (Test-NsPresent)) {
            Write-Warning 'D  The BitLocker WMI namespace does not exist. On Windows Server install the BitLocker feature first (it needs a restart), then run this script again.'
        } else {
            $nsBytes = Get-NsSd
            $nsSd = New-Object System.Security.AccessControl.RawSecurityDescriptor $nsBytes, 0
            $nsBefore = Get-Sddl $nsSd
            if (Test-AllowAce $nsSd $sid $NsMask) {
                Say 'D  the account already holds the BitLocker namespace rights: no change.'
            } elseif ($PSCmdlet.ShouldProcess('root\cimv2\Security\MicrosoftVolumeEncryption', "grant mask 0x23 to $Account")) {
                $state.namespace.before = [Convert]::ToBase64String($nsBytes); $state.namespace.beforeSddl = $nsBefore
                Save-State $state
                Add-AllowAce $nsSd $sid $NsMask
                $nsAfter = Get-Sddl $nsSd
                Assert-OneAdded $nsBefore $nsAfter
                $out = New-Object byte[] $nsSd.BinaryLength
                $nsSd.GetBinaryForm($out, 0)
                Set-NsSd $out
                $readBack = Get-Sddl (New-Object System.Security.AccessControl.RawSecurityDescriptor (Get-NsSd), 0)
                if (-not (Test-AllowAce (New-Sd $readBack) $sid $NsMask)) { throw 'The namespace descriptor does not contain the new entry after the write.' }
                $state.namespace.afterSddl = $readBack; $state.namespace.added = $true
                Show-Change 'D  BitLocker namespace descriptor' $nsBefore $readBack
                Save-State $state; $changed = $true
            }
        }

        if ($WhatIfPreference) { Say 'WhatIf: nothing was changed.' }
        elseif (-not $changed) { Say 'Nothing to change.' }
        Say ''
        Say "The account is not an administrator. Service identities and the IIS service state stay unreadable for it; the scan reports them as not readable. Undo with: -Account '$Account' -Undo"
        return
    }

    # ------------------------------------------------------------ undo
    if (-not (Test-Path -LiteralPath $StatePath)) { throw 'No state file for this account; nothing recorded to undo.' }
    $state = Read-State
    if ($state.sid -ne $sid.Value) { throw 'The state file belongs to a different account.' }

    if ($state.namespace.added) {
        if ($PSCmdlet.ShouldProcess('root\cimv2\Security\MicrosoftVolumeEncryption', 'restore the saved descriptor')) {
            $cur = New-Object System.Security.AccessControl.RawSecurityDescriptor (Get-NsSd), 0
            $curSddl = Get-Sddl $cur
            if ($curSddl -ceq $state.namespace.afterSddl) {
                Set-NsSd ([Convert]::FromBase64String($state.namespace.before))
                Show-Change 'D  BitLocker namespace descriptor' $curSddl $state.namespace.beforeSddl
            } else {
                Write-Warning 'The namespace descriptor changed after this script ran; removing only the entry it added.'
                if (-not (Remove-AllowAce $cur $sid $NsMask)) { Say 'D  the entry was already gone.' }
                else {
                    $out = New-Object byte[] $cur.BinaryLength
                    $cur.GetBinaryForm($out, 0)
                    Set-NsSd $out
                    Show-Change 'D  BitLocker namespace descriptor' $curSddl (Get-Sddl $cur)
                }
            }
            $state.namespace.added = $false; Save-State $state
        }
    }

    if ($state.root.added) {
        if ($PSCmdlet.ShouldProcess('WSMan:\localhost\Service\RootSDDL', 'restore the saved descriptor')) {
            $curSddl = Get-RootSddl
            if ($curSddl -ceq $state.root.after) {
                Set-Item -Path WSMan:\localhost\Service\RootSDDL -Value $state.root.before -Force -Confirm:$false
                Show-Change 'B  WinRM RootSDDL' $curSddl $state.root.before
            } else {
                Write-Warning 'RootSDDL changed after this script ran; removing only the entry it added.'
                $cur = New-Sd $curSddl
                $aceSid = New-Object System.Security.Principal.SecurityIdentifier ([string]$state.root.aceSid)
                if (-not (Remove-AllowAce $cur $aceSid $RootMask)) { Say 'B  the entry was already gone.' }
                else {
                    $new = Get-Sddl $cur
                    Set-Item -Path WSMan:\localhost\Service\RootSDDL -Value $new -Force -Confirm:$false
                    Show-Change 'B  WinRM RootSDDL' $curSddl $new
                }
            }
            $state.root.added = $false; Save-State $state
        }
    }

    if ($state.group.added) {
        $grp = Get-RmGroup
        if ($PSCmdlet.ShouldProcess($grp.Name, "remove $Account")) {
            Remove-LocalGroupMember -Group $grp -Member $sid.Value
            Show-Change 'A  Remote Management Users membership' 'member' 'not a member'
            $state.group.added = $false; Save-State $state
        }
    }

    if (-not $WhatIfPreference -and -not $state.namespace.added -and -not $state.root.added -and -not $state.group.added) {
        Remove-Item -LiteralPath $StatePath -Force
        Say 'Undone; state file removed.'
    }
}
catch {
    Write-Error $_.Exception.Message
    exit 1
}
