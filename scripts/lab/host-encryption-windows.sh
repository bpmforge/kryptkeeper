#!/usr/bin/env bash
# W44-16: Windows BitLocker live proof helper. Runs on the operator's machine, not the VM.
# Idempotent. No secrets, hostnames, IPs or VM ids in this file; all come from the environment.
#
#   KK_PVE      command that calls the hypervisor API:   $KK_PVE GET|PUT|POST <path> [-d k=v]
#   KK_WR       command that runs PowerShell on the VM over WinRM: $KK_WR HOST USER "<ps>" ( "-" reads stdin)
#   KK_WIN_HOST, KK_WIN_USER   WinRM endpoint and a LOCAL administrator
#   KK_PVE_NODE, KK_PVE_VMID, KK_PVE_STORAGE, KK_PVE_SLOT (default sata1)
#
#   host-encryption-windows.sh setup      add a 2 GB disk, install the BitLocker feature, restart,
#                                         make K: (NTFS, label KKW44) and encrypt it (XTS-AES-128,
#                                         recovery-password protector). Prints no key material.
#   host-encryption-windows.sh status     print what the VM and the hypervisor config show
#   host-encryption-windows.sh recovery-to FILE
#                                         write the recovery password to FILE (mode 0600) for the
#                                         leak check; delete FILE afterwards. Never printed.
#   host-encryption-windows.sh teardown   clear and offline the disk, uninstall the feature, shut the VM
#                                         down, delete the disk from the config and the storage, start it.
set -euo pipefail
: "${KK_PVE:?}" "${KK_WR:?}" "${KK_WIN_HOST:?}" "${KK_WIN_USER:?}" "${KK_PVE_NODE:?}" "${KK_PVE_VMID:?}" "${KK_PVE_STORAGE:?}"
SLOT=${KK_PVE_SLOT:-sata1}
Q=/nodes/$KK_PVE_NODE/qemu/$KK_PVE_VMID
log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
ps() { $KK_WR "$KK_WIN_HOST" "$KK_WIN_USER" "$1"; }
cfg() { $KK_PVE GET "$Q/config"; }
vm_state() { $KK_PVE GET "$Q/status/current" | grep -o '"status":"[a-z]*"' | head -1 | cut -d'"' -f4; }
wait_state() { for _ in $(seq 60); do [ "$(vm_state)" = "$1" ] && return 0; sleep 5; done; echo "VM did not reach $1" >&2; exit 1; }
wait_winrm() { for _ in $(seq 60); do nc -z -w3 "$KK_WIN_HOST" 5985 2>/dev/null && ps 'hostname' >/dev/null 2>&1 && return 0; sleep 10; done; echo "WinRM did not come back" >&2; exit 1; }

setup() {
  need_restart=0
  if ! cfg | grep -q "\"$SLOT\""; then
    log "recording the before-state config to \${KK_BEFORE:-/dev/null}"; cfg > "${KK_BEFORE:-/dev/null}"
    $KK_PVE PUT "$Q/config" -d "$SLOT=$KK_PVE_STORAGE:2" >/dev/null; need_restart=1
  fi
  if [ "$(ps '(Get-WindowsFeature BitLocker).InstallState')" != Installed ]; then
    ps 'Install-WindowsFeature BitLocker | Out-Null' >/dev/null; need_restart=1
  fi
  if [ "$need_restart" = 1 ]; then
    log "restarting the VM (a q35 SATA disk needs a cold start; the feature needs a restart)"
    $KK_PVE POST "$Q/status/reboot" >/dev/null; sleep 30; wait_winrm
  fi
  ps '$ErrorActionPreference="Stop"
$d=Get-Disk | ? { $_.Size -lt 3GB -and $_.Number -ne 0 } | select -First 1
if(-not $d){throw "no 2 GB disk"}
if($d.IsOffline){Set-Disk -Number $d.Number -IsOffline $false}
if($d.PartitionStyle -eq "RAW"){Initialize-Disk -Number $d.Number -PartitionStyle GPT}
if(-not (Get-Volume -DriveLetter K -ErrorAction SilentlyContinue)){
  New-Partition -DiskNumber $d.Number -UseMaximumSize -DriveLetter K | Out-Null
  Format-Volume -DriveLetter K -FileSystem NTFS -NewFileSystemLabel KKW44 -Confirm:$false | Out-Null}
if((Get-BitLockerVolume -MountPoint K:).ProtectionStatus -ne "On"){
  # Enable-BitLocker writes the recovery password to the host stream; *>$null drops every stream.
  Enable-BitLocker -MountPoint K: -EncryptionMethod XtsAes128 -RecoveryPasswordProtector -UsedSpaceOnly -SkipHardwareTest *>$null}
for($i=0;$i -lt 60;$i++){ if((Get-BitLockerVolume -MountPoint K:).VolumeStatus -eq "FullyEncrypted"){break}; Start-Sleep 2 }
Get-BitLockerVolume -MountPoint K: | select MountPoint,VolumeStatus,EncryptionPercentage,EncryptionMethod,ProtectionStatus | fl | Out-String'
}

status() {
  cfg | grep -o "\"$SLOT\":\"[^\"]*\"" || echo "no $SLOT in the VM config"
  ps '(Get-WindowsFeature BitLocker).InstallState; (Get-CimInstance Win32_OperatingSystem) | % { $_.Caption + " build " + $_.BuildNumber }; Get-Disk | ft Number,Size,PartitionStyle,IsOffline -a | Out-String'
}

recovery_to() {
  f=${1:?file}; ( umask 077; : > "$f" )
  ps '[Console]::Out.Write(((Get-BitLockerVolume -MountPoint K:).KeyProtector | ? KeyProtectorType -eq RecoveryPassword | select -First 1).RecoveryPassword)' > "$f"
  chmod 600 "$f"; log "recovery password written to $f ($(wc -c < "$f") bytes); delete it after the leak check"
}

teardown() {
  ps 'if(Get-Disk -Number 1 -ErrorAction SilentlyContinue){ $d=Get-Disk | ? { $_.Size -lt 3GB -and $_.Number -ne 0 }; if($d){ Clear-Disk -Number $d.Number -RemoveData -RemoveOEM -Confirm:$false; Set-Disk -Number $d.Number -IsOffline $true } }
if((Get-WindowsFeature BitLocker).InstallState -eq "Installed"){ Uninstall-WindowsFeature BitLocker | Out-Null }
"ok"' >/dev/null
  $KK_PVE POST "$Q/status/shutdown" -d timeout=120 >/dev/null; wait_state stopped
  if cfg | grep -q "\"$SLOT\""; then $KK_PVE PUT "$Q/config" -d "delete=$SLOT" >/dev/null; fi
  # The detached volume becomes unused0; delete it from the storage too.
  if cfg | grep -q '"unused0"'; then $KK_PVE PUT "$Q/config" -d delete=unused0 >/dev/null; fi
  $KK_PVE POST "$Q/status/start" >/dev/null; wait_winrm
  log "teardown done; compare $(basename "${KK_BEFORE:-the before-state}") with the current config"
}

case "${1:-}" in
  setup) setup ;; status) status ;; recovery-to) recovery_to "${2:-}" ;; teardown) teardown ;;
  *) sed -n 2,22p "$0"; exit 2 ;;
esac
