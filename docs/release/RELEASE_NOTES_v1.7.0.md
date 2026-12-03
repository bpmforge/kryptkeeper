# Kryptkeeper 1.7.0

Kryptkeeper 1.7 lets the hub scan your repositories on a schedule, lets agentless WinRM discovery run with a standard
Windows user, and tells you what 2.0 will change for your install. Migrations 000404 to 000406 add tables and a
counter; nothing existing is rewritten.

## Added

- **Scheduled code scans.** Connect GitHub, GitLab or the self-hosted forge with a read-only token, choose repositories, and the hub
  scans each default branch daily or weekly (UTC).
  - The hub downloads one commit's archive over HTTPS, unpacks it into a private directory with size and file caps and
    no links, and runs the scanner as a child process with an empty environment.
  - A second run on the same commit is `unchanged` and downloads nothing.
  - Job history shows queued, running, ok, partial, unchanged and failed, with an error class on failures.
  - Off until `code_scan.scheduled.enabled` is set; changing it needs a restart. Guide:
    [SCHEDULED_CODE_SCANS.md](../ops/SCHEDULED_CODE_SCANS.md).
- **Agentless WinRM with a standard user.** A local or domain user in Remote Management Users with a WMI/CIM
  permission entry can be scanned. BitLocker needs an administrator; services and IIS state are unreadable to a
  standard user. The setup script and its undo are in
  [Enable-KryptkeeperDiscovery.ps1](../ops/windows/Enable-KryptkeeperDiscovery.ps1).
- **2.0 readiness.** `kryptkeeper doctor upgrade`, `GET` upgrade readiness API and a console banner list removed
  features your install still uses. See [UPGRADING_2.0.md](../UPGRADING_2.0.md).
- **Deprecation notice** on `GET /api/v1/inventory/keys`, with a use counter. It is removed in 2.0; use the crypto
  assets API.
- **Preview register.** [PREVIEW_REGISTER.md](PREVIEW_REGISTER.md) states which run removes each Preview label, and
  the labels already earned are gone.
- TSX files are scanned.

## Fixed

- Audit rows were lost on SQLite because `actor_type` was dropped.
- A wrong sudo password on a just-in-time sudo scan now fails fast instead of hanging.
- WinRM preflight names the missing right; setup script parse error and WhatIf preview fixed.

## Proof

- Scheduled scans on the self-hosted forge and on GitHub produced 592 of 592 identical finding fingerprints against a pipeline scan;
  requests were GET only. Records: [LIVE_RESULTS_SCHEDULED_SCANS_v1.7.md](LIVE_RESULTS_SCHEDULED_SCANS_v1.7.md),
  [LIVE_RESULTS_WINRM_NONADMIN_v1.7.md](LIVE_RESULTS_WINRM_NONADMIN_v1.7.md).

## Not in this release

Tracked on the [roadmap](../ROADMAP.md): GitLab, GitHub Enterprise Server and GitHub App tokens proven live; the
Windows script on Windows 11 and Server 2022 and with domain accounts; one scheduler across several hub replicas; the
live re-run of the sudo fix.
