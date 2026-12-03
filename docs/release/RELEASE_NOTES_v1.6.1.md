# Kryptkeeper 1.6.1

A patch release for the 1.6 host encryption preview. It stores what agentless scans read, lets the generated sudoers
rule name any agent account, and records live re-runs of the two lab fixes that shipped in 1.6.0. Nothing in the
database changes.

## Fixed

- **Agentless scans now show disk encryption.** Agentless SSH and WinRM discovery already read each volume and
  BitLocker, but the hub dropped the result, so agentless hosts had no disk assets or `disk.*` findings.
  - Each managed target now gets its own host source, named `target: <name>`, in the target's tenant.
  - A failed read retires nothing and never fails the discovery scan.
  - What you get: SSH gives mounts, swap and the device stack (encrypted or not, and the layer format). WinRM gives
    BitLocker for a local administrator.
- **`kryptkeeper-agent --generate-sudoers` ignored `--user`.** The rule always named `kryptkeeper-agent`. It now
  names the given account, which is validated so it cannot inject sudoers syntax.
- The Host Encryption page's empty state now names agentless scans as a source.

## Docs

- WinRM: an administrator other than the built-in Administrator needs `LocalAccountTokenFilterPolicy` set to 1.
  Otherwise remote UAC filters its token and WinRM answers 401.

## Tests

- Live re-runs on the shipped build passed, with leak checks finding 0 hits:
  - PostgreSQL clusters under a dedicated agent account;
  - BitLocker read by the Windows agent as SYSTEM;
  - agentless SSH and WinRM targets producing volume assets and `disk.unencrypted`.
  The record is in [LIVE_RESULTS_HOST_ENCRYPTION_v1.6.md](LIVE_RESULTS_HOST_ENCRYPTION_v1.6.md).

## Not in this release

- Agentless WinRM with a non-administrator account (on the [roadmap](../ROADMAP.md)).
