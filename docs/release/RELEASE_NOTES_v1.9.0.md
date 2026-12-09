# Kryptkeeper 1.9.0 (draft)

Kryptkeeper 1.9 adds two kinds of change on Linux hosts and stored credentials, on the same terms as 1.8: a second
person approves the exact plan, it is off until a tenant turns acting on, and `KRYPTKEEPER_ACTIONS_DISABLED=1` stops it
hub-wide. Step-down and the rotation of SSH keys and Linux passwords are marked Preview.

## Added

- **Step down to a narrow account** (`access.stepdown.apply`). After a first scan with a privileged account, the host
  gets a narrow account that can do only what renewal needs. The hub tests a renewal with it, switches the target to
  it, watches the first real use and switches back if that fails. `access.credential.retire` then deletes Kryptkeeper's
  stored copy of the privileged credential. Kryptkeeper never disables, locks or deletes an account it did not create.
- **Rotate stored credentials** (`access.credential.rotate`): an SSH key, a Linux password or a Vault or OpenBao
  AppRole secret id. The new secret is stored as the next version and proved by a login before the old one is removed.
  A scheduler proposes rotation for credentials past their age limit; a second person still approves.
- **Undo for these types.** Step-down and rotation keep the old object for 24 hours, and a done run can be undone with
  a new proposal in that time.
- **A host and credential gate.** Tenant switch, kill switch, a target that is Blocked, a daily cap, and one run per
  resource and the resources it overlaps. Anything that cannot be read refuses.
- **More audit.** Failed steps and verify results are recorded with ids and error classes only, never a secret.
  SIEM marks runs that need attention, failed verification and a step-down switched back as critical.
- Propose with `resource_id` in `POST /api/v1/actions/proposals`. Guide: [ACTIONS.md](../ops/ACTIONS.md) section 13 and
  [actions/approle.md](../ops/actions/approle.md).

## Preview, and what has been proven

Step-down and rotation are tested against an in-memory host, an in-process SSH server and a fake Vault, with a fault injected at every
step, and ran on Debian 12 and Rocky 9 containers, OpenBao and Vault
([the record](LIVE_RESULTS_ROTATION_STEPDOWN_v1.9.md)). Nothing ran on virtual machines. AppRole rotation is not
Preview. See
[PREVIEW_REGISTER.md](PREVIEW_REGISTER.md).

## Known limits

- Observation waits for the first renewal or deployment however long it takes, but a privileged credential with a
  bootstrap expiry is still destroyed at that expiry.
- No console dialog proposes these types yet; use the API.
- One credential shared by several targets is not rotated. The `sudo_password` inside an SSH key credential is not
  rotated. See [ROADMAP.md](../ROADMAP.md).
