# Lab proof: credential rotation and Linux step-down (1.9)

Rows W47-03 and W47-16. This harness drives the real 1.9 executors against real
targets:

- `internal/credrotate` (SSH key, Linux password, AppRole secret id), through the
  real run worker and run store, the real `credversions` store on SQLite and the
  hub's own envelope sealer;
- `internal/stepdown` (apply, verify, switch, observe, switch back, retire) with
  the hub's own step-down stores from `internal/bootstrap` (plans, targets,
  outbound credentials, the privileged and narrow SSH sessions);
- the real SSH executor (`internal/agentinstall`) and the real privilege layer
  (`internal/privexec`, helper mode and the pinned helper script);
- the plan lines come from the production plan calculator (`ComputePrivilegePlan`)
  and the stored plan snapshot, never from hand-written text.

The targets are throwaway containers on the lab runner:

| Target | Image | Used for |
|---|---|---|
| Debian 12 sshd + nginx | built from `Containerfile` | key, password, step-down |
| Rocky Linux 9 sshd + nginx | built from `Containerfile` | key, password, step-down |
| OpenBao dev server | `quay.io/openbao/openbao` | AppRole |
| Vault 1.17 dev server | `hashicorp/vault:1.17` | AppRole |

Each Linux container has a non-root automation account (`kkkey`, `kkpw`), a
bootstrap super-admin with passwordless sudo (`opsadmin`), a web server and a TLS
key only root reads.

## Run

On the lab runner, from a checkout:

```
bash tests/live/credrotate/run.sh                       # everything
KK_CR_ONLY=ssh,password bash tests/live/credrotate/run.sh   # ssh | password | approle | stepdown
KK_CR_DISTRO=rocky9 bash tests/live/credrotate/run.sh       # one distribution
```

The Go test is skipped unless `KK_LIVE_CREDROTATE=1` (run.sh sets it). The
results table is written to `$KK_CR_RESULTS_OUT`. run.sh removes every container
and image it created, including a Vault or OpenBao image it had to pull; images
that were already on the runner are left alone.

## What it checks

- SSH key: the stored current key logs in after every step (own client, not the
  code under test); the old key line goes last; foreign key lines, comments,
  blank lines and a missing final newline survive; options are carried over;
  hub killed after each step and resumed; undo; a new key the target refuses is
  rolled back.
- Linux password: `passwd` reading old, new, new from standard input over a plain
  exec session (no pty) on both distributions; a stored version logs in at every
  step; kill and resume; undo; a refusal by the target is rolled back.
- AppRole: only the documented policy; new secret id logs in; old accessor
  destroyed after the grace period and not before; undo keeps the old and
  destroys the new; kill and resume; both server products.
- Step-down: dry run changes nothing; apply creates the account, pinned helper,
  sudoers drop-in, key and ACL; the narrow account alone does discovery,
  config-test and a renewal-like read and install; fail injection (a line
  removed before verify) switches nothing and leaves the host as it was; a first
  use that fails switches back; retire runs while the host is stopped and the
  bootstrap account is unchanged afterwards; kill after each step.
- No private key, password or secret id appears in any table.

## What this does not prove

- The hub's own HTTP client for Vault requires HTTPS; the dev servers here speak
  HTTP on loopback, so TLS, namespaces and real policies of a production Vault
  are not covered.
- The sshd containers run as root in a rootless user namespace; SELinux
  enforcement, a real PAM stack with password quality rules beyond the distro
  defaults, LDAP or SSSD accounts and `sudo` with `requiretty` are not covered.
- The managed-target adapters of the hub that read the target table are the hub's
  own for step-down; for rotation the harness uses a copy of the hub's target
  lookup (same SQL), because that adapter lives in `package main`.
- Windows hosts: out of scope for 1.9.
