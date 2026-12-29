# Preview register

A "Preview" label on a page means the feature has not yet been run against a real system of the
kind it targets. This file lists every preview area, the proof that removes its label, and where
that proof stands. Rule (D-376): an area with no real-system proof by 2.0 keeps its label in 2.0.
2.0 does not wait for cloud accounts or paired Bluetooth devices.

Last updated for 2.1 (2026-12-28). Records are under `docs/release/`.

| Area | Label in the console | Label goes when | State of the proof | Record |
|---|---|---|---|---|
| Cloud keys and data encryption (1.3) | Preview | A recorded run on a real account of at least one cloud | Not met. The run was on AWS's emulator only (7 of 7 checks, no real account). Account runs for AWS, Azure and Google Cloud are open. | `LIVE_RESULTS_CRYPTO_POSTURE_AWS_v1.3.md` |
| Code scanning (1.4) | None as of 1.7 | The 1.4 measured run | Met. 16 public repositories, 99.6% true on the second sample of 230 rows (94.8% strict); the first run scored 88.4% and failed, and is kept. Label removed in 1.7. | `LIVE_RESULTS_CODE_SCAN_v1.4.md` |
| Bluetooth (1.5) | Preview and Experimental | A live run with one classic and one Low Energy bond (W43-07) | Not met. Fixtures only; no real adapter, bond file or management socket was read. | `LIVE_RESULTS_BLUETOOTH_v1.5.md` |
| Account access report (1.5) | Preview | The run on lab virtual machines (W43-16, finished in W45-15) | Mostly met. All steps passed on two hardened containers and on two real VMs (Ubuntu 24.04, Rocky 9.9 with SELinux). Not met: automatic expiry by the clock (1 day minimum; checked on a time-shifted row) and a live re-run of the wrong just-in-time sudo password case after its fix. | `LIVE_RESULTS_ACCOUNT_ACCESS_v1.5.md` |
| Host encryption (1.6) | None as of 1.7, except macOS | A run on real hosts | Met for Linux (LUKS2, PostgreSQL, MariaDB), Kubernetes (k3s), OpenBao and Windows (BitLocker, agent and agentless), re-run after the 1.6.1 fixes with a clean leak check. Label removed in 1.7. | `LIVE_RESULTS_HOST_ENCRYPTION_v1.6.md` |
| Host encryption on macOS | Preview (a note on the page) | A run on a real Mac | Not met. Fixtures only; no Mac is under management in the lab. | `LIVE_RESULTS_HOST_ENCRYPTION_v1.6.md`, "Not proven" |
| Scheduled code scans (1.7) | Preview | The W45-15 run against two Git providers | Run on the self-hosted forge and on a public repository on github.com: findings identical to a pipeline scan, second run unchanged, GET only, no leaks. Not run: GitLab, GitHub Enterprise Server, a GitHub App token, the real daily schedule. | `LIVE_RESULTS_SCHEDULED_SCANS_v1.7.md` |
| Acting on a finding (1.8) | Preview | A recorded run on a real account of at least one cloud | Not met. AWS key rotation and S3 default encryption passed 25 of 25 live checks on AWS's emulator on 2026-12-05 (dry run, two-person approval, verify, undo, automatic rollback, kill switch, refusals, leak scan); that is an emulator run, not a real account. Azure Key Vault and Google Cloud only against recorded responses that follow each API reference. No real account was used. `LIVE_RESULTS_ACTIONS_AWS_v1.8.md` |
| Step down a Linux host (1.9) | Preview | A run on lab Linux VMs: account, pinned helper, sudoers drop-in, ACLs, narrow login, config test, switch, switch back | Not met. Every named operation passed on two containers (Debian 12, Rocky 9), 2026-12-08. No Linux VM has run it. | `LIVE_RESULTS_ROTATION_STEPDOWN_v1.9.md` |
| Rotate an SSH key or Linux password (1.9) | Preview | A run on two lab Linux distributions: old key refused afterwards, `passwd` reading a pipe, hub killed at each step | Open for the owner. All checks passed on two containers (Debian 12, Rocky 9), 2026-12-08: old key refused, `passwd` read a pipe, resumed after a stop at every step. The stop was the worker, not a killed hub process, and no VM was used. | `LIVE_RESULTS_ROTATION_STEPDOWN_v1.9.md` |
| Rotate an AppRole secret id (1.9) | None as of 1.9 | A run on OpenBao | Met. OpenBao 2.7.3 (and Vault 1.17.6), 2026-12-08, after one fix. Dev mode over plain HTTP; HTTPS and namespaces not run. | `LIVE_RESULTS_ROTATION_STEPDOWN_v1.9.md` |
| ML-DSA CA keys in AWS KMS (2.1) | None in the console (an environment setting, documented in `docs/ops/CLOUD_KMS.md`) | A recorded run that creates an ML-DSA CA key in a real AWS account and issues and verifies a certificate and a CRL over 4096 bytes | Not met. Unit tests pin the external-mu computation against Go's `crypto/mldsa`; nothing has run against AWS KMS or an emulator. | none yet |

## Not proven inside areas whose label was removed

Removing a label does not mean every case ran. The "Not proven" sections of the records still
apply, for example self-encrypting drives, MySQL, MongoDB, SQL Server, Redis, HashiCorp Vault,
and real EKS, AKS and GKE clusters for host encryption, and C and C++ rules for code scanning.
