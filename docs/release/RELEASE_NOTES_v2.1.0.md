# Kryptkeeper 2.1.0

2.1 finishes the one removal 2.0 announced for it, and brings the post-quantum guidance in line with the final NIST documents.

## What breaks

- **`GET /api/v1/inventory/keys` answers 404.** 2.0 answered 410 Gone with a pointer to its replacement; 2.1 removes the route. Use `GET /api/v1/crypto/assets?kind=key`, or `GET /api/v1/inventory/ssh-keys` for SSH keys. `kryptkeeper doctor upgrade` still names callers seen in the last 30 days on a database that was upgraded from 1.7 to 1.9.

Nothing else is removed or renamed.

## What changed

- **Post-quantum discovery.** TLS discovery recognises all four ML-KEM groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, ML-KEM-1024), so servers that take ML-KEM-1024 only are reached. SSH discovery records key exchange algorithms and marks the ML-KEM hybrids as post-quantum offered.
- **Guidance follows final NIST IR 8547.** The Algorithm Sunset page, the PQC countdown (nine dated milestones) and the crypto policy (FN-DSA, HQC, sntrup761x25519 recognised, with a warning that they are not yet NIST standards; policy version `2026-12-18`).
- **Risk scoring.** `VALIDITY_EXCEEDS_200_DAYS` now starts on 2026-03-15 as CA/B Forum SC-081v3 says, and `VALIDITY_EXCEEDS_100_DAYS` applies from 2027-03-15. Risk scores rise for certificates valid longer than 200 days.
- **README** leads with a demo, a five-minute try-it and who it is for.
- **ML-DSA on the standard library.** New ML-DSA keys run on Go's `crypto/mldsa` and are stored as their 32-byte seed, so a build on the Go FIPS module v1.26.0 can issue ML-DSA under `GODEBUG=fips140=only`. The FIPS image still pins module v1.0.0 and falls back to CIRCL as before. Keys created before 2.1 keep working; rotate them to move them to the new form (D-391).
- **ML-DSA CA keys in AWS KMS.** On the `cloudkms` backend with the aws provider, ML-DSA-44, -65 and -87 CA keys are created in AWS KMS and sign through its external-mu message type, so certificates and CRLs over 4096 bytes sign too. Hybrid keys, PKCS#11, Vault, Google Cloud KMS and Azure still refuse ML-DSA. This is covered by unit tests only: it has not run against AWS KMS or an emulator. See [CLOUD_KMS.md](../ops/CLOUD_KMS.md).

## Before you upgrade

Run `kryptkeeper doctor upgrade` on 2.0. Back up as for any upgrade. 2.1 applies no new migration, so going back to 2.0 is a binary swap. See [UPGRADING_2.0.md](../UPGRADING_2.0.md).
