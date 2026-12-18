# FIPS 140-2/3 Posture (W9-11, D-089, FR-P51)

Kryptkeeper's FIPS posture uses **Go's native FIPS 140-3 Cryptographic
Module** — no BoringCrypto fork, no cgo, no third-party crypto vendor.
The module is part of the Go toolchain (Go ≥ 1.24); stdlib
`crypto/fips140` reports its state at run time. Kryptkeeper is not itself a
validated product, and the module's CMVP status is recorded per release in
[`docs/release/CMVP_STATUS.md`](../release/CMVP_STATUS.md). Claim text:
"Kryptkeeper uses the Go FIPS 140-3 module (CMVP status: X)."


## How to build and run each posture level

| Level | Build | Run | Meaning |
|---|---|---|---|
| Off (default) | `go build ./...` | — | Standard Go crypto; no FIPS claim. |
| FIPS mode | `GOFIPS140=latest go build ./...` (pins the module version into the binary) | `GODEBUG=fips140=on` | All crypto routed through the FIPS 140-3 module; `keystore.FIPSPosture()` reports `mode_140_3: true` and the module version. |
| FIPS enforced | as above | `GODEBUG=fips140=only` | Non-approved algorithm use fails at runtime rather than silently falling outside the boundary. |
| + Root custody | any of the above | `KRYPTKEEPER_KEY_BACKEND=pkcs11` (or `cloudkms`) | NFR-011: root keys live in an HSM. **Enforced**: with FIPS mode on (or `KRYPTKEEPER_FIPS_ROOT_HSM=true`), the CA role refuses to boot on a software or Vault keystore. |

## The cryptographic boundary

**Inside the boundary** (when FIPS mode is on):

- All Go standard-library cryptography this product uses — TLS, X.509
  signing/verification, RSA/ECDSA/Ed25519 operations, SHA-2, AES-GCM,
  Argon2's underlying primitives as exposed via the module — executes in
  the validated module.
- ML-DSA (FIPS 204) runs on the standard library's `crypto/mldsa`, which is
  inside the Go module from **v1.26.0** (still in validation as of
  December 2026; v1.0.0 is the certified one). Built against v1.0.0, which
  has no `mldsa`, the same seed-stored keys run on
  `github.com/cloudflare/circl` **outside** the module:
  `GODEBUG=fips140=only` refuses that (W23-31) and `fips140=on` allows it.
  ML-DSA keys stored before 2.1 are CIRCL expanded keys and always run on
  CIRCL; rotate them to bring them inside (D-391).
- Key custody for CA/root keys: a PKCS#11 HSM (`pkcs11` backend) or a
  cloud KMS whose HSMs carry their own FIPS 140 validations
  (`cloudkms`: AWS KMS, GCP Cloud KMS, Azure Key Vault).

**Outside the boundary** (explicitly not claimed):

- **Hybrid composite signatures** (ECDSA+ML-DSA): no NIST specification
  covers the composite format; `keystore.CheckFIPSAlgorithm` refuses
  hybrids in FIPS mode rather than letting a deployment claim them.
- **Software-kept PQC private keys**: per
  `docs/ADR_PQC_KEYS_SOFTWARE_ONLY.md` (W9-08), ML-DSA keys live in the
  software keystore unless the backend is AWS KMS (`cloudkms` with
  `KRYPTKEEPER_KMS_PROVIDER=aws`, D-391), which is the one custody
  backend that holds ML-DSA keys. PKCS#11, GCP, Azure and Vault still
  refuse ML-DSA, so a FIPS-custody deployment needs AWS KMS for an
  ML-DSA CA key, and a build on module v1.26.0 (v1.0.0 cannot parse the
  KMS ML-DSA public key, so it refuses).
- **Vault transit backend**: not FIPS-validated in its default
  distribution; does not qualify as root custody.
- The Argon2id passphrase KDF for software-keystore files is outside
  the module's approved-KDF list; in a FIPS-custody deployment root
  keys are not in that store at all.

## Algorithm matrix

Module = the pinned Go module `v1.0.0` (`GOFIPS140=v1.0.0`).

| Algorithm | Inside Go module v1.0.0 | Behaviour under `fips140=on` | Under `fips140=only` |
|---|---|---|---|
| ECDSA P-256 / P-384 | inside | allowed | allowed |
| RSA-2048 / RSA-4096 (PKCS#1 v1.5, PSS) | inside | allowed | allowed |
| Ed25519 | inside (module has `ed25519`) | allowed | allowed |
| ML-DSA-44 / 65 / 87 | v1.0.0: outside (circl); v1.26.0: inside (`crypto/mldsa`) | allowed | v1.0.0: **refused**, error names this doc; v1.26.0: allowed |
| Hybrid ECDSA+ML-DSA | outside | refused (`CheckFIPSAlgorithm`) | refused |
| Argon2id keystore KDF | outside | n.a. | n.a. |
| Software-keystore AES-GCM | inside, but arbitrary-IV GCM is refused | allowed | **not usable** (measured in W23-31) |
| Vault transit | not validated | not custody | not custody |

Root keys must be HSM/KMS custody regardless (NFR-011), so the software
keystore's incompatibility with `only` does not widen the claim.

## Enforcement points (not just claims)

1. **Boot**: `cmd/kryptkeeper/main.go` calls
   `keystore.CheckRootKeyCustody(backend)` when the CA role starts; a
   violation is fatal. A FIPS-posture CA cannot come up on a software
   keystore.
2. **Key generation API**: `CheckFIPSAlgorithm` runs alongside the
   W9-05 keygen policy — non-approved algorithms are refused with the
   reason while FIPS mode is on.
3. **Inspection**: `keystore.FIPSPosture()` reports mode, enforcement,
   module version, and custody requirement from the live
   `crypto/fips140` state — what an auditor sees is what the process
   actually runs.

## Residuals

- FIPS 140-**2** validations are sunsetting industry-wide; this posture
  targets 140-3 via the Go module. Buyers holding 140-2-only
  requirements are covered by the same mechanisms (the module's lineage
  is documented in Go's security docs).
- The module version pinned by `GOFIPS140` at build time is the version
  whose CMVP certificate applies. The certificate number and status are
  recorded per release in
  [`docs/release/CMVP_STATUS.md`](../release/CMVP_STATUS.md), together with
  the claim text. `keystore.FIPSPosture().ModuleVersion` and
  `GET /api/v1/meta` (`.fips`) print the version a running process uses.
