# Issue Your First Post-Quantum Certificate

Kryptkeeper implements NIST FIPS 204 (ML-DSA) with Go's standard `crypto/mldsa`. Builds pinned
to the Go FIPS module v1.0.0, which has no ML-DSA, and keys created before 2.1 use Cloudflare
CIRCL instead (see [FIPS posture](../design/FIPS_POSTURE.md)).
This guide walks through creating a PQC CA and issuing your first quantum-safe certificate.

## Background

ML-DSA (Module Lattice Digital Signature Algorithm) is NIST's post-quantum signature standard.
It replaces RSA and ECDSA for long-lived certificates where harvest-now/decrypt-later attacks
are a concern.

| Variant | Security level | Public key | Signature | NIST level |
|---------|---------------|------------|-----------|------------|
| ML-DSA-44 | 128-bit PQC | 1312 bytes | 2420 bytes | 2 |
| ML-DSA-65 | 192-bit PQC | 1952 bytes | 3309 bytes | 3 |
| ML-DSA-87 | 256-bit PQC | 2592 bytes | 4627 bytes | 5 |

Sizes are from FIPS 204 table 2.

For most deployments: use **ML-DSA-65** (best balance of security and size). Use
**ML-DSA-87** if you must meet NSA CNSA 2.0, which allows no other ML-DSA parameter set.

## Prerequisites

A running Kryptkeeper Hub (see [Getting Started](getting-started.md)).

## 1. Create a PQC Root CA

```bash
export KK_TOKEN="your-bootstrap-token"

curl -s -X POST http://localhost:8080/api/v1/cas \
  -H "Authorization: Bearer $KK_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "PQC Root CA",
    "common_name": "PQC Root Certificate Authority",
    "algorithm": "ML-DSA-65",
    "validity_days": 3650
  }' | jq .

export PQC_CA_ID="<id from response>"
```

## 2. Create a PQC certificate template

```bash
curl -s -X POST http://localhost:8080/api/v1/templates \
  -H "Authorization: Bearer $KK_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "pqc-tls-server",
    "display_name": "PQC TLS Server Certificate",
    "validity_period": "P90D",
    "key_usage": ["digitalSignature"],
    "extended_key_usage": ["serverAuth"],
    "allowed_algorithms": ["ML-DSA-65"],
    "active": true
  }' | jq .

export PQC_TEMPLATE_ID="<id from response>"
```

Note: `ML-DSA-65` is listed in `allowed_algorithms`. The template policy will reject
any CSR that uses a different algorithm.

## 3. Generate an ML-DSA key pair and CSR

Kryptkeeper's key generation API creates the key in its own key store. OpenSSL 3.5 or later
can also generate ML-DSA keys and CSRs (`openssl genpkey -algorithm ML-DSA-65`) if you
prefer to keep the key on the server:

```bash
# Generate key + CSR via the Kryptkeeper key generation endpoint
curl -s -X POST http://localhost:8080/api/v1/keys/generate-csr \
  -H "Authorization: Bearer $KK_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "algorithm": "ML-DSA-65",
    "common_name": "pqc.example.com",
    "dns_names": ["pqc.example.com"]
  }' | jq -r '.data.csr_pem' > pqc-server.csr

# The private key is stored in Kryptkeeper's key store.
# Export it if needed:
curl -s http://localhost:8080/api/v1/keys/pqc.example.com \
  -H "Authorization: Bearer $KK_TOKEN" | jq -r '.data.private_key_pem' > pqc-server.key
```

## 4. Issue the PQC certificate

```bash
curl -s -X POST http://localhost:8080/api/v1/certificates \
  -H "Authorization: Bearer $KK_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{
    \"ca_id\": \"$PQC_CA_ID\",
    \"template_id\": \"$PQC_TEMPLATE_ID\",
    \"csr_pem\": \"$(cat pqc-server.csr | awk '{printf "%s\\n", $0}')\"
  }" | jq -r '.data.certificate_pem' > pqc-server.crt

echo "Certificate issued:"
# Show algorithm (will be "ML-DSA-65 / id-ml-dsa-65")
openssl x509 -in pqc-server.crt -noout -text | grep -A2 "Public Key Algorithm"
```

## 5. Hybrid certificate (ECDSA + ML-DSA)

For compatibility during the migration, use a hybrid cert. Hybrid certs contain both an
ECDSA signature (for current TLS stacks) and an ML-DSA alt-sig extension (for PQC-aware
verifiers). This encoding is Kryptkeeper's own (see
[PQC_HYBRID_ENCODING.md](../PQC_HYBRID_ENCODING.md)); it is not the IETF composite format,
which was approved in 2026 and is waiting for its RFC number.

```bash
# Create a hybrid CA (ECDSA P-256 + ML-DSA-65)
curl -s -X POST http://localhost:8080/api/v1/cas \
  -H "Authorization: Bearer $KK_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Hybrid CA",
    "common_name": "Hybrid ECDSA+ML-DSA Certificate Authority",
    "algorithm": "HybridP256MLDSA65",
    "validity_days": 3650
  }' | jq .

# Create hybrid template
curl -s -X POST http://localhost:8080/api/v1/templates \
  -H "Authorization: Bearer $KK_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "hybrid-tls",
    "display_name": "Hybrid TLS Certificate",
    "validity_period": "P90D",
    "key_usage": ["digitalSignature"],
    "extended_key_usage": ["serverAuth"],
    "allowed_algorithms": ["HybridP256MLDSA65"]
  }' | jq .
```

The hybrid cert is fully compatible with existing TLS stacks (they see the ECDSA signature)
and provides forward security against quantum attacks (ML-DSA alt-sig is verified by
PQC-aware clients).

## Keep the CA key in AWS KMS

With `KRYPTKEEPER_KEY_BACKEND=cloudkms` and `KRYPTKEEPER_KMS_PROVIDER=aws` (or `cloudkms` added
through `KRYPTKEEPER_KEY_BACKENDS` and chosen per CA), an ML-DSA-44, -65 or -87 CA key is created
in AWS KMS and never leaves it. Kryptkeeper sends KMS the 64-byte ML-DSA message representative
(mu) rather than the certificate, because KMS takes at most 4096 bytes and large certificates
and CRLs exceed that; the signature is the same. The IAM role needs `kms:CreateKey`,
`kms:GetPublicKey`, `kms:Sign` and `kms:TagResource`.

Hybrid (ECDSA + ML-DSA) CA keys still need the software keystore, and PKCS#11, Google Cloud KMS,
Azure Key Vault and Vault refuse ML-DSA. A build pinned to the Go FIPS module v1.0.0 cannot read
the KMS public key, so it refuses AWS ML-DSA too.

## 6. Verify the PQC readiness score

After issuing PQC certs, the Crypto Posture dashboard (`/crypto-posture`) shows:

- **PQC readiness score**: percentage of certs that are quantum-safe or hybrid
- **Algorithm breakdown**: visual breakdown of RSA/ECDSA/ML-DSA/Hybrid distribution
- **Grade**: certs signed by ML-DSA or Hybrid CA earn grade A on PQC readiness

## Where post-quantum standards stand (checked December 2026)

| Item | Status |
|------|--------|
| ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205) | Final since August 2024 |
| LMS and XMSS (SP 800-208) | Final; NIST IR 8547 names software and firmware signing as their use |
| FN-DSA (FIPS 206, from Falcon) | No public draft yet. Kryptkeeper reports FN-DSA keys as "not yet a standard" |
| HQC (backup KEM to ML-KEM) | Selected March 2025; FIPS still being written |
| NIST IR 8547 (transition) | Final 2026-10-27: RSA, ECDSA, EdDSA, DH and ECDH at every key size are deprecated after 2030 and disallowed after 2035 |
| ML-DSA in X.509 (RFC 9881) | Published October 2025 |
| Hybrid TLS key exchange (RFC 10024) | Published August 2026: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 |
| Composite ML-DSA certificates (IETF LAMPS) | Approved, waiting for an RFC number |
| Public TLS certificates | No public CA issues ML-DSA certificates for browsers yet; browsers are moving toward Merkle Tree Certificates instead. ML-DSA is for private PKI today |

Kryptkeeper's discovery records which TLS endpoints negotiate or offer an ML-KEM group
(all three RFC 10024 hybrids and pure ML-KEM-1024) and which SSH servers offer
`mlkem768x25519-sha256`. Its crypto policy judges keys against NIST IR 8547 (the default
`nist-2030` profile) or CNSA 2.0 (`cnsa-2.0`: ML-KEM-1024, ML-DSA-87, LMS/XMSS, AES-256 and
SHA-384 or larger only).

## Deadlines to plan against

| Date | Deadline |
|------|----------|
| 2027-01-01 | New US national security system purchases must support CNSA 2.0 (CNSSP 15) |
| 2030 | CNSA 2.0 exclusive for software and firmware signing and networking equipment |
| 2030-01-02 | US federal systems must support TLS 1.3 (EO 14306, OMB M-26-15) |
| End of 2030 | US federal high-value systems use post-quantum key establishment (OMB M-26-15) |
| After 2030 | NIST deprecates every quantum-vulnerable algorithm (IR 8547) |
| End of 2031 | US federal high-value systems use post-quantum signatures (OMB M-26-15); CNSA 2.0 required across national security systems |
| 2033 | CNSA 2.0 exclusive for web browsers, servers, cloud services and operating systems |
| After 2035 | NIST disallows RSA, ECDSA, EdDSA, DH and ECDH (IR 8547) |

The PQC migration page shows the same list as a countdown.

## Algorithm migration timeline

| Period | Recommended action |
|--------|--------------------|
| Now | Inventory every certificate, key, TLS and SSH endpoint; turn on hybrid ML-KEM key exchange where your TLS and SSH software supports it (it protects today's traffic from harvest-now-decrypt-later) |
| 2027–2028 | Issue hybrid or ML-DSA certificates for new internal services; stand up an ML-DSA CA hierarchy alongside the classical one |
| 2029–2030 | Move long-lived certificates, code signing and CA hierarchies to ML-DSA (ML-DSA-87 or LMS/XMSS for CNSA 2.0) |
| 2031–2035 | Retire classical-only certificates; nothing quantum-vulnerable is allowed after 2035 |

Moving from RSA-2048 to RSA-3072 or ECDSA P-256 does not buy time: NIST IR 8547 gives every
quantum-vulnerable key size the same 2030 deprecation and 2035 cutoff.
