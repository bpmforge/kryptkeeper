# Code scanning rule reference

<!-- Generated from internal/codescan/rules by scripts/codescan/gen-rule-reference.go. Do not edit by hand. -->

Rule set version `2026.12.0`, 81 rules. The scanner prints this version in every report. How to run the scanner and what the findings mean is in [CODE_SCANNING.md](CODE_SCANNING.md).

A rule id (`KK0101`) names one rule and is what a baseline entry and a suppression comment can refer to. A finding code (`code.broken_hash`) groups related rules and is what a severity override, a suppression comment and the hub's findings list use. Severity is the default; a rule can raise or lower it for a particular hit, and `rules.severity` in `.kryptkeeper-scan.yaml` overrides it for a code. A rule with a condition fires only when the crypto policy profile refuses the algorithm it found: `below_floor` for an algorithm or size under the profile's minimum, `quantum_vulnerable` for an algorithm a quantum computer breaks.

## Any language

| Id | Code | Severity | Confidence | Title | Condition | References |
|---|---|---|---|---|---|---|
| KK0000 | `code.suppression_without_reason` | medium | high | Suppression without a reason | - | - |
| KK0301 | `code.private_key_committed` | high | high | Private key committed to the repository | - | - |
| KK0302 | `code.private_key_committed` | medium | high | Key container committed to the repository | - | - |
| KK0303 | `code.key_below_policy` | high | high | Key below the policy floor | `below_floor` | - |
| KK0304 | `code.broken_hash` | high | high | Certificate signed with a broken hash | - | - |
| KK0305 | `code.quantum_vulnerable` | info | high | Quantum-vulnerable key | `quantum_vulnerable` | - |
| KK0401 | `code.dependency_deprecated` | medium | high | Deprecated or unmaintained cryptographic library | - | - |
| KK0402 | `code.dependency_no_pqc_path` | info | medium | Cryptographic library with no post-quantum path | - | - |
| KK0501 | `code.homemade_crypto` | medium | high | Home-made cryptography constants | - | FIPS 197; FIPS 180-4; RFC 1321; CWE-327 |
| KK0502 | `code.homemade_crypto` | medium | medium | Textbook RSA arithmetic | - | RFC 8017; CWE-780 |
| KK0503 | `code.wrapper_bypass` | medium | high | Crypto primitive called outside the approved wrapper | - | NIST SP 800-131A Rev. 2 |

### KK0000 Suppression without a reason

A kryptkeeper:ignore comment has no reason, so it suppresses nothing.

**Guidance (default):** Add reason="why this use is acceptable" to the comment, for example kryptkeeper:ignore code.broken_hash reason="cache key, not security".

### KK0301 Private key committed to the repository

A private key is stored in the repository, so it is compromised and must be rotated.

**Guidance (default):** Remove the key from the repository and its history, rotate it (a committed key is compromised), and load keys from a secret store or KMS at run time. For tests, generate keys in the test instead of committing them.

### KK0302 Key container committed to the repository

A PKCS#12, JKS or JCEKS key container is committed; its contents are not inspected.

**Guidance (default):** Remove the container from the repository and its history, rotate every key it holds, and keep keystores in a secret store or KMS. For tests, generate the keystore in the test.

### KK0303 Key below the policy floor

A committed private key or certificate key is weaker than the selected profile allows.

**Guidance (default):** Replace the key with one that meets the profile floor (for example RSA 3072 or ECDSA P-256 and up), and rotate anything it protected.

### KK0304 Certificate signed with a broken hash

A certificate is signed with MD5 or SHA-1, which no longer protect against forgery.

**Guidance (default):** Reissue the certificate with a SHA-256 or stronger signature.

### KK0305 Quantum-vulnerable key

An RSA, elliptic-curve or DSA key or certificate key would be broken by a quantum computer.

**Guidance (default):** Record the key in the migration plan and move to a post-quantum or hybrid scheme when the protected data must outlive classical algorithms.

### KK0401 Deprecated or unmaintained cryptographic library

A dependency is a cryptographic library the catalogue lists as deprecated or unmaintained, so security fixes are not expected.

**Guidance (default):** Move to the maintained library named as the replacement in the library catalogue (internal/codescan/catalogue/libraries.yaml), then re-run the scan.

### KK0402 Cryptographic library with no post-quantum path

The code calls the signatures or key exchange of a dependency for which the catalogue lists no post-quantum path.

**Guidance (default):** Plan a migration to a library with an ML-KEM or ML-DSA path before the post-quantum deadline of your profile; the catalogue source link shows the library's current status.

### KK0501 Home-made cryptography constants

A table of AES, SHA-1, SHA-256 or MD5 constants is defined in application code instead of using a reviewed library.

**Guidance (default):** Replace the hand-written implementation with the platform or catalogue library for the algorithm, called through the approved wrapper if the repository has one. Home-made primitives are unreviewed and are usually slower and leakier than the maintained ones.

### KK0502 Textbook RSA arithmetic

RSA is computed with raw modular exponentiation, which has no padding and is not safe to use.

**Guidance (default):** Use RSA-OAEP for encryption and RSA-PSS for signatures from a maintained library, or move to an approved post-quantum scheme per NIST IR 8547. Raw m^e mod n is deterministic and malleable.

### KK0503 Crypto primitive called outside the approved wrapper

A crypto primitive is called directly although the repository names an approved wrapper for this language.

**Guidance (default):** Call the approved wrapper instead of the primitive, so key handling, algorithm choice and algorithm agility stay in one reviewed place. Raised only when .kryptkeeper-scan.yaml configures a wrapper for the file's language.

## C#

| Id | Code | Severity | Confidence | Title | Condition | References |
|---|---|---|---|---|---|---|
| KK0651 | `code.broken_hash` | medium | high | MD5 or SHA-1 digest | - | NIST SP 800-131A Rev. 2; CWE-328 |
| KK0652 | `code.broken_cipher` | high | high | Broken block or stream cipher | - | NIST SP 800-131A Rev. 2; CWE-327 |
| KK0653 | `code.insecure_mode` | high | high | ECB mode block encryption | - | NIST SP 800-131A Rev. 2; CWE-327 |
| KK0654 | `code.insecure_mode` | medium | medium | CBC mode without authentication | - | NIST SP 800-131A Rev. 2; CWE-327 |
| KK0655 | `code.static_iv` | high | high | Constant IV or nonce | - | NIST SP 800-57 Part 1 Rev. 5; CWE-329 |
| KK0656 | `code.hardcoded_key` | high | high | Hard-coded key | - | CWE-321; NIST SP 800-57 Part 1 Rev. 5 |
| KK0657 | `code.key_below_policy` | high | high | Key size below the policy floor | `below_floor` | NIST SP 800-131A Rev. 2; NIST SP 800-57 Part 1 Rev. 5; CWE-326 |
| KK0658 | `code.quantum_vulnerable` | info | high | Quantum-vulnerable public-key algorithm | `quantum_vulnerable` | NIST IR 8547; FIPS 203; FIPS 204 |
| KK0659 | `code.tls_verify_disabled` | high | high | TLS certificate verification disabled | - | CWE-295; NIST SP 800-52 Rev. 2 |
| KK0660 | `code.tls_verify_disabled` | high | medium | Certificate validation callback accepts every certificate | - | CWE-295; NIST SP 800-52 Rev. 2 |
| KK0661 | `code.tls_verify_disabled` | medium | medium | Process-wide certificate validation callback | - | CWE-295; NIST SP 800-52 Rev. 2 |
| KK0662 | `code.tls_old_version` | medium | high | Deprecated SSL or TLS protocol | - | NIST SP 800-52 Rev. 2; CWE-326 |
| KK0663 | `code.insecure_random` | high | medium | Non-cryptographic random for secret material | - | CWE-338; NIST SP 800-57 Part 1 Rev. 5 |
| KK0664 | `code.weak_kdf` | medium | high | Password hash work factor too low | - | NIST SP 800-132; CWE-916 |

### KK0651 MD5 or SHA-1 digest

MD5 or SHA-1 is used as a digest or signature hash, and both are broken for collision resistance.

**Guidance (csharp):** Use SHA256.Create() or SHA256.HashData (or SHA3_256 where the platform supports it), and HashAlgorithmName.SHA256 for signatures. MD5 and SHA-1 are acceptable only for non-security checksums, and then the call should carry a kryptkeeper:ignore with a reason.

### KK0652 Broken block or stream cipher

DES, 3DES or RC2 is in use and none of them is approved.

**Guidance (csharp):** Use AesGcm (new AesGcm(key, tagSizeInBytes: 16)) with a fresh 12-byte nonce per message, or ChaCha20Poly1305. Re-encrypt stored data under the new cipher rather than switching the code alone.

### KK0653 ECB mode block encryption

A block cipher is used in ECB mode, which leaks plaintext structure.

**Guidance (csharp):** Use AesGcm with a fresh nonce per message. If a Aes instance is required, set CipherMode.CBC only together with an HMAC over the IV and ciphertext, and prefer an authenticated mode.

### KK0654 CBC mode without authentication

CBC encrypts without authenticating the ciphertext, so tampering goes unnoticed and padding oracles are possible.

**Guidance (csharp):** Use AesGcm, which authenticates. If CBC is required for compatibility, apply HMACSHA256 over the IV and ciphertext (encrypt-then-MAC) and verify it first.

### KK0655 Constant IV or nonce

The IV or nonce is a compile-time constant, so it repeats across messages.

**Guidance (csharp):** Generate a fresh IV or nonce per message with RandomNumberGenerator.GetBytes and store it with the ciphertext (Aes.GenerateIV does this for you). For AesGcm a repeated nonce under one key breaks confidentiality and authenticity.

### KK0656 Hard-coded key

A cryptographic key is a compile-time constant in the source.

**Guidance (csharp):** Load the key from a secret manager, Azure Key Vault, KMS or HSM at run time, or let Aes.GenerateKey create it. A key in source is in every clone and every build, so rotate it once it is found.

### KK0657 Key size below the policy floor

A public-key pair is generated with a size under the policy's minimum strength.

**Guidance (csharp):** Generate at least 3072-bit RSA keys (RSA.Create(3072)), and prefer ECDsa.Create(ECCurve.NamedCurves.nistP256) now. Plan the move to ML-DSA signatures per NIST IR 8547: .NET 10 adds System.Security.Cryptography.MLDsa (MLDsa.GenerateKey), so check MLDsa.IsSupported on your platform.

### KK0658 Quantum-vulnerable public-key algorithm

RSA, elliptic-curve, DSA or DH cryptography is used and a quantum computer breaks it.

**Guidance (csharp):** Inventory it and plan the move (NIST IR 8547). .NET 10 adds System.Security.Cryptography.MLKem (MLKem.GenerateKey, Encapsulate, Decapsulate) and MLDsa (MLDsa.GenerateKey, SignData, VerifyData); check their IsSupported property on your platform, since support comes from the system cryptographic library. Until then prefer ECDsa and ECDiffieHellman over RSA for new keys.

### KK0659 TLS certificate verification disabled

HttpClientHandler.DangerousAcceptAnyServerCertificateValidator accepts every server certificate.

**Guidance (csharp):** Remove the validator. Trust a private CA by adding it to the machine store or by checking the chain against a pinned X509Chain with a custom root, and keep SslPolicyErrors.None as the only accepted result.

### KK0660 Certificate validation callback accepts every certificate

A certificate validation callback with four parameters only returns true, so any certificate is accepted.

**Guidance (csharp):** Remove the callback, or check SslPolicyErrors and the chain: return errors == SslPolicyErrors.None, or validate the chain against a pinned CA.

### KK0661 Process-wide certificate validation callback

ServicePointManager.ServerCertificateValidationCallback replaces certificate validation for every connection in the process.

**Guidance (csharp):** Scope the check to one client: HttpClientHandler.ServerCertificateCustomValidationCallback or SslClientAuthenticationOptions.RemoteCertificateValidationCallback, and have it return false unless the chain and host name are valid.

### KK0662 Deprecated SSL or TLS protocol

SSL 2.0, SSL 3.0, TLS 1.0 or TLS 1.1 is selected, and all four are deprecated.

**Guidance (csharp):** Use SslProtocols.Tls12 | SslProtocols.Tls13, or SslProtocols.None to let the operating system choose. Remove ServicePointManager.SecurityProtocol assignments that name an older version.

### KK0663 Non-cryptographic random for secret material

System.Random fills a key, IV, nonce, salt, token or secret, and its output is predictable.

**Guidance (csharp):** Use RandomNumberGenerator.GetBytes or RandomNumberGenerator.GetInt32 for all secret material. System.Random is for simulation and tests only.

### KK0664 Password hash work factor too low

PBKDF2 runs fewer iterations than the current minimum for password hashing.

**Guidance (csharp):** Use at least 600000 iterations of PBKDF2-HMAC-SHA-256 (Rfc2898DeriveBytes.Pbkdf2 with HashAlgorithmName.SHA256), or move to Argon2id. ASP.NET Core Identity's PasswordHasher already uses a current count.

## Go

| Id | Code | Severity | Confidence | Title | Condition | References |
|---|---|---|---|---|---|---|
| KK0101 | `code.broken_hash` | medium | high | MD5 in use | - | NIST SP 800-131A Rev. 2; CWE-328 |
| KK0102 | `code.broken_hash` | medium | high | SHA-1 in use | - | NIST SP 800-131A Rev. 2; CWE-328 |
| KK0103 | `code.broken_hash` | high | high | Broken hash used for a MAC or signature | - | NIST SP 800-131A Rev. 2; CWE-328 |
| KK0104 | `code.broken_cipher` | high | high | Broken block or stream cipher | - | NIST SP 800-131A Rev. 2; CWE-327 |
| KK0105 | `code.insecure_mode` | high | medium | ECB mode block encryption | - | NIST SP 800-131A Rev. 2; CWE-327 |
| KK0106 | `code.insecure_mode` | medium | medium | CBC mode without a MAC | - | NIST SP 800-131A Rev. 2; CWE-327 |
| KK0107 | `code.static_iv` | high | high | Constant IV or nonce | - | NIST SP 800-57 Part 1 Rev. 5; CWE-329 |
| KK0108 | `code.key_below_policy` | high | high | RSA key below the policy floor | `below_floor` | NIST SP 800-131A Rev. 2; NIST SP 800-57 Part 1 Rev. 5; CWE-326 |
| KK0109 | `code.key_below_policy` | high | high | Curve or group below the policy floor | `below_floor` | NIST SP 800-131A Rev. 2; CWE-326 |
| KK0110 | `code.tls_verify_disabled` | high | high | TLS certificate verification disabled | - | CWE-295; NIST SP 800-52 Rev. 2 |
| KK0111 | `code.tls_old_version` | medium | high | Deprecated TLS minimum version | - | NIST SP 800-52 Rev. 2; CWE-326 |
| KK0112 | `code.insecure_random` | high | medium | Non-cryptographic random for secret material | - | CWE-338; NIST SP 800-57 Part 1 Rev. 5 |
| KK0113 | `code.weak_kdf` | medium | high | PBKDF2 with too few iterations | - | NIST SP 800-132; CWE-916 |
| KK0114 | `code.weak_kdf` | medium | high | bcrypt cost too low | - | CWE-916 |
| KK0115 | `code.weak_kdf` | medium | high | scrypt cost too low | - | CWE-916 |
| KK0116 | `code.hardcoded_key` | high | high | Hard-coded key | - | CWE-321; NIST SP 800-57 Part 1 Rev. 5 |
| KK0117 | `code.quantum_vulnerable` | info | high | Quantum-vulnerable public-key algorithm | `quantum_vulnerable` | NIST IR 8547; FIPS 203; FIPS 204 |

### KK0101 MD5 in use

MD5 is broken for collision resistance and is not approved for security use.

**Guidance (go):** Use crypto/sha256 or crypto/sha3 (SHA-256 or stronger). MD5 is acceptable only for non-security checksums, and then the call should carry a kryptkeeper:ignore with a reason.

### KK0102 SHA-1 in use

SHA-1 is broken for collision resistance and is disallowed for signatures.

**Guidance (go):** Use crypto/sha256, crypto/sha512 or crypto/sha3. SHA-1 remains acceptable only for non-security uses such as legacy protocol identifiers, with a kryptkeeper:ignore and a reason.

### KK0103 Broken hash used for a MAC or signature

A broken hash is used inside an HMAC or as a certificate signature algorithm.

**Guidance (go):** Use sha256.New (or sha512.New) with hmac.New, and x509.SHA256WithRSA, x509.ECDSAWithSHA256 or x509.PureEd25519 for signatures. Plan ML-DSA signatures per NIST IR 8547.

### KK0104 Broken block or stream cipher

DES, 3DES, RC4 or Blowfish is in use and none of them is approved.

**Guidance (go):** Use AES-256-GCM (crypto/aes with cipher.NewGCM) or chacha20poly1305. Re-encrypt stored data under the new cipher rather than switching the code alone.

### KK0105 ECB mode block encryption

A block cipher is applied block by block in a loop, which is ECB mode and leaks plaintext structure.

**Guidance (go):** Use an AEAD: cipher.NewGCM(block) with a fresh random nonce per message, or chacha20poly1305. Never call Encrypt on a bare block in a loop.

### KK0106 CBC mode without a MAC

CBC encryption is used in a function that never authenticates the ciphertext with HMAC.

**Guidance (go):** Use cipher.NewGCM (AES-GCM) or chacha20poly1305, which authenticate. If CBC is required for compatibility, apply HMAC-SHA-256 over the IV and ciphertext (encrypt-then-MAC) and verify it first.

### KK0107 Constant IV or nonce

The IV or nonce is a compile-time constant, so it repeats across messages.

**Guidance (go):** Generate a fresh IV or nonce per message with crypto/rand.Read and store it with the ciphertext. For AES-GCM a repeated nonce under one key breaks confidentiality and authenticity.

### KK0108 RSA key below the policy floor

An RSA key is generated with a size under the policy's minimum strength.

**Guidance (go):** Generate at least 3072-bit RSA keys with rsa.GenerateKey, and prefer ECDSA P-256 or Ed25519 now. Plan the move to ML-DSA (FIPS 204) for signatures per NIST IR 8547.

### KK0109 Curve or group below the policy floor

A curve or DSA group is used that the policy rates below its minimum strength.

**Guidance (go):** Use elliptic.P256 or P384 (or Ed25519) in place of P-224, and move off crypto/dsa entirely (it is deprecated and 1024-bit groups are disallowed). Plan ML-DSA signatures per NIST IR 8547.

### KK0110 TLS certificate verification disabled

A tls.Config turns off certificate and host name verification.

SARIF fix suggestion: `remove_verify_bypass`.

**Guidance (go):** Remove InsecureSkipVerify. Trust a private CA by loading it into Config.RootCAs (x509.NewCertPool, AppendCertsFromPEM), or set ServerName when connecting by address.

### KK0111 Deprecated TLS minimum version

A tls.Config permits SSL 3.0, TLS 1.0 or TLS 1.1.

SARIF fix suggestion: `tls_min_version`.

**Guidance (go):** Set MinVersion to tls.VersionTLS12, or tls.VersionTLS13 where peers allow. For key exchange also offer the hybrid tls.X25519MLKEM768 curve (Go 1.24 and later) in CurvePreferences.

### KK0112 Non-cryptographic random for secret material

math/rand fills a key, IV, nonce, salt, token or secret, and its output is predictable.

**Guidance (go):** Use crypto/rand.Read (or rand.Text for tokens) for all secret material. math/rand and math/rand/v2 are for simulation and tests only.

### KK0113 PBKDF2 with too few iterations

PBKDF2 runs fewer iterations than the current minimum for password hashing.

SARIF fix suggestion: `kdf_iterations`.

**Guidance (go):** Use at least 600000 iterations of PBKDF2-HMAC-SHA-256 (OWASP), or prefer crypto/pbkdf2 with SHA-256 and a higher count, or argon2id.

### KK0114 bcrypt cost too low

bcrypt is used with a work factor under 10.

**Guidance (go):** Use a bcrypt cost of at least 12 where latency allows (bcrypt.DefaultCost is 10), or move new passwords to argon2id.

### KK0115 scrypt cost too low

scrypt is used with a CPU and memory cost parameter N under 131072.

**Guidance (go):** Use N of at least 131072 (2^17) with r=8 and p=1 for interactive logins, or move to argon2id.

### KK0116 Hard-coded key

A cryptographic key is a compile-time constant in the source.

**Guidance (go):** Load the key from a secret manager, KMS or HSM at run time, or derive it from a secret with HKDF. A key in source is in every clone and every build, so rotate it once it is found.

### KK0117 Quantum-vulnerable public-key algorithm

RSA, elliptic-curve or Edwards-curve cryptography is used and a quantum computer breaks it.

**Guidance (go):** Inventory it and plan the move (NIST IR 8547). For key exchange use crypto/mlkem, or the hybrid tls.X25519MLKEM768 curve in tls.Config.CurvePreferences. For signatures plan ML-DSA (FIPS 204) once library support lands.

## Java

| Id | Code | Severity | Confidence | Title | Condition | References |
|---|---|---|---|---|---|---|
| KK0201 | `code.broken_hash` | medium | high | MD5 or SHA-1 digest | - | NIST SP 800-131A Rev. 2; CWE-328 |
| KK0202 | `code.broken_cipher` | high | high | Broken block or stream cipher | - | NIST SP 800-131A Rev. 2; CWE-327 |
| KK0203 | `code.insecure_mode` | high | high | ECB mode block encryption | - | NIST SP 800-131A Rev. 2; CWE-327 |
| KK0204 | `code.insecure_mode` | medium | medium | CBC mode without authentication | - | NIST SP 800-131A Rev. 2; CWE-327 |
| KK0205 | `code.static_iv` | high | high | Constant IV or nonce | - | NIST SP 800-57 Part 1 Rev. 5; CWE-329 |
| KK0206 | `code.hardcoded_key` | high | high | Hard-coded key | - | CWE-321; NIST SP 800-57 Part 1 Rev. 5 |
| KK0207 | `code.key_below_policy` | high | high | Key below the policy floor | `below_floor` | NIST SP 800-131A Rev. 2; NIST SP 800-57 Part 1 Rev. 5; CWE-326 |
| KK0208 | `code.quantum_vulnerable` | info | high | Quantum-vulnerable public-key algorithm | `quantum_vulnerable` | NIST IR 8547; FIPS 203; FIPS 204 |
| KK0209 | `code.tls_old_version` | medium | high | Deprecated SSL or TLS protocol | - | NIST SP 800-52 Rev. 2; CWE-326 |
| KK0210 | `code.tls_verify_disabled` | high | medium | TLS certificate or host name verification disabled | - | CWE-295; NIST SP 800-52 Rev. 2 |
| KK0211 | `code.insecure_random` | high | medium | Non-cryptographic random for secret material | - | CWE-338; NIST SP 800-57 Part 1 Rev. 5 |
| KK0212 | `code.weak_kdf` | medium | high | Password hash work factor too low | - | NIST SP 800-132; CWE-916 |
| KK0213 | `code.broken_hash` | high | high | Broken hash used for a signature or MAC | - | NIST SP 800-131A Rev. 2; CWE-328 |

### KK0201 MD5 or SHA-1 digest

MD5 or SHA-1 is used as a digest, and both are broken for collision resistance.

**Guidance (java):** Use MessageDigest.getInstance("SHA-256") or SHA3-256. MD5 and SHA-1 are acceptable only for non-security checksums, and then the call should carry a kryptkeeper:ignore with a reason.

### KK0202 Broken block or stream cipher

DES, 3DES, RC2, RC4 or Blowfish is in use and none of them is approved.

**Guidance (java):** Use Cipher.getInstance("AES/GCM/NoPadding") with a fresh 96-bit IV per message, or ChaCha20-Poly1305. Re-encrypt stored data under the new cipher rather than switching the code alone.

### KK0203 ECB mode block encryption

A block cipher is requested in ECB mode, or with no mode (which the JCA defaults to ECB), and ECB leaks plaintext structure.

**Guidance (java):** Use Cipher.getInstance("AES/GCM/NoPadding"). A transformation of just "AES" means AES/ECB/PKCS5Padding in the default providers, so always name the mode. RSA/ECB/OAEPPadding is not block-cipher ECB and is not flagged.

### KK0204 CBC mode without authentication

AES-CBC encrypts without authenticating the ciphertext, so tampering goes unnoticed and padding oracles are possible.

**Guidance (java):** Use Cipher.getInstance("AES/GCM/NoPadding"), which authenticates. If CBC is required for compatibility, apply HMAC-SHA-256 over the IV and ciphertext (encrypt-then-MAC) and verify it before decrypting.

### KK0205 Constant IV or nonce

The IV or nonce is a compile-time constant, so it repeats across messages.

**Guidance (java):** Generate a fresh IV per message with SecureRandom.nextBytes and store it with the ciphertext. For AES-GCM a repeated nonce under one key breaks confidentiality and authenticity.

### KK0206 Hard-coded key

A cryptographic key is a compile-time constant in the source.

**Guidance (java):** Load the key from a KMS, HSM or KeyStore at run time, or derive it from a secret with HKDF. A key in source is in every clone and every build, so rotate it once it is found.

### KK0207 Key below the policy floor

A public-key pair is generated with a size under the policy's minimum strength.

**Guidance (java):** Generate at least 3072-bit RSA keys, and prefer EC P-256 or Ed25519 now. Plan the move to KeyPairGenerator.getInstance("ML-DSA") (JDK 24 and later) for signatures per NIST IR 8547.

### KK0208 Quantum-vulnerable public-key algorithm

RSA, elliptic-curve, DSA, DH or Edwards-curve cryptography is used and a quantum computer breaks it.

**Guidance (java):** Inventory it and plan the move (NIST IR 8547). For key exchange use KEM.getInstance("ML-KEM") (JDK 24 and later); for signatures use KeyPairGenerator.getInstance("ML-DSA") and Signature.getInstance("ML-DSA"). Bouncy Castle 1.79 and later also ships both.

### KK0209 Deprecated SSL or TLS protocol

An SSLContext is created for SSL 3.0, TLS 1.0 or TLS 1.1, which are deprecated.

**Guidance (java):** Use SSLContext.getInstance("TLSv1.3") (or "TLSv1.2" where peers need it). For key exchange also offer a hybrid post-quantum group where the JDK supports it (X25519MLKEM768, JDK 24 and later).

### KK0210 TLS certificate or host name verification disabled

A trust manager that checks nothing, or a host name verifier that accepts every name, turns off TLS verification.

**Guidance (java):** Remove the custom trust manager or verifier. Trust a private CA by loading it into a KeyStore and initialising the TrustManagerFactory with it, and keep the default HostnameVerifier.

### KK0211 Non-cryptographic random for secret material

java.util.Random or Math.random fills a key, IV, nonce, salt, token or secret, and its output is predictable.

**Guidance (java):** Use java.security.SecureRandom for all secret material. java.util.Random and Math.random are for simulation and tests only.

### KK0212 Password hash work factor too low

A password-based key derivation or bcrypt runs fewer iterations than the current minimum.

**Guidance (java):** Use at least 600000 iterations of PBKDF2-HMAC-SHA-256 (OWASP) via SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256"), a bcrypt cost of at least 12, or move to argon2id.

### KK0213 Broken hash used for a signature or MAC

A signature or MAC algorithm is built on MD5, MD2 or SHA-1, which are broken for collision resistance.

**Guidance (java):** Use Signature.getInstance("SHA256withRSA"), "SHA256withECDSA" or "Ed25519", and Mac.getInstance("HmacSHA256"). Plan "ML-DSA" signatures (JDK 24 and later) per NIST IR 8547.

## JavaScript and TypeScript

| Id | Code | Severity | Confidence | Title | Condition | References |
|---|---|---|---|---|---|---|
| KK0601 | `code.broken_hash` | medium | high | MD5 or SHA-1 digest | - | NIST SP 800-131A Rev. 2; CWE-328 |
| KK0602 | `code.broken_cipher` | high | high | Broken block or stream cipher | - | NIST SP 800-131A Rev. 2; CWE-327 |
| KK0603 | `code.insecure_mode` | high | high | ECB mode block encryption | - | NIST SP 800-131A Rev. 2; CWE-327 |
| KK0604 | `code.insecure_mode` | medium | medium | CBC mode without authentication | - | NIST SP 800-131A Rev. 2; CWE-327 |
| KK0605 | `code.static_iv` | high | high | Constant IV or nonce | - | NIST SP 800-57 Part 1 Rev. 5; CWE-329 |
| KK0606 | `code.hardcoded_key` | high | high | Hard-coded key or secret | - | CWE-321; NIST SP 800-57 Part 1 Rev. 5 |
| KK0607 | `code.insecure_mode` | high | high | crypto.createCipher without an IV | - | CWE-327; CWE-329 |
| KK0608 | `code.key_below_policy` | high | high | Key size below the policy floor | `below_floor` | NIST SP 800-131A Rev. 2; NIST SP 800-57 Part 1 Rev. 5; CWE-326 |
| KK0609 | `code.quantum_vulnerable` | info | high | Quantum-vulnerable public-key algorithm | `quantum_vulnerable` | NIST IR 8547; FIPS 203; FIPS 204 |
| KK0610 | `code.tls_verify_disabled` | high | high | TLS certificate verification disabled | - | CWE-295; NIST SP 800-52 Rev. 2 |
| KK0611 | `code.tls_old_version` | medium | high | Deprecated SSL or TLS protocol | - | NIST SP 800-52 Rev. 2; CWE-326 |
| KK0612 | `code.insecure_random` | high | medium | Non-cryptographic random for secret material | - | CWE-338; NIST SP 800-57 Part 1 Rev. 5 |
| KK0613 | `code.weak_kdf` | medium | high | Password hash work factor too low | - | NIST SP 800-132; CWE-916 |

### KK0601 MD5 or SHA-1 digest

MD5 or SHA-1 is used as a digest, and both are broken for collision resistance.

**Guidance (javascript):** Use crypto.createHash('sha256') or 'sha3-256' (WebCrypto: subtle.digest('SHA-256')). MD5 and SHA-1 are acceptable only for non-security checksums, and then the call should carry a kryptkeeper:ignore with a reason.

**Guidance (typescript):** Use crypto.createHash('sha256') or 'sha3-256' (WebCrypto: subtle.digest('SHA-256')). MD5 and SHA-1 are acceptable only for non-security checksums, and then the call should carry a kryptkeeper:ignore with a reason.

### KK0602 Broken block or stream cipher

DES, 3DES, RC2, RC4 or Blowfish is in use and none of them is approved.

**Guidance (javascript):** Use crypto.createCipheriv('aes-256-gcm', key, iv) with a fresh 96-bit IV per message and check the auth tag, or 'chacha20-poly1305'. Re-encrypt stored data under the new cipher rather than switching the code alone.

**Guidance (typescript):** Use crypto.createCipheriv('aes-256-gcm', key, iv) with a fresh 96-bit IV per message and check the auth tag, or 'chacha20-poly1305'. Re-encrypt stored data under the new cipher rather than switching the code alone.

### KK0603 ECB mode block encryption

A block cipher is used in ECB mode, which leaks plaintext structure.

**Guidance (javascript):** Use crypto.createCipheriv('aes-256-gcm', key, iv) with a fresh IV per message. ECB has no IV, so every equal plaintext block gives an equal ciphertext block.

**Guidance (typescript):** Use crypto.createCipheriv('aes-256-gcm', key, iv) with a fresh IV per message. ECB has no IV, so every equal plaintext block gives an equal ciphertext block.

### KK0604 CBC mode without authentication

CBC encrypts without authenticating the ciphertext, so tampering goes unnoticed and padding oracles are possible.

**Guidance (javascript):** Use crypto.createCipheriv('aes-256-gcm', key, iv) and verify the auth tag, which authenticates. If CBC is required for compatibility, apply HMAC-SHA-256 over the IV and ciphertext (encrypt-then-MAC) and verify it first.

**Guidance (typescript):** Use crypto.createCipheriv('aes-256-gcm', key, iv) and verify the auth tag, which authenticates. If CBC is required for compatibility, apply HMAC-SHA-256 over the IV and ciphertext (encrypt-then-MAC) and verify it first.

### KK0605 Constant IV or nonce

The IV or nonce is a compile-time constant, so it repeats across messages.

**Guidance (javascript):** Generate a fresh IV per message with crypto.randomBytes(12) for GCM (16 for CBC) and store it with the ciphertext. For AES-GCM a repeated IV under one key breaks confidentiality and authenticity.

**Guidance (typescript):** Generate a fresh IV per message with crypto.randomBytes(12) for GCM (16 for CBC) and store it with the ciphertext. For AES-GCM a repeated IV under one key breaks confidentiality and authenticity.

### KK0606 Hard-coded key or secret

A cryptographic key or signing secret is a compile-time constant in the source.

**Guidance (javascript):** Load the key from a secret manager, KMS or HSM at run time, or derive it from a secret with crypto.hkdfSync. A key in source is in every clone and every build, so rotate it once it is found.

**Guidance (typescript):** Load the key from a secret manager, KMS or HSM at run time, or derive it from a secret with crypto.hkdfSync. A key in source is in every clone and every build, so rotate it once it is found.

### KK0607 crypto.createCipher without an IV

createCipher and createDecipher derive the key and IV from a password with one unsalted MD5 pass, so equal inputs give equal ciphertext.

**Guidance (javascript):** Use crypto.createCipheriv with a random IV and a key made by crypto.scryptSync (or a KMS data key), and prefer an authenticated mode such as 'aes-256-gcm'.

**Guidance (typescript):** Use crypto.createCipheriv with a random IV and a key made by crypto.scryptSync (or a KMS data key), and prefer an authenticated mode such as 'aes-256-gcm'.

### KK0608 Key size below the policy floor

A public-key pair is generated with a size under the policy's minimum strength.

**Guidance (javascript):** Generate at least 3072-bit RSA keys (modulusLength: 3072), and prefer 'ec' with namedCurve 'P-256' or 'ed25519' now. Plan the move to ML-DSA signatures per NIST IR 8547: the Node.js crypto docs list the ml-dsa-44, ml-dsa-65 and ml-dsa-87 key types, so check the Asymmetric key types table for the Node version you run.

**Guidance (typescript):** Generate at least 3072-bit RSA keys (modulusLength: 3072), and prefer 'ec' with namedCurve 'P-256' or 'ed25519' now. Plan the move to ML-DSA signatures per NIST IR 8547: the Node.js crypto docs list the ml-dsa-44, ml-dsa-65 and ml-dsa-87 key types, so check the Asymmetric key types table for the Node version you run.

### KK0609 Quantum-vulnerable public-key algorithm

RSA, elliptic-curve, DSA, DH or Edwards-curve cryptography is used and a quantum computer breaks it.

**Guidance (javascript):** Inventory it and plan the move (NIST IR 8547). The Node.js crypto docs list the key types ml- kem-512, ml-kem-768 and ml-kem-1024 (with crypto.encapsulate and crypto.decapsulate) and ml-dsa-44, ml-dsa-65 and ml-dsa-87 for generateKeyPair; check the Asymmetric key types table for the Node version you run before relying on them. Until then prefer X25519 and Ed25519 over RSA for new keys.

**Guidance (typescript):** Inventory it and plan the move (NIST IR 8547). The Node.js crypto docs list the key types ml- kem-512, ml-kem-768 and ml-kem-1024 (with crypto.encapsulate and crypto.decapsulate) and ml-dsa-44, ml-dsa-65 and ml-dsa-87 for generateKeyPair; check the Asymmetric key types table for the Node version you run before relying on them. Until then prefer X25519 and Ed25519 over RSA for new keys.

### KK0610 TLS certificate verification disabled

TLS certificate verification is turned off, so any certificate is accepted.

**Guidance (javascript):** Remove rejectUnauthorized: false, strictSSL: false and NODE_TLS_REJECT_UNAUTHORIZED=0. Trust a private CA by passing ca: fs.readFileSync('ca.pem') to https.Agent or tls.connect, or set NODE_EXTRA_CA_CERTS.

**Guidance (typescript):** Remove rejectUnauthorized: false, strictSSL: false and NODE_TLS_REJECT_UNAUTHORIZED=0. Trust a private CA by passing ca: fs.readFileSync('ca.pem') to https.Agent or tls.connect, or set NODE_EXTRA_CA_CERTS.

### KK0611 Deprecated SSL or TLS protocol

SSL 3.0, TLS 1.0 or TLS 1.1 is selected, and all three are deprecated.

**Guidance (javascript):** Set minVersion: 'TLSv1.2' (or 'TLSv1.3') and drop secureProtocol, which selects one fixed version. Node.js negotiates TLS 1.2 and 1.3 by default.

**Guidance (typescript):** Set minVersion: 'TLSv1.2' (or 'TLSv1.3') and drop secureProtocol, which selects one fixed version. Node.js negotiates TLS 1.2 and 1.3 by default.

### KK0612 Non-cryptographic random for secret material

Math.random fills a key, IV, nonce, salt, token or secret, and its output is predictable.

**Guidance (javascript):** Use crypto.randomBytes, crypto.randomUUID or crypto.getRandomValues (WebCrypto) for all secret material. Math.random is for animation and tests only.

**Guidance (typescript):** Use crypto.randomBytes, crypto.randomUUID or crypto.getRandomValues (WebCrypto) for all secret material. Math.random is for animation and tests only.

### KK0613 Password hash work factor too low

A password-based key derivation or bcrypt runs fewer iterations than the current minimum.

**Guidance (javascript):** Use at least 600000 iterations of PBKDF2-HMAC-SHA-256 (OWASP), a bcrypt cost of at least 12, or move to crypto.scrypt or argon2id.

**Guidance (typescript):** Use at least 600000 iterations of PBKDF2-HMAC-SHA-256 (OWASP), a bcrypt cost of at least 12, or move to crypto.scrypt or argon2id.

## Python

| Id | Code | Severity | Confidence | Title | Condition | References |
|---|---|---|---|---|---|---|
| KK0251 | `code.broken_hash` | medium | high | MD5 or SHA-1 digest | - | NIST SP 800-131A Rev. 2; CWE-328 |
| KK0252 | `code.broken_cipher` | high | high | Broken block or stream cipher | - | NIST SP 800-131A Rev. 2; CWE-327 |
| KK0253 | `code.insecure_mode` | high | high | ECB mode block encryption | - | NIST SP 800-131A Rev. 2; CWE-327 |
| KK0254 | `code.insecure_mode` | medium | medium | CBC mode without authentication | - | NIST SP 800-131A Rev. 2; CWE-327 |
| KK0255 | `code.static_iv` | high | high | Constant IV or nonce | - | NIST SP 800-57 Part 1 Rev. 5; CWE-329 |
| KK0256 | `code.hardcoded_key` | high | high | Hard-coded key | - | CWE-321; NIST SP 800-57 Part 1 Rev. 5 |
| KK0257 | `code.key_below_policy` | high | high | Key or curve below the policy floor | `below_floor` | NIST SP 800-131A Rev. 2; NIST SP 800-57 Part 1 Rev. 5; CWE-326 |
| KK0258 | `code.quantum_vulnerable` | info | high | Quantum-vulnerable public-key algorithm | `quantum_vulnerable` | NIST IR 8547; FIPS 203; FIPS 204 |
| KK0259 | `code.tls_verify_disabled` | high | high | TLS certificate verification disabled | - | CWE-295; NIST SP 800-52 Rev. 2 |
| KK0260 | `code.tls_old_version` | medium | high | Deprecated SSL or TLS protocol | - | NIST SP 800-52 Rev. 2; CWE-326 |
| KK0261 | `code.tls_old_version` | low | medium | Generic SSLv23 protocol constant | - | NIST SP 800-52 Rev. 2; CWE-326 |
| KK0262 | `code.insecure_random` | high | medium | Non-cryptographic random for secret material | - | CWE-338; NIST SP 800-57 Part 1 Rev. 5 |
| KK0263 | `code.weak_kdf` | medium | high | Password hash work factor too low | - | NIST SP 800-132; CWE-916 |

### KK0251 MD5 or SHA-1 digest

MD5 or SHA-1 is used as a digest, and both are broken for collision resistance.

**Guidance (python):** Use hashlib.sha256 or hashlib.sha3_256. MD5 and SHA-1 are acceptable only for non-security checksums: pass usedforsecurity=False (Python 3.9 and later) or add a kryptkeeper:ignore with a reason.

### KK0252 Broken block or stream cipher

DES, 3DES, RC2, RC4 or Blowfish is in use and none of them is approved.

**Guidance (python):** Use cryptography.hazmat.primitives.ciphers.aead.AESGCM (AES-256-GCM) with a fresh 96-bit nonce per message, or ChaCha20Poly1305. Re-encrypt stored data under the new cipher rather than switching the code alone.

### KK0253 ECB mode block encryption

A block cipher is used in ECB mode, which leaks plaintext structure.

**Guidance (python):** Use AESGCM from cryptography.hazmat.primitives.ciphers.aead, or AES.new(key, AES.MODE_GCM) in PyCryptodome, with a fresh nonce per message.

### KK0254 CBC mode without authentication

CBC encrypts without authenticating the ciphertext, so tampering goes unnoticed and padding oracles are possible.

**Guidance (python):** Use AESGCM from cryptography.hazmat.primitives.ciphers.aead, which authenticates. If CBC is required for compatibility, apply HMAC-SHA-256 over the IV and ciphertext (encrypt-then-MAC) and verify it first.

### KK0255 Constant IV or nonce

The IV or nonce is a compile-time constant, so it repeats across messages.

**Guidance (python):** Generate a fresh IV or nonce per message with os.urandom (or let AES.new pick one) and store it with the ciphertext. For AES-GCM a repeated nonce under one key breaks confidentiality and authenticity.

### KK0256 Hard-coded key

A cryptographic key is a compile-time constant in the source.

**Guidance (python):** Load the key from a secret manager, KMS or HSM at run time, or derive it from a secret with HKDF. A key in source is in every clone and every build, so rotate it once it is found.

### KK0257 Key or curve below the policy floor

A public-key pair is generated with a size or curve under the policy's minimum strength.

**Guidance (python):** Generate at least 3072-bit RSA keys, and prefer ec.SECP256R1 or Ed25519 now. Plan the move to ML-DSA (FIPS 204) for signatures per NIST IR 8547; the cryptography package has no ML-DSA yet, so use liboqs-python only where approved.

### KK0258 Quantum-vulnerable public-key algorithm

RSA, elliptic-curve, DSA, DH or Edwards-curve cryptography is used and a quantum computer breaks it.

**Guidance (python):** Inventory it and plan the move (NIST IR 8547). The cryptography package has no ML-KEM or ML-DSA yet: track its release notes, and use liboqs-python only where approved. Until then prefer X25519 and Ed25519 over RSA for new keys.

### KK0259 TLS certificate verification disabled

TLS certificate or host name verification is turned off.

**Guidance (python):** Remove verify=False, ssl.CERT_NONE and check_hostname = False. Trust a private CA by passing verify="/path/ca.pem" or ssl.create_default_context(cafile=...), and keep ssl.PROTOCOL_TLS_CLIENT defaults.

### KK0260 Deprecated SSL or TLS protocol

SSL 3.0, TLS 1.0 or TLS 1.1 is selected, and all three are deprecated.

**Guidance (python):** Use ssl.create_default_context() and set context.minimum_version = ssl.TLSVersion.TLSv1_2 (or TLSv1_3). Python 3.13 with OpenSSL 3.5 can also negotiate the hybrid X25519MLKEM768 group.

### KK0261 Generic SSLv23 protocol constant

ssl.PROTOCOL_SSLv23 is a deprecated alias that negotiates the highest version both sides allow, and older code paired it with SSL 3.0 and TLS 1.0.

**Guidance (python):** Use ssl.PROTOCOL_TLS_CLIENT or ssl.PROTOCOL_TLS_SERVER with ssl.create_default_context(), and set minimum_version to TLSv1_2.

### KK0262 Non-cryptographic random for secret material

The random module fills a key, IV, nonce, salt, token or secret, and its output is predictable.

**Guidance (python):** Use the secrets module (secrets.token_bytes, secrets.token_urlsafe) or os.urandom for all secret material. random is for simulation and tests only.

### KK0263 Password hash work factor too low

A password-based key derivation or bcrypt runs fewer iterations than the current minimum.

**Guidance (python):** Use at least 600000 iterations of PBKDF2-HMAC-SHA-256 (OWASP), a bcrypt cost of at least 12, or move to argon2id (argon2-cffi) or scrypt.
