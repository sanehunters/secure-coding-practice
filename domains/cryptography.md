# Cryptography

Scope: choosing and using cryptographic primitives. Covers algorithms, randomness, key management, encryption at rest, TLS, comparisons, crypto-agility and post-quantum migration. Password hashing: [authentication.md](authentication.md). Token signing: [sessions-tokens.md](sessions-tokens.md).

## TL;DR rules
- **CRYPTO-01** Never invent algorithms, modes or protocols. Use high-level, misuse-resistant APIs: libsodium/NaCl, Google Tink, the platform AEAD, KMS SDKs, the TLS stack.
- **CRYPTO-02** Symmetric encryption = **AEAD only**: AES-256-GCM (AES-128-GCM allowed) or ChaCha20-Poly1305. Use AES-GCM-SIV or XChaCha20-Poly1305 when nonces are random at high volume.
- **CRYPTO-03** **Never reuse a nonce/IV with the same key.** Use 96-bit random nonces with GCM only below about 2^32 messages per key. Otherwise use counters or a library that manages nonces.
- **CRYPTO-04** Randomness for keys, tokens, IDs and salts comes **only from the OS CSPRNG** (see the table). Never `Math.random`, `rand()`, `java.util.Random`, `random`, `math/rand`.
- **CRYPTO-05** Hashing: SHA-256/384/512, SHA-3, BLAKE2/3. **MD5 and SHA-1 are banned** for any security purpose. Use HMAC-SHA-256+ for integrity, not `hash(secret‖msg)`.
- **CRYPTO-06** Keys never live in source, images, config repos or logs. Use a **KMS/HSM or secrets manager**, envelope encryption, least-privilege key policies, rotation and an inventory.
- **CRYPTO-07** Compare MACs, tokens and hashes with **constant-time** functions.
- **CRYPTO-08** TLS 1.3 (1.2 with AEAD + ECDHE only) everywhere, internal traffic included. Validate certificates and hostnames; never disable verification.
- **CRYPTO-09** **PQC now:** offer hybrid `X25519MLKEM768` key exchange first. Classical fallback is P-384. Inventory RSA/ECC uses and plan ML-KEM/ML-DSA migration (NIST deprecates quantum-vulnerable algorithms after 2030, disallows after 2035).
- **CRYPTO-10** **Retire P-256 (ES256) and standalone X25519/Ed25519** per the Dec 2026 NSA advisory and OWASP guidance. Classical choices are P-384/P-521 or RSA-3072+ (PSS/OAEP).
- **CRYPTO-11** Build **crypto-agility**: algorithm IDs and key versions travel with ciphertexts and signatures; algorithms are configurable; rotation needs no code change.
- **CRYPTO-12** Derive keys with HKDF (from high-entropy secrets) or Argon2id/PBKDF2 (from passwords). Never use a raw password or hash as a key.
- **CRYPTO-13** Sign-then-verify everything you get back from untrusted storage or clients (cookies, URLs, tokens). Encryption alone is not integrity.
- **CRYPTO-14** Fail closed: decryption or verification failure means a generic error, no partial plaintext and no detailed padding or MAC error oracle.
- **CRYPTO-15** Use FIPS 140-3 validated modules when compliance requires it, and record every algorithm in a cryptographic inventory (CBOM).

## Approved algorithms (Dec 2026)
| Purpose | Use | Acceptable / legacy-compatible | Mapping |
|---|---|---|---|
| Symmetric AEAD | AES-256-GCM, ChaCha20-Poly1305 | AES-128-GCM, AES-GCM-SIV, XChaCha20-Poly1305, AES-CCM | ASVS 5.0 V11.3.2, V11.3.3 |
| Non-AEAD legacy | — | AES-CBC/CTR + HMAC-SHA-256 **encrypt-then-MAC** (separate keys) | ASVS 5.0 V11.3.5 |
| Hash | SHA-256, SHA-384, SHA-512, SHA-3, BLAKE2b/BLAKE3 | SHA-512/256 | ASVS 5.0 V11.4.1 |
| MAC | HMAC-SHA-256/512, KMAC | Poly1305 (inside an AEAD only) | ASVS 5.0 V11.4.3 |
| KDF (high-entropy input) | HKDF-SHA-256/512 | SP 800-108 KDFs | ASVS 5.0 V11.4.4 |
| Password hashing / KDF | Argon2id | scrypt, bcrypt, PBKDF2-HMAC-SHA-256 ≥ 600k iterations | ASVS 5.0 V11.4.2 |
| Key exchange | **X25519MLKEM768** (hybrid), SecP384r1MLKEM1024, ML-KEM-768/1024 | ECDH P-384/P-521 (classical fallback) | ASVS 5.0 V11.6.2 |
| Signatures | ML-DSA-65/87 (FIPS 204), SLH-DSA (FIPS 205); hybrid ECDSA-P-384+ML-DSA | ECDSA P-384/P-521, RSA-PSS ≥ 3072 (2048 legacy only) | ASVS 5.0 V11.6.1 |
| Public-key encryption | ML-KEM (hybrid) + AEAD (KEM-DEM); HPKE via a maintained lib | RSA-OAEP ≥ 3072 (2048 legacy only) | CWE-780 |
| Firmware/stateful signing | LMS/HSS, XMSS (SP 800-208) with protected state | — | — |

## Banned (Don't → Do)
| ID | Don't (insecure) | Do (secure) | Why / mapping |
|---|---|---|---|
| CRYPTO-05 | MD5, SHA-1 for signatures, integrity, IDs or passwords | SHA-256+ / HMAC / Argon2id | CWE-327, CWE-328 · A04:2025 |
| CRYPTO-02 | DES, 3DES, RC4, Blowfish, any 64-bit block cipher | AES-GCM / ChaCha20-Poly1305 | CWE-327, CWE-326 · ASVS 5.0 V11.3.2 |
| CRYPTO-02 | AES-**ECB**; CBC without a MAC; RSA PKCS#1 v1.5 encryption | AEAD; RSA-OAEP | CWE-327, CWE-780 · ASVS 5.0 V11.3.1 |
| CRYPTO-03 | Fixed or zero IV, IV derived from data, counter reset on restart | Random 96-bit nonce per message, or a persisted counter | CWE-323, CWE-329 · ASVS 5.0 V11.3.4 |
| CRYPTO-10 | RSA < 2048, DH < 2048, P-256, secp256k1 (non-blockchain), standalone X25519/Ed25519 for new designs | P-384/RSA-3072 now; hybrid/PQC next | CWE-326 · ASVS 5.0 V11.2.3 |
| CRYPTO-01 | Home-made "encryption" (XOR, base64, custom rounds) | Library AEAD | CWE-327, CWE-1240 |
| CRYPTO-13 | Encryption used as authentication (malleable CTR/CBC) | AEAD, or a MAC verified **before** decryption | CWE-353, CWE-649 |
| CRYPTO-08 | SSLv3, TLS 1.0/1.1, export/NULL/anon ciphers, `verify=False` | TLS 1.3 / 1.2 AEAD-ECDHE; verification on | CWE-295, CWE-757 · ASVS 5.0 V12.1.1 |

## CSPRNG per language (CRYPTO-04)
| Language | Use | Never |
|---|---|---|
| Python | `secrets.token_bytes(32)`, `secrets.token_urlsafe(32)` | `random` |
| JS/Node | `crypto.randomBytes`, `crypto.randomUUID`, `crypto.getRandomValues` (browser) | `Math.random` |
| Java/Kotlin | `SecureRandom` (default constructor; do not seed manually) | `Random`, `ThreadLocalRandom`, `Math.random` |
| Go | `crypto/rand` (`rand.Read`, `rand.Text`) | `math/rand`, `math/rand/v2` |
| C#/.NET | `RandomNumberGenerator.GetBytes` | `System.Random` |
| PHP | `random_bytes`, `random_int` | `rand`, `mt_rand`, `uniqid`, `lcg_value` |
| Ruby | `SecureRandom` | `rand`, `Random` |
| Rust | `rand::rng()`, `rand::rngs::SysRng`, `getrandom` crate | `SmallRng` for secrets |
| C/C++ | `getrandom(2)`, `arc4random_buf`, `BCryptGenRandom` | `rand`, `random`, time-seeded PRNGs |

Mapping: CWE-330, CWE-338 · ASVS 5.0 V11.5.1 · A04:2025. Tokens: ≥ 128 bits of entropy.

## Correct usage patterns
```python
# AEAD with associated data binding the ciphertext to its context (Python 'cryptography')
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
key = AESGCM.generate_key(bit_length=256)          # or a data key from KMS
nonce = os.urandom(12)                             # unique per (key, message)
aad = f"v1|tenant={tid}|record={rid}".encode()     # prevents ciphertext swapping
ct = AESGCM(key).encrypt(nonce, plaintext, aad)
blob = b"\x01" + nonce + ct                        # version byte = crypto-agility
```

| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| CRYPTO-07 | `if mac == expected:` / `a.equals(b)` / `===` | `hmac.compare_digest`, `crypto.timingSafeEqual`, `MessageDigest.isEqual`, `subtle.ConstantTimeCompare`, `CryptographicOperations.FixedTimeEquals`, `hash_equals` | CWE-208 · ASVS 5.0 V11.2.4 |
| CRYPTO-12 | `key = sha256(password)` | `argon2id(password, salt)` for passwords; `HKDF(ikm, salt, info="purpose-v1")` per purpose | CWE-916 · ASVS 5.0 V11.4.4 |
| CRYPTO-12 | One key for encryption, MAC and signing | A separate key per purpose (HKDF `info` labels) | CWE-323 |
| CRYPTO-13 | Encrypt the cookie and trust whatever decrypts | AEAD or HMAC-sign client-held state, with expiry inside the protected payload | CWE-565, CWE-345 |
| CRYPTO-14 | Different errors for bad padding vs bad MAC | One generic failure; prefer AEAD (no padding) | CWE-209 · ASVS 5.0 V11.2.5 |
| CRYPTO-16 | Disable cert checks for internal services or tests that ship | Private CA / mTLS with trust pinned to that CA | CWE-295, CWE-297 · ASVS 5.0 V12.3.2, V12.3.4 |

## Key management (CRYPTO-06)
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| CRYPTO-06 | Hard-coded keys, keys in env files committed to git, keys in container images | KMS/HSM/secrets manager (AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault); inject at runtime | CWE-321, CWE-798 · ASVS 5.0 V13.3.1 · A04:2025 |
| CRYPTO-06 | The app holds the master key in memory for everything | **Envelope encryption:** a per-object/tenant data key (DEK) wrapped by a KMS key-encryption key (KEK); the KEK never leaves the HSM | ASVS 5.0 V13.3.3 |
| CRYPTO-06 | Every service can decrypt everything | A key policy per service and purpose; separate encrypt and decrypt permissions; audit KMS calls | ASVS 5.0 V13.3.2 |
| CRYPTO-11 | No rotation; rotation needs re-deploying code | Key versions in metadata (`kid`), automatic KEK rotation, lazy DEK re-wrap, a documented cryptoperiod | CWE-324 · ASVS 5.0 V11.2.2, V13.3.4 |
| CRYPTO-15 | Unknown crypto spread across code | Maintain a crypto inventory (algorithms, keys, certs, libraries, owners) and run discovery in CI | ASVS 5.0 V11.1.1–V11.1.4 |
| CRYPTO-06 | Keys or plaintext secrets in logs, crash dumps, analytics | Redact; zeroise buffers where the language allows; never log key material | CWE-532 |

Envelope encryption flow: `GenerateDataKey(KEK)` returns {plaintext DEK, wrapped DEK}. Encrypt the data with the DEK (AEAD), store {wrapped DEK, nonce, ciphertext, kek_id, alg_version}, and discard the plaintext DEK. To decrypt, call `Decrypt(wrapped DEK)` in KMS (authorized and audited), then decrypt the data.

## TLS configuration (CRYPTO-08)
- Protocols: TLS 1.3; TLS 1.2 only with ECDHE + AEAD suites (`ECDHE-ECDSA/RSA-AES256-GCM-SHA384`, `…-AES128-GCM-SHA256`, `…-CHACHA20-POLY1305`). Disable compression, renegotiation and 0-RTT for non-idempotent requests. ASVS 5.0 V12.1.1, V12.1.2.
- Groups: `X25519MLKEM768/secp384r1` (OpenSSL ≥ 3.5 syntax; the slash prefers hybrid). Drop standalone P-256 and X25519 groups per the OWASP TLS cheat sheet.
- Certificates: publicly trusted for external services; ECDSA P-384 or RSA ≥ 2048 (3072 preferred). Chrome plans to distrust chains containing a **P-256 CA key on 15 Mar 2027**, so get replacement chains. Automate renewal (ACME), staple OCSP where supported, enable HSTS. ASVS 5.0 V12.2.1, V12.2.2.
- Clients: use the platform default trust store plus hostname verification; never `InsecureSkipVerify`, `rejectUnauthorized:false`, `verify=False` or `CURLOPT_SSL_VERIFYPEER=0`. Pin only with a backup pin and a rotation plan. CWE-295 · A04:2025.
- Internal traffic: mTLS (service mesh/SPIFFE) or TLS with a private CA; no plaintext "inside the VPC". ASVS 5.0 V12.3.1, V12.3.3.

## Crypto-agility and PQC migration notes (CRYPTO-09/10/11)
1. **Inventory** every use of RSA, ECDH, ECDSA and EdDSA: TLS endpoints, JWT/JWKS, SSH, code signing, KMS asymmetric keys, HPKE, stored wrapped keys, certificates (leaf, intermediate, root).
2. **Prioritise "harvest-now, decrypt-later" data:** long-lived confidential data and exposed transport first. Signatures for long-lived trust (firmware, roots) come next.
3. **Transport:** enable hybrid `X25519MLKEM768` (on by default in current Go, OpenSSL 3.5+, BoringSSL, major browsers; OpenSSH ≥ 10 defaults to `mlkem768x25519-sha256`). Check the negotiated group in tests.
4. **Signatures:** upgrade **verifiers before signers**. Pilot ML-DSA-65 or composite P-384+ML-DSA. Mind larger keys and signatures (ML-DSA-65 signatures ≈ 3.3 KB): header, cookie and MTU limits.
5. **Symmetric:** prefer AES-256 for margin. AES-128 remains permitted. SHA-256+ is fine.
6. **Status (Dec 2026):** FIPS 203 (ML-KEM), 204 (ML-DSA) and 205 (SLH-DSA) are final. FIPS 206 (FN-DSA/Falcon) is still a draft. NIST IR 8547 recommends ML-KEM-768 by default, deprecates quantum-vulnerable algorithms after 2030 and disallows them after 2035; NIST has signalled a faster timeline. The Dec 2026 NSA advisory recommends acting now and moving classical ECC to P-384/P-521.
7. Do not build your own hybrid combiner. Use the protocol's standard construction.

## References
- [../vendor/owasp-cheatsheets/cheatsheets/Cryptographic_Storage_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Cryptographic_Storage_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Key_Management_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Key_Management_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Post_Quantum_Cryptography_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Post_Quantum_Cryptography_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Transport_Layer_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Transport_Layer_Security_Cheat_Sheet.md), [TLS_Cipher_String_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/TLS_Cipher_String_Cheat_Sheet.md), [Pinning_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Pinning_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Password_Storage_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Password_Storage_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x20-V11-Cryptography.md](../vendor/owasp-asvs-5.0/5.0/en/0x20-V11-Cryptography.md), [0x21-V12-Secure-Communication.md](../vendor/owasp-asvs-5.0/5.0/en/0x21-V12-Secure-Communication.md), [0x92-Appendix-C_Cryptography.md](../vendor/owasp-asvs-5.0/5.0/en/0x92-Appendix-C_Cryptography.md)
- [../vendor/owasp-top10/2025/docs/en/A04_2025-Cryptographic_Failures.md](../vendor/owasp-top10/2025/docs/en/A04_2025-Cryptographic_Failures.md)
- NIST FIPS 203/204/205: https://csrc.nist.gov/projects/post-quantum-cryptography · NIST IR 8547: https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
- NSA "Immediate Actions to Push Toward Post-Quantum" (Dec 2026), as discussed at https://www.schneier.com/blog/archives/2026/12/nsa-urging-transition-to-post-quantum-cryptography.html
