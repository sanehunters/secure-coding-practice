# Authentication

Scope: proving who a user or client is. Covers passwords, password storage, MFA, passkeys/WebAuthn, account recovery, enumeration, throttling, OAuth 2.x/OIDC login and SSO. Sessions after login: [sessions-tokens.md](sessions-tokens.md). Permissions: [authorization.md](authorization.md).

## TL;DR rules
- **AUTHN-01** Use the framework's or a vetted identity provider's authentication. Never hand-roll login, hashing, token or MFA crypto.
- **AUTHN-02** Hash passwords with **Argon2id** (m=19 MiB, t=2, p=1 minimum). Fallbacks: scrypt (N=2^17, r=8, p=1), bcrypt (cost ≥ 10, 72-byte limit), PBKDF2-HMAC-SHA-256 (≥ 600,000 iterations) where FIPS-140 is required.
- **AUTHN-03** Passwords: minimum **15** characters when the password is the only factor, **8** when used with MFA. Allow at least **64**. **No composition rules, no periodic rotation**. Check the whole password against a breached/common-password blocklist.
- **AUTHN-04** Allow paste, password managers and autofill. Verify the full password: never truncate it, change its case or strip characters. Normalise Unicode to NFC.
- **AUTHN-05** Offer phishing-resistant MFA (**passkeys/WebAuthn**). Require MFA for admin, privileged and high-value accounts. Treat SMS/voice OTP as restricted, and never use email as an authentication factor.
- **AUTHN-06** Return identical responses (body, status, headers, timing) for "unknown user" and "wrong password", and in registration and recovery flows.
- **AUTHN-07** Throttle per account *and* per source. Make no more than 100 consecutive failures possible per authenticator. Prefer progressive delays, CAPTCHA and risk signals over hard lockout, which lets attackers lock users out.
- **AUTHN-08** Recovery: single-use, CSPRNG token (≥ 128 bits), stored hashed, expiring in ≤ 1 h and sent to a pre-registered channel. Recovery must **not bypass MFA**. No security questions or password hints.
- **AUTHN-09** Require the current password, or a fresh re-authentication, before changing the password, email, MFA or recovery settings. Notify the user on every such change.
- **AUTHN-10** OAuth/OIDC: use the **authorization code flow with PKCE (S256)** for every client. Do not use the implicit flow or the password (ROPC) grant. Match redirect URIs by exact string.
- **AUTHN-11** OIDC relying party: validate the ID token's signature, `iss`, `aud`, `exp`, `nonce` and `azp`. Identify users by (`iss`, `sub`), never by email.
- **AUTHN-12** Rotate the session ID on login, on privilege change and after MFA (→ SESS-03).
- **AUTHN-13** Ship no default, shared or hard-coded credentials. Force a new credential on first use.
- **AUTHN-14** Log every authentication success, failure, lockout, MFA and recovery event, without secrets (→ LOG-04).
- **AUTHN-15** Every endpoint is authenticated by default. Allow-list the few public routes, including alternate paths (API, mobile, legacy, debug).

## Password policy (NIST SP 800-63B-4, ASVS 5.0 V6.2)
| ID | Don't (insecure) | Do (secure) | Why / mapping |
|---|---|---|---|
| AUTHN-03 | Require upper, lower, digit and symbol; force a reset every 90 days | Length-based policy (15+, or 8+ with MFA); force a change only on evidence of compromise | CWE-521 · ASVS 5.0 V6.2.1, V6.2.5, V6.2.10 · A07:2025 |
| AUTHN-03 | Accept `Password1!` | Check the **whole** password against a breached-password list (local list or k-anonymity range API) and context words (app name, username) | CWE-521 · ASVS 5.0 V6.2.4, V6.2.11, V6.2.12 |
| AUTHN-03 | `maxlength=16` | Allow ≥ 64 characters. Cap input at a sane DoS limit (for example 1–4 KB) *before* hashing | ASVS 5.0 V6.2.9 |
| AUTHN-04 | Block paste; `trim()` or `lower()` the password; silently truncate it (bcrypt at 72 bytes) | Allow paste and managers; verify exactly what was typed, after NFC normalisation | ASVS 5.0 V6.2.7, V6.2.8 |
| AUTHN-04 | Store password hints or security questions | Remove them | CWE-640 · ASVS 5.0 V6.4.2 |
| AUTHN-13 | `admin/admin` seed accounts | No default accounts. Use a one-time bootstrap secret that expires | CWE-1392, CWE-798 · ASVS 5.0 V6.3.2 |

## Password storage
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| AUTHN-02 | `md5(pw)`, `sha256(salt+pw)`, encryption, plaintext | Argon2id, or scrypt, bcrypt or PBKDF2 with the parameters above. Store the self-describing PHC string | CWE-916, CWE-759, CWE-256 · ASVS 5.0 V11.4.2 · A04:2025 |
| AUTHN-02 | A global salt or no salt | Per-password random salt (the library generates it; ≥ 32 bits, 128 bits is typical) | CWE-760 |
| AUTHN-02 | Parameters fixed forever | Tune for about 100–500 ms of server time. Store the parameters with the hash and **rehash on login** when they are outdated | ASVS 5.0 V11.4.2 |
| AUTHN-02 | bcrypt on raw input > 72 bytes, or `bcrypt(sha256_raw(pw))` | Reject inputs over 72 bytes, or pre-hash with HMAC and **base64-encode** the result (raw bytes may contain NUL) | CWE-916 |
| AUTHN-02 | `hash == stored` | Use the library's `verify()`, which compares in constant time | CWE-208 |
| AUTHN-02 | (optional) | Pepper: HMAC with a key held in a KMS/HSM, stored separately from the DB | Defence in depth |

```python
from argon2 import PasswordHasher          # argon2-cffi; defaults are >= OWASP minimum
ph = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)
stored = ph.hash(password)
def check(stored, password):
    try:
        ph.verify(stored, password)        # constant-time; raises on mismatch
    except Exception:
        return False
    if ph.check_needs_rehash(stored):
        save(ph.hash(password))            # transparent parameter upgrade
    return True
```

## MFA and passkeys
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| AUTHN-05 | Password only for admins | Require MFA for privileged users. Offer passkeys (WebAuthn) to everyone | CWE-308 · ASVS 5.0 V6.3.3 · A07:2025 |
| AUTHN-16 | SMS OTP as the only second factor | Prefer WebAuthn, then TOTP or app push. Keep SMS/voice as a fallback (restricted under 800-63B-4) and always offer an alternative | ASVS 5.0 V6.6.1 |
| AUTHN-16 | Email link or code as an "MFA" factor | Email may be used for recovery notices, not as an authenticator | ASVS 5.0 V6.3.6 |
| AUTHN-17 | Accept a TOTP code twice; ±10-minute window | Each code is single-use (record the last used step). Allow ±1 step of skew. Use a server-trusted clock | CWE-294 · ASVS 5.0 V6.5.1, V6.5.8 |
| AUTHN-17 | 6-digit OTP with unlimited guesses | Rate-limit OTP attempts and invalidate after N failures. Out-of-band codes live ≤ 10 min; generating a new code does not reset the failure count | CWE-307 · ASVS 5.0 V6.5.5, V6.6.3 |
| AUTHN-17 | Unlimited push prompts | Rate-limit pushes and use number matching (push-bombing defence) | ASVS 5.0 V6.6.4 |
| AUTHN-18 | Store TOTP seeds or backup codes in plaintext | Encrypt seeds (KMS-wrapped key). Hash recovery codes like passwords. Generate them with a CSPRNG | ASVS 5.0 V6.5.2, V6.5.3 |
| AUTHN-19 | Hand-parse WebAuthn CBOR or attestation | Use a maintained WebAuthn server library | CWE-347 |

WebAuthn / passkey verification checklist (the library should do this; check that it is enabled):
- The challenge is ≥ 16 random bytes, single-use, bound to the session and short-lived (ASVS 5.0 V6.7.2).
- Verify the `origin` and the `rpId` hash exactly. Request `userVerification: "required"` when the passkey is the *only* factor.
- Verify the signature with the stored credential public key. Store `credentialId`, the public key, `signCount` and the backup flags (`BE`/`BS`). A synced passkey is still phishing-resistant; for AAL3 or high assurance, require device-bound credentials (check attestation or BE=0).
- Let users register several passkeys and revoke them. Keep a non-phishable recovery path (→ AUTHN-08).

## Enumeration, throttling, credential stuffing
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| AUTHN-06 | "No account with that email" or "wrong password" | "Invalid username or password." Use the same status code and run a dummy hash when the user does not exist to equalise timing | CWE-204, CWE-203 · ASVS 5.0 V6.3.8 |
| AUTHN-06 | Signup says "email already registered" | "Check your inbox to continue"; tell the real owner by email | CWE-204 |
| AUTHN-07 | No throttle, or a per-IP limit only | Per-account and per-IP/ASN limits, exponential back-off, bot detection, breached-credential checks at login | CWE-307 · ASVS 5.0 V6.3.1 · A07:2025 |
| AUTHN-07 | Permanent lockout after 5 failures | Temporary, escalating lockout or step-up (CAPTCHA/MFA). Notify the user | CWE-645 |
| AUTHN-20 | Silent logins from new devices | Notify the user of suspicious logins and credential changes | ASVS 5.0 V6.3.5, V6.3.7 |

```js
// Uniform login timing whether or not the user exists
const user = await db.findUser(username);
const hash = user?.passwordHash ?? DUMMY_ARGON2_HASH; // precomputed with the same params
const ok = await argon2.verify(hash, password);
if (!user || !ok) return res.status(401).json({ error: "Invalid username or password" });
```

## Account recovery
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| AUTHN-08 | Reset token = `base64(email+time)` or a sequential ID | 128+ bit CSPRNG token, stored as SHA-256, single-use, TTL ≤ 1 h, invalidated by login or password change | CWE-640, CWE-330 · ASVS 5.0 V6.4.1 |
| AUTHN-08 | Build the reset link from the `Host` header | Build links from a configured canonical base URL (host-header poisoning) | CWE-640 |
| AUTHN-08 | Log the user straight in after a reset | Require login afterwards, keeping MFA. Revoke other sessions (offer to) | ASVS 5.0 V6.4.3, V7.4.3 |
| AUTHN-08 | Lost MFA → support resets it on a phone call | Identity proofing at the original enrolment level; use recovery codes | ASVS 5.0 V6.4.4 |
| AUTHN-09 | Change email or password without re-auth | Require the current password or re-auth, and notify the old address | CWE-620 · ASVS 5.0 V6.2.3, V7.5.1 |
| AUTHN-08 | Referrer leaks the reset token to third parties | Set `Referrer-Policy: no-referrer` on reset pages. Take the token from the path or a POST body, then drop it | CWE-598 |

## OAuth 2.x / OpenID Connect (RFC 9700 BCP; OAuth 2.1 is still a draft)
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| AUTHN-10 | Implicit flow (`response_type=token`) or ROPC (`grant_type=password`) | Authorization code + PKCE `S256` for all clients, public and confidential | CWE-287 · ASVS 5.0 V10.4.6, V10.4.4 |
| AUTHN-10 | Wildcard or prefix redirect-URI matching | Exact-match pre-registered redirect URIs | CWE-601 · ASVS 5.0 V10.4.1 |
| AUTHN-10 | No `state`, or a `state` not bound to the browser session | Bind `state`/PKCE verifier/`nonce` to the user-agent session; reject mismatches | CWE-352 · ASVS 5.0 V10.1.2, V10.2.1 |
| AUTHN-21 | Several IdPs with no issuer check (mix-up) | Use the `iss` authorization-response parameter (RFC 9207) or a distinct redirect URI per AS | ASVS 5.0 V10.2.2 |
| AUTHN-11 | Trust an ID token after only decoding it | Validate the signature with the JWKS from discovery, plus `iss`, `aud` (= your client_id), `exp`, `iat` and `nonce` | CWE-347 · ASVS 5.0 V10.5.1, V10.5.4 · A07:2025 |
| AUTHN-11 | Link accounts by the `email` claim | Key on (`iss`, `sub`). Link by email only if `email_verified` is true *and* the user confirms while logged in | CWE-290 · ASVS 5.0 V10.5.2, V6.8.1 |
| AUTHN-22 | Use the **access token** as login proof, or an ID token for API calls | ID token = authentication for the client; access token = authorization at the resource server; check the token type | ASVS 5.0 V9.2.2 |
| AUTHN-23 | Tokens in a browser SPA's `localStorage` | Backend-for-Frontend: the server holds tokens; the browser gets an `HttpOnly` session cookie | CWE-922 · ASVS 5.0 V10.1.1 |
| AUTHN-24 | Refresh tokens that never expire, not rotated | Sender-constrained (DPoP/mTLS) or rotate-on-use with reuse detection. Absolute expiry; revocable | ASVS 5.0 V10.4.5, V10.4.8, V10.4.9 |
| AUTHN-25 | Request `scope=*` | Request least-privilege scopes | ASVS 5.0 V10.2.3 |

## SSO / SAML / federation pitfalls
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| AUTHN-26 | Accept unsigned SAML, or check a signature that does not cover the assertion used | A maintained SAML library. Require a signed assertion, check *which* element is signed (XML signature wrapping), validate `Audience`, `Recipient`, `NotOnOrAfter` and `InResponseTo` | CWE-347 · ASVS 5.0 V6.8.2 |
| AUTHN-26 | Replay an assertion | Cache assertion IDs until expiry and reject duplicates | CWE-294 · ASVS 5.0 V6.8.3 |
| AUTHN-27 | Trust IdP-asserted MFA implicitly | Check `acr`/`amr`/`auth_time` (or the SAML `AuthnContext`) when you need a given strength or recency | ASVS 5.0 V6.8.4, V10.3.4 |
| AUTHN-28 | Accept any tenant's IdP for any account | Bind each account or tenant to its configured IdP and issuer; reject cross-IdP spoofing | CWE-290 · ASVS 5.0 V6.8.1 |
| AUTHN-15 | A legacy `/api/v1/login` without MFA alongside a hardened SSO | Inventory every auth pathway and apply equal controls; disable the rest | CWE-288 · ASVS 5.0 V6.3.4 |

## Service-to-service and machine credentials
- **AUTHN-29** Prefer workload identity (mTLS with SPIFFE, cloud IAM roles, OIDC federation) to static API keys. If keys are needed, generate them with a CSPRNG (≥ 128 bits), store them hashed, scope them, and make them expire and rotate (→ API-12, SECRET rules). CWE-798 · ASVS 5.0 V13.2.1, V13.2.3.
- **AUTHN-30** Never authenticate by IP address, reverse DNS or the `Referer` header. CWE-291, CWE-350, CWE-293.

## References
- [../vendor/owasp-cheatsheets/cheatsheets/Authentication_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Authentication_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Password_Storage_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Password_Storage_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Multifactor_Authentication_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Multifactor_Authentication_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Passkey_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Passkey_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Forgot_Password_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Forgot_Password_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/OAuth2_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/OAuth2_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/SAML_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/SAML_Security_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x15-V6-Authentication.md](../vendor/owasp-asvs-5.0/5.0/en/0x15-V6-Authentication.md), [0x19-V10-OAuth-and-OIDC.md](../vendor/owasp-asvs-5.0/5.0/en/0x19-V10-OAuth-and-OIDC.md)
- [../vendor/owasp-top10/2025/docs/en/A07_2025-Authentication_Failures.md](../vendor/owasp-top10/2025/docs/en/A07_2025-Authentication_Failures.md)
- NIST SP 800-63B-4 (Aug 2025): https://pages.nist.gov/800-63-4/sp800-63b.html
- RFC 9700 OAuth 2.0 Security BCP: https://www.rfc-editor.org/rfc/rfc9700 · OAuth 2.1 draft: https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/
- WebAuthn Level 3: https://www.w3.org/TR/webauthn-3/
