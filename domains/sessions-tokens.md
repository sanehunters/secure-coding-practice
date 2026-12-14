# Sessions, tokens and CSRF

Scope: keeping a user authenticated after login. Covers session cookies, fixation, timeouts, logout, JWT and other self-contained tokens, browser token storage, refresh tokens and CSRF defences.

## TL;DR rules
- **SESS-01** Prefer **server-side sessions** with an opaque, CSPRNG ID (≥ 128 bits) for browser apps. Use JWTs only where statelessness is really needed, and keep them short-lived.
- **SESS-02** Session cookie: `__Host-` prefix, `Secure`, `HttpOnly`, `SameSite=Lax` (or `Strict`), `Path=/`, no `Domain`.
- **SESS-03** **Regenerate the session ID** on login, re-authentication, privilege change and MFA completion. Invalidate the old ID server-side.
- **SESS-04** Enforce **idle and absolute timeouts server-side** (for example AAL2: idle ≤ 1 h, absolute ≤ 24 h; high-value: idle 15 min, absolute ≤ 12 h).
- **SESS-05** Logout, password change, account disable and admin revoke must **destroy server-side state** and, where offered, all of the user's sessions.
- **SESS-06** JWT: pin the expected `alg` per key; **never accept `none`**; never let the token pick the key (`kid`, `jku`, `x5u`, `jwk`) outside a trusted allow-list.
- **SESS-07** JWT: always validate `exp`, `nbf`, `iss`, `aud` and the token type. Keep access tokens ≤ 15 min. Never put secrets or PII in the payload; it is only base64.
- **SESS-08** Never store session or refresh tokens in `localStorage`/`sessionStorage`. Use `HttpOnly` cookies or a Backend-for-Frontend (BFF).
- **SESS-09** Refresh tokens: **rotate on every use** and detect reuse (revoke the whole family), or sender-constrain them (DPoP/mTLS). Give them an absolute expiry.
- **SESS-10** CSRF: on every state-changing request, check **Fetch Metadata** (`Sec-Fetch-Site`) with an `Origin` fallback, *plus* a synchronizer or signed double-submit token for cookie-authenticated forms. SameSite is defence in depth.
- **SESS-11** Never change state with `GET`/`HEAD`. Reject unexpected content types on JSON APIs (no `text/plain` or form posts to JSON endpoints).
- **SESS-12** Never put session IDs or tokens in URLs. Send `Cache-Control: no-store` on authenticated responses.
- **SESS-13** Require re-authentication before sensitive actions (change email, password or MFA; payouts).
- **SESS-14** Compare tokens in constant time. Store server-side reference tokens hashed if a store leak is in your threat model.
- **SESS-15** Use the framework's session and CSRF middleware; do not write your own.

## Session cookies and lifecycle
| ID | Don't (insecure) | Do (secure) | Why / mapping |
|---|---|---|---|
| SESS-01 | `sid = md5(username + time)`, incrementing IDs | Framework session with ≥ 128-bit CSPRNG IDs; store state server-side | CWE-330, CWE-340 · ASVS 5.0 V7.2.3 · A07:2025 |
| SESS-02 | `Set-Cookie: sid=...` with no flags; `Domain=.example.com` | `Set-Cookie: __Host-sid=…; Secure; HttpOnly; SameSite=Lax; Path=/` | CWE-614, CWE-1004, CWE-1275 · ASVS 5.0 V3.3.1–V3.3.4 · A02:2025 |
| SESS-03 | Keep the pre-login session ID after login (fixation) | `session.regenerate()` / `request.changeSessionId()` / `cycle_key()` after authentication | CWE-384 · ASVS 5.0 V7.2.4 · A07:2025 |
| SESS-03 | Accept session IDs from URL parameters | Cookies only; reject IDs the server did not issue (strict mode, e.g. PHP `session.use_strict_mode=1`) | CWE-384 · ASVS 5.0 V14.2.1 |
| SESS-04 | Sessions never expire; only the client-side cookie expires | Server-side idle and absolute expiry; document the values | CWE-1463 · ASVS 5.0 V7.3.1, V7.3.2 |
| SESS-05 | Logout deletes only the cookie | Delete the server session (and revoke tokens); send `Clear-Site-Data: "cookies", "storage"` | CWE-1465 · ASVS 5.0 V7.4.1 |
| SESS-05 | Disabled users keep working until their tokens expire | Revoke all sessions on disable, delete or password reset; offer "log out other sessions" | ASVS 5.0 V7.4.2, V7.4.3, V7.5.2 |
| SESS-13 | Change email or password on an old session | Re-auth or step-up (fresh `auth_time`) for sensitive changes | ASVS 5.0 V7.5.1, V7.5.3 |
| SESS-12 | `?session=…` or `?token=…` in links | Header or cookie only; `Referrer-Policy: strict-origin-when-cross-origin` or stricter | CWE-598 · ASVS 5.0 V14.2.1 |
| SESS-14 | Store bearer reference tokens verbatim in the DB | Store `SHA-256(token)` and look up by the hash (split token: ID + verifier) | CWE-522 |

## JWT and self-contained tokens
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| SESS-06 | `jwt.decode(t)` without verification, or a library that honours `alg:none` | `jwt.decode(t, key, algorithms=["ES384"])` with an explicit allow-list | CWE-347 · ASVS 5.0 V9.1.1, V9.1.2 · A04:2025 |
| SESS-06 | The same verify call accepts RS256 and HS256 (alg confusion: public key used as HMAC secret) | One algorithm family per key. The key object carries its `alg`; reject a mismatch | CWE-347, CWE-327 · ASVS 5.0 V9.1.2 |
| SESS-06 | `kid` used in a file path or SQL to fetch the key; `jku`/`x5u` URLs fetched from the token | Treat `kid` as a lookup key into a **pre-configured** JWKS map; ignore `jku`, `x5u` and embedded `jwk` unless they are pinned to an allow-list | CWE-22, CWE-89, CWE-918 · ASVS 5.0 V9.1.3 |
| SESS-07 | No `exp`; 30-day access tokens | `exp` ≤ 15 min for access tokens; validate `exp`/`nbf` with ≤ 60 s skew | CWE-1463 · ASVS 5.0 V9.2.1 |
| SESS-07 | Accept any validly signed token from your IdP | Validate `iss`, `aud` (this service) and `typ` or token use (`at+jwt` vs ID token) | CWE-345 · ASVS 5.0 V9.2.2, V9.2.3, V10.3.1 |
| SESS-07 | Short HMAC secret (`"secret"`), shared across services | HS256 only with a ≥ 256-bit random key per (issuer, audience); prefer asymmetric signatures with a published JWKS | CWE-326, CWE-798 |
| SESS-07 | PII, roles or secrets in a signed-only JWT you treat as confidential | Keep sensitive data server-side; if you must, use JWE with an approved `alg`/`enc` | CWE-312 |
| SESS-16 | Stateless JWT as the browser session with no revocation | Opaque session, or short JWT plus a server-side denylist (`jti`) or session-version check | ASVS 5.0 V7.4.1 |
| SESS-17 | Hand-rolled JWT parsing | A maintained JOSE library (jose, PyJWT, joserfc, jjwt, golang-jwt, System.IdentityModel) | CWE-1240 |

Signing algorithms: prefer **ES384** or **PS256+** today. **ES256 and EdDSA (Ed25519) are now deprecated** in the OWASP series because of the Dec 2026 curve guidance; retire them on a near-term deadline. Plan for **ML-DSA** (JOSE/COSE: RFC 9964) once every verifier supports it. See [cryptography.md](cryptography.md).

```python
import jwt   # PyJWT >= 2
claims = jwt.decode(
    token,
    key=jwks_client.get_signing_key_from_jwt(token).key,  # kid -> pre-configured JWKS only
    algorithms=["ES384"],                                   # never derived from the token header
    audience="https://api.example.com",
    issuer="https://idp.example.com/",
    options={"require": ["exp", "iat", "iss", "aud", "sub"]},
    leeway=30,
)
```

## Browser token storage
| Option | Use? | Notes |
|---|---|---|
| `HttpOnly; Secure; SameSite` cookie holding an opaque session | **Preferred** | Pair with CSRF defences (SESS-10) |
| BFF: server holds OAuth tokens; browser gets a session cookie | **Preferred for SPAs** | ASVS 5.0 V10.1.1 |
| In-memory JS variable (access token only) + refresh via `HttpOnly` cookie | Acceptable | Lost on reload; XSS can still use the token while the page is open |
| `localStorage` / `sessionStorage` / IndexedDB | **Don't** for tokens | Any XSS exfiltrates them. CWE-922 · ASVS 5.0 V14.3.3 |

## Refresh tokens
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| SESS-09 | Long-lived, reusable refresh tokens in public clients | Rotate on each use. If a used token is replayed, revoke the whole token family and the session | ASVS 5.0 V10.4.5 |
| SESS-09 | Sliding expiry with no cap | Absolute lifetime (for example 30 days) even with sliding renewal | ASVS 5.0 V10.4.8 |
| SESS-09 | Bearer refresh tokens for high-value APIs | Sender-constrain with DPoP or mTLS | ASVS 5.0 V10.3.5, V10.4.14 |
| SESS-09 | No user-visible revocation | A revocation endpoint and a device/session list UI | ASVS 5.0 V10.4.9 |

## CSRF
Apply to every cookie-authenticated, state-changing endpoint, including JSON APIs, GraphQL, file upload and logout.

| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| SESS-10 | Rely only on SameSite, or only on CORS | Framework CSRF token (synchronizer) or **signed** double-submit (HMAC bound to the session), *plus* a Fetch-Metadata/`Origin` check | CWE-352 · ASVS 5.0 V3.5.1 · A01:2025 |
| SESS-10 | Naive double-submit (cookie value == form value, unsigned) | HMAC(session-id ‖ random) token; `__Host-` cookie; compare in constant time | CWE-352 |
| SESS-10 | Token in a GET query string | Token in a hidden form field or custom header (`X-CSRF-Token`) | CWE-598 |
| SESS-11 | `GET /account/delete` | Use POST/PUT/PATCH/DELETE for state changes | CWE-352 · ASVS 5.0 V3.5.3 |
| SESS-11 | JSON endpoint accepts `text/plain` or `application/x-www-form-urlencoded` | Require `Content-Type: application/json` (forces a CORS preflight) and check `Origin` | ASVS 5.0 V3.5.2 |
| SESS-10 | Login form without CSRF protection | Protect login and logout too (login CSRF) | CWE-352 |
| SESS-18 | `SameSite=None` for the session cookie | Only for cookies that truly need cross-site use, and with `Secure` plus a CSRF token | CWE-1275 · ASVS 5.0 V3.3.2 |

Fetch-Metadata resource isolation policy (run before routing; Go ≥ 1.25 provides `http.CrossOriginProtection`):

```js
function csrfGuard(req, res, next) {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
  const site = req.get("Sec-Fetch-Site");
  if (site) {
    if (site === "same-origin" || site === "none") return next();
    return res.sendStatus(403);                      // cross-site or same-site sibling
  }
  const origin = req.get("Origin");                  // fallback for old browsers
  if (origin && ALLOWED_ORIGINS.has(origin)) return next();
  return res.sendStatus(403);
}
// Still issue and verify a CSRF token for cookie-auth forms (defence in depth).
```

## WebSocket and other channels
- **SESS-19** Authenticate the WebSocket handshake with the session cookie and check `Origin` against an allow-list (cross-site WebSocket hijacking). Use a short-lived, single-use ticket if cookies cannot be used. Never put long-lived tokens in the WS URL. CWE-1385 · ASVS 5.0 V4.4.2–V4.4.4.

## References
- [../vendor/owasp-cheatsheets/cheatsheets/Session_Management_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Session_Management_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/JSON_Web_Token_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/JSON_Web_Token_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Cookie_Theft_Mitigation_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Cookie_Theft_Mitigation_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/OAuth2_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/OAuth2_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x16-V7-Session-Management.md](../vendor/owasp-asvs-5.0/5.0/en/0x16-V7-Session-Management.md), [0x18-V9-Self-contained-Tokens.md](../vendor/owasp-asvs-5.0/5.0/en/0x18-V9-Self-contained-Tokens.md), [0x12-V3-Web-Frontend-Security.md](../vendor/owasp-asvs-5.0/5.0/en/0x12-V3-Web-Frontend-Security.md)
- RFC 8725 JWT BCP: https://www.rfc-editor.org/rfc/rfc8725 · RFC 9449 DPoP: https://www.rfc-editor.org/rfc/rfc9449 · RFC 9700: https://www.rfc-editor.org/rfc/rfc9700
- Fetch Metadata: https://www.w3.org/TR/fetch-metadata/
