# Master Secure Coding Checklist

Scope: every secure-coding requirement in this repo, one row each. The backbone is the 14 categories of the
OWASP Secure Coding Practices (SCP) Quick Reference checklist, with 8 added categories for modern stacks.

## TL;DR rules
- **Agents: don't fill in the whole list.** Pick the categories your change touches (see the router below) and check only those rows.
- Skip categories that don't apply (no SQL → skip DB; no mobile → skip MOB). Don't write "N/A" for each row.
- A row passes only if the code you are shipping meets it. "The framework probably does it" is not a pass: check the default or the config.
- Run [quick-check.md](quick-check.md) at the end of every task. Open this file when the quick check points here or when you design a feature.
- Cite a failed row by its ID (e.g. `SCP-AC-10`) in reviews, commits and findings. IDs are stable and never reused.
- Where an old SCP item conflicts with current guidance (ASVS 5.0, NIST SP 800-63B), follow the row: it is marked ‡ and the current rule wins.
- Mappings list only IDs verified against `vendor/` or the official source. A blank mapping means we found no direct equivalent.

**Legend.** Row without a mark = OWASP SCP item, rephrased. ‡ = SCP item updated to current guidance. † = modern addition, not in SCP.
**Maps to:** `CWE-n` (CWE List 5.0) · `ASVS Vx.y.z` (OWASP ASVS **5.0.0**) · `A0n:2025` (OWASP Top 10:2025) · `APIn:2023` · `LLMnn:2025` ·
`MASVS-*` · `SSDF` (NIST SP 800-218 v1.1 task; SP 800-218A where noted) · `CERT` (SEI CERT rule). Any coding row with no SSDF ID still falls under SSDF **PW.5.1**.

### Category router (what to check for which change)
| Your change touches… | Check categories |
|---|---|
| HTTP handlers, forms, APIs | IV, OE, AC, API, LOG, (SESS if cookies) |
| Login, signup, reset, MFA, OAuth/OIDC | AUTH, SESS, CRY, LOG |
| SQL/NoSQL/ORM | DB, IV |
| File upload/download, paths, archives | FILE, IV |
| C/C++/unsafe Rust/native code | MEM, GEN |
| Crypto, tokens, secrets, keys | CRY, COM |
| Dependencies, lockfiles, Dockerfiles, workflows, Terraform/K8s | SUP, CICD, IAC, CFG |
| LLM calls, RAG, agents, tools/MCP | AI, IV, OE, AC |
| iOS/Android/React Native/Flutter | MOB, CRY, COM |
| Money, quotas, inventory, multi-step flows | BIZ, AC |
| Personal data | PRIV, DP, LOG |

---

## 1. Input Validation (IV)
Deep dive: [input-validation-injection](../domains/input-validation-injection.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-IV-01 | Validate all input on a trusted server-side layer; client-side checks are UX only | CWE-602 · ASVS V2.2.2 · A06:2025 |
| ☐ | SCP-IV-02 | Classify every data source as trusted or untrusted; treat DBs, files, queues, third-party APIs and LLM output as untrusted | CWE-20 · CWE-501 · ASVS V2.2.1 · A05:2025 · API10:2023 |
| ☐ | SCP-IV-03 | Use one central validation routine or schema per input type (e.g. JSON Schema, pydantic, zod, Bean Validation) | CWE-20 · ASVS V2.1.1 |
| ☐ | SCP-IV-04 | Declare the character set (UTF-8) for every input source | CWE-176 |
| ☐ | SCP-IV-05 | Canonicalize (decode once) before validating; never decode again after validation | CWE-180 · ASVS V1.1.1 |
| ☐ | SCP-IV-06 | Reject input that fails validation; don't silently "fix" it | CWE-20 · ASVS V2.2.1 |
| ☐ | SCP-IV-07 | If extended UTF-8 is accepted, validate after decoding and Unicode-normalize (NFC/NFKC) before comparing | CWE-176 · CWE-180 · ASVS V1.1.1 |
| ☐ | SCP-IV-08 | Validate every client-supplied value: path, query, body, headers, cookies, file metadata, JS-initiated requests | CWE-20 · ASVS V2.2.1 · A05:2025 |
| ☐ | SCP-IV-09 | Header values (request and response) contain only allowed characters; strip or reject CR/LF | CWE-113 · CWE-93 · ASVS V4.2.4 · A05:2025 |
| ☐ | SCP-IV-10 | Re-validate data arriving via redirects and callbacks; don't assume the redirecting page validated it | CWE-20 |
| ☐ | SCP-IV-11 | Validate the expected data type and compare strictly | CWE-20 · CWE-704 · ASVS V15.3.5 |
| ☐ | SCP-IV-12 | Validate numeric ranges (min/max, no negatives where invalid) | CWE-1284 · ASVS V2.2.1 |
| ☐ | SCP-IV-13 | Validate length/size of every string, array, collection and request body | CWE-20 · CWE-1284 · ASVS V2.2.1 |
| ☐ | SCP-IV-14 | Validate against an allowlist (enum, anchored regex) rather than a denylist | CWE-184 · ASVS V2.2.1 |
| ☐ | SCP-IV-15 | If hazardous characters (`< > " ' % ( ) & + \`) must be accepted, rely on contextual encoding and safe APIs downstream (OE, DB) | CWE-116 · ASVS V1.1.2 |
| ☐ | SCP-IV-16 | Explicitly reject NUL bytes, CR/LF and `../` `..\` (incl. encoded/overlong forms) where the routine doesn't | CWE-158 · CWE-93 · CWE-22 |
| ☐ | SCP-IV-17 | † Regexes on untrusted input: no catastrophic backtracking (linear engine or timeout); escape user text placed in a regex | CWE-1333 · ASVS V1.3.12 · ASVS V1.2.9 |
| ☐ | SCP-IV-18 | † Parse structured input with a strict schema: reject unknown fields, cap depth/size | CWE-20 · CWE-915 · ASVS V15.3.3 · API3:2023 |
| ☐ | SCP-IV-19 | † Define how duplicate parameters are handled (HTTP parameter pollution) | CWE-235 · ASVS V15.3.7 |
| ☐ | SCP-IV-20 | † Block prototype pollution: reject `__proto__`/`constructor`/`prototype` keys; use `Map` or `Object.create(null)` | CWE-1321 · ASVS V15.3.6 |

## 2. Output Encoding (OE)
Deep dive: [output-encoding-xss-browser](../domains/output-encoding-xss-browser.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-OE-01 | Encode on a trusted system: server templates, or framework auto-escaping in trusted client code | CWE-116 · ASVS V1.1.2 |
| ☐ | SCP-OE-02 | Use a standard, tested encoder per output type (framework auto-escape, OWASP Encoder); no hand-rolled escaping | CWE-116 · ASVS V1.2.1 |
| ☐ | SCP-OE-03 | Contextually encode untrusted output (HTML body, attribute, JS, CSS, URL); HTML-entity encoding alone is not enough | CWE-79 · CWE-838 · ASVS V1.2.1 · ASVS V1.2.2 · ASVS V1.2.3 · A05:2025 |
| ☐ | SCP-OE-04 | Encode every character not known safe for the target interpreter | CWE-116 · ASVS V1.2.1 |
| ☐ | SCP-OE-05 | Neutralize untrusted data in SQL, XML, LDAP, XPath and NoSQL queries; prefer parameterization to escaping | CWE-89 · CWE-90 · CWE-91 · CWE-643 · ASVS V1.2.4 · ASVS V1.2.6 · ASVS V1.2.7 · A05:2025 |
| ☐ | SCP-OE-06 | Untrusted data in OS commands: pass an argv array with no shell; escape per shell only if unavoidable | CWE-78 · CWE-88 · ASVS V1.2.5 · A05:2025 |
| ☐ | SCP-OE-07 | † Sanitize user HTML (rich text, SVG) with a maintained allowlist sanitizer (DOMPurify, nh3, jsoup Safelist) | CWE-79 · ASVS V1.3.1 · ASVS V1.3.4 |
| ☐ | SCP-OE-08 | † No untrusted data in DOM sinks (`innerHTML`, `document.write`, `eval`); use `textContent`; adopt Trusted Types | CWE-79 · ASVS V3.2.2 · A05:2025 |
| ☐ | SCP-OE-09 | † Send strict CSP (nonces/hashes, `frame-ancestors`), `X-Content-Type-Options: nosniff`, and Content-Type with charset | CWE-1021 · ASVS V3.4.3 · ASVS V3.4.4 · ASVS V3.4.6 · ASVS V4.1.1 |
| ☐ | SCP-OE-10 | † Never build templates from user input (SSTI); pass data as template variables | CWE-1336 · ASVS V1.3.7 |
| ☐ | SCP-OE-11 | † CSV/spreadsheet export: neutralize leading `= + - @` and tab/CR | CWE-1236 · ASVS V1.2.10 |
| ☐ | SCP-OE-12 | † Encode filenames in `Content-Disposition` and email attachments | CWE-116 · ASVS V5.4.2 |
| ☐ | SCP-OE-13 | † Sanitize data sent to mail systems (SMTP/IMAP header injection) | CWE-93 · ASVS V1.3.11 |

## 3. Authentication & Password Management (AUTH)
Deep dive: [authentication](../domains/authentication.md) · [secrets](../domains/secrets.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-AUTH-01 | Require authentication for every page and resource except those explicitly public (default-deny routing) | CWE-306 · ASVS V8.2.1 · A07:2025 |
| ☐ | SCP-AUTH-02 | Enforce all authentication controls server-side | CWE-603 · CWE-602 |
| ☐ | SCP-AUTH-03 | Use standard, tested authentication services (framework auth, OIDC IdP), not home-grown | CWE-287 · A07:2025 |
| ☐ | SCP-AUTH-04 | Centralize authentication, including clients for external auth services; no undocumented auth paths | CWE-288 · ASVS V6.3.4 · ASVS V6.1.3 |
| ☐ | SCP-AUTH-05 | Keep authentication logic separate from resources; redirect to and from the central auth component (validate the return URL) | CWE-288 · CWE-601 |
| ☐ | SCP-AUTH-06 | Authentication fails closed | CWE-636 · ASVS V16.5.3 · A10:2025 |
| ☐ | SCP-AUTH-07 | Admin and account-management functions are at least as strongly protected as primary login | CWE-287 · ASVS V8.4.2 |
| ☐ | SCP-AUTH-08 | Store passwords only as salted, adaptive hashes (Argon2id, scrypt, bcrypt, PBKDF2); never MD5/SHA-x; store writable only by the app | CWE-916 · CWE-759 · CWE-256 · ASVS V11.4.2 · A04:2025 |
| ☐ | SCP-AUTH-09 | Hash passwords server-side | CWE-602 · ASVS V11.4.2 |
| ☐ | SCP-AUTH-10 | Multi-step login: validate the credentials only after all input is complete; don't reveal which step failed | CWE-204 · ASVS V6.3.8 |
| ☐ | SCP-AUTH-11 | Failure responses are identical in text, status code and timing ("Invalid username or password") | CWE-204 · CWE-208 · ASVS V6.3.8 |
| ☐ | SCP-AUTH-12 | Authenticate connections to external systems with sensitive data or functions; use short-lived tokens or certs, not static passwords | CWE-306 · ASVS V13.2.1 |
| ☐ | SCP-AUTH-13 | Keep credentials for external services encrypted in a secrets manager, never in source code | CWE-798 · CWE-522 · ASVS V13.3.1 · A07:2025 |
| ☐ | SCP-AUTH-14 | Send credentials only in a POST body or header, never in the URL | CWE-598 · ASVS V14.2.1 |
| ☐ | SCP-AUTH-15 | Send passwords only over TLS (a short-lived reset link may be emailed) | CWE-319 · CWE-523 · ASVS V12.2.1 · A04:2025 |
| ☐ | SCP-AUTH-16 | ‡ No composition rules; block breached, common and context-specific passwords (SCP said "enforce complexity") | CWE-521 · ASVS V6.2.5 · ASVS V6.2.4 · ASVS V6.2.11 · ASVS V6.2.12 |
| ☐ | SCP-AUTH-17 | ‡ Minimum 8 characters (15 recommended); allow at least 64 | CWE-521 · ASVS V6.2.1 · ASVS V6.2.9 |
| ☐ | SCP-AUTH-18 | Mask password entry (`type=password`, optional show toggle); allow paste and password managers | CWE-549 · ASVS V6.2.6 · ASVS V6.2.7 |
| ☐ | SCP-AUTH-19 | Throttle failed logins (backoff or temporary lock), without making account lockout a DoS vector | CWE-307 · CWE-645 · ASVS V6.3.1 · A07:2025 |
| ☐ | SCP-AUTH-20 | Password reset and change are as strongly controlled as signup and login; reset never bypasses MFA | CWE-640 · ASVS V6.4.3 · A07:2025 |
| ☐ | SCP-AUTH-21 | ‡ No security questions or other knowledge-based recovery (SCP said "use random answers") | CWE-640 · ASVS V6.4.2 |
| ☐ | SCP-AUTH-22 | Email resets go only to the pre-registered address, as a single-use, high-entropy link | CWE-640 · ASVS V6.4.3 |
| ☐ | SCP-AUTH-23 | Temporary passwords and reset links expire quickly | CWE-640 · ASVS V6.4.1 |
| ☐ | SCP-AUTH-24 | Force a change of temporary passwords on first use | ASVS V6.4.1 |
| ☐ | SCP-AUTH-25 | Notify the user of password resets and other credential changes | ASVS V6.3.7 |
| ☐ | SCP-AUTH-26 | Prevent password reuse where policy or regulation requires it | |
| ☐ | SCP-AUTH-27 | ‡ Minimum password age ("one day old"): don't implement unless policy mandates it; current guidance drops it | |
| ☐ | SCP-AUTH-28 | ‡ No forced periodic rotation; force a change only on evidence of compromise (SCP said "policy-based changes") | ASVS V6.2.10 |
| ☐ | SCP-AUTH-29 | ‡ "Remember me" never stores the password client-side; use a separate, revocable, long-lived token | CWE-539 · CWE-312 |
| ☐ | SCP-AUTH-30 | Show the last login (successful or failed) at next login; notify users of suspicious attempts | ASVS V6.3.5 |
| ☐ | SCP-AUTH-31 | Detect password spraying and credential stuffing across many accounts | CWE-307 · ASVS V6.3.1 · A07:2025 |
| ☐ | SCP-AUTH-32 | Remove or change all vendor default accounts and passwords | CWE-1392 · CWE-798 · ASVS V6.3.2 · ASVS V13.2.3 · A07:2025 |
| ☐ | SCP-AUTH-33 | Re-authenticate before critical operations and changes to sensitive account data | CWE-306 · ASVS V7.5.1 · ASVS V7.5.3 |
| ☐ | SCP-AUTH-34 | MFA for sensitive or high-value accounts; phishing-resistant (WebAuthn/passkeys) for admins | CWE-308 · ASVS V6.3.3 · A07:2025 |
| ☐ | SCP-AUTH-35 | Review third-party authentication code for malicious logic before use; pin and verify it | CWE-506 · A08:2025 · SSDF PW.4.4 |
| ☐ | SCP-AUTH-36 | † Verify tokens fully: signature with an allowlisted algorithm, trusted key source, `iss`, `aud`, `exp`/`nbf`, type | CWE-347 · ASVS V9.1.1 · ASVS V9.1.2 · ASVS V9.1.3 · ASVS V9.2.1 · ASVS V9.2.3 · A04:2025 |
| ☐ | SCP-AUTH-37 | † OAuth/OIDC: authorization code + PKCE, exact redirect-URI match, `state`/`nonce`, minimal scopes, audience-checked ID token | ASVS V10.2.1 · ASVS V10.4.1 · ASVS V10.2.3 · ASVS V10.5.4 |
| ☐ | SCP-AUTH-38 | † Don't use email as an authentication factor; avoid SMS/PSTN OTP for high-assurance flows | ASVS V6.3.6 · ASVS V6.6.1 |
| ☐ | SCP-AUTH-39 | † OTP/out-of-band codes: CSPRNG, single-use, short-lived, rate-limited, bound to the original request | CWE-307 · ASVS V6.5.1 · ASVS V6.5.5 · ASVS V6.6.2 · ASVS V6.6.3 |
| ☐ | SCP-AUTH-40 | † Federated login: verify assertion signatures; process each SAML assertion only once | CWE-347 · ASVS V6.8.2 · ASVS V6.8.3 |

## 4. Session Management (SESS)
Deep dive: [sessions-tokens](../domains/sessions-tokens.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-SESS-01 | Use the framework's session management; accept only session IDs the server issued | CWE-384 · ASVS V7.2.1 · ASVS V7.2.2 |
| ☐ | SCP-SESS-02 | Create session identifiers only on the server | CWE-384 · ASVS V7.2.1 |
| ☐ | SCP-SESS-03 | Session IDs come from a CSPRNG with ≥128 bits of entropy | CWE-330 · CWE-331 · ASVS V7.2.3 · A04:2025 |
| ☐ | SCP-SESS-04 | Restrict cookie `Domain`/`Path`; prefer the `__Host-` prefix | ASVS V3.3.3 |
| ☐ | SCP-SESS-05 | Logout invalidates the session server-side and revokes refresh tokens | CWE-1465 · ASVS V7.4.1 · A07:2025 |
| ☐ | SCP-SESS-06 | Logout is reachable from every authenticated page | ASVS V7.4.4 |
| ☐ | SCP-SESS-07 | Idle timeout as short as risk allows | CWE-1463 · ASVS V7.3.1 |
| ☐ | SCP-SESS-08 | Absolute session lifetime enforced even for active sessions; warn users before expiry | CWE-1463 · ASVS V7.3.2 |
| ☐ | SCP-SESS-09 | Issue a new session ID at login and destroy any pre-login session | CWE-384 · ASVS V7.2.4 · A07:2025 |
| ☐ | SCP-SESS-10 | Issue a new session ID on every re-authentication | CWE-384 · ASVS V7.2.4 |
| ☐ | SCP-SESS-11 | ‡ Define the concurrent-session policy and let users view and revoke sessions (SCP said "disallow concurrent logins") | ASVS V7.1.2 · ASVS V7.5.2 |
| ☐ | SCP-SESS-12 | Session IDs never appear in URLs, error messages or logs; only in cookies (or the `Authorization` header for APIs) | CWE-598 · CWE-532 · ASVS V14.2.1 · ASVS V16.2.5 |
| ☐ | SCP-SESS-13 | Protect the server-side session store from other users and processes on the host | CWE-922 |
| ☐ | SCP-SESS-14 | Periodically rotate the session ID during long sessions | |
| ☐ | SCP-SESS-15 | Issue a new session ID when connection security changes; use HTTPS everywhere | CWE-384 · ASVS V3.4.1 |
| ☐ | SCP-SESS-16 | Protect state-changing requests from CSRF: framework anti-CSRF token or non-safelisted header, plus SameSite | CWE-352 · ASVS V3.5.1 · ASVS V3.3.2 · A01:2025 |
| ☐ | SCP-SESS-17 | Per-request tokens or re-confirmation for highly sensitive operations | CWE-352 · ASVS V7.5.3 |
| ☐ | SCP-SESS-18 | Set the `Secure` cookie attribute | CWE-614 · ASVS V3.3.1 · A02:2025 |
| ☐ | SCP-SESS-19 | Set `HttpOnly` unless client script must read the cookie | CWE-1004 · ASVS V3.3.4 · A02:2025 |
| ☐ | SCP-SESS-20 | † Set `SameSite` deliberately per cookie (Lax/Strict for session cookies) | CWE-1275 · ASVS V3.3.2 · A01:2025 |
| ☐ | SCP-SESS-21 | † End all sessions when an account is disabled or deleted; offer "log out other sessions" after a credential change | CWE-1466 · ASVS V7.4.2 · ASVS V7.4.3 |
| ☐ | SCP-SESS-22 | † Self-contained tokens: short `exp`, check type/audience, absolute refresh-token expiry, a revocation path | CWE-1463 · ASVS V9.2.1 · ASVS V9.2.2 · ASVS V10.4.8 |
| ☐ | SCP-SESS-23 | † Don't keep session tokens in `localStorage`/`sessionStorage` when an HttpOnly cookie is possible | CWE-922 · ASVS V14.3.3 |

## 5. Access Control (AC)
Deep dive: [authorization](../domains/authorization.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-AC-01 | Base authorization only on trusted server-side data (session, verified token claims), never on client-sent roles or flags | CWE-807 · CWE-602 · ASVS V8.3.1 · A01:2025 |
| ☐ | SCP-AC-02 | Use one site-wide authorization component (middleware, policy engine), including clients for external authz services | CWE-285 · ASVS V8.2.1 · A01:2025 |
| ☐ | SCP-AC-03 | Access control fails closed | CWE-285 · CWE-636 · ASVS V16.5.3 |
| ☐ | SCP-AC-04 | Deny all access if the security configuration cannot be loaded | CWE-636 |
| ☐ | SCP-AC-05 | Enforce authorization on every request, including AJAX/API, server-side includes, WebSocket messages and background jobs | CWE-862 · ASVS V8.2.1 · A01:2025 |
| ☐ | SCP-AC-06 | Keep privileged logic separate from other code (module, service, or network boundary) | CWE-653 |
| ☐ | SCP-AC-07 | Only authorized users can access files and other resources, including those outside the app's direct control | CWE-552 · CWE-284 · A01:2025 |
| ☐ | SCP-AC-08 | Only authorized users can reach protected URLs (no security by obscurity) | CWE-425 · A01:2025 |
| ☐ | SCP-AC-09 | Only authorized users can call protected functions (function-level authorization) | CWE-862 · CWE-285 · ASVS V8.2.1 · API5:2023 |
| ☐ | SCP-AC-10 | Check ownership/tenant for every object reference (IDOR/BOLA) | CWE-639 · ASVS V8.2.2 · A01:2025 · API1:2023 |
| ☐ | SCP-AC-11 | Only authorized users can access services | CWE-284 · ASVS V8.2.1 |
| ☐ | SCP-AC-12 | Only authorized users can access application data | CWE-284 · ASVS V8.2.2 |
| ☐ | SCP-AC-13 | Restrict access to the user and data attributes and policy data used in access decisions (field-level) | ASVS V8.2.3 · API3:2023 |
| ☐ | SCP-AC-14 | Only authorized users can access security-relevant configuration | CWE-284 |
| ☐ | SCP-AC-15 | Server-side rules match what the UI shows; a hidden button is not a control | CWE-602 · ASVS V8.3.1 |
| ☐ | SCP-AC-16 | If state must live on the client, encrypt it with integrity protection (AEAD/MAC) and verify it server-side | CWE-642 · CWE-565 · CWE-472 · ASVS V11.3.3 · A08:2025 |
| ☐ | SCP-AC-17 | Enforce business-flow order on the server | CWE-841 · ASVS V2.3.1 · A06:2025 |
| ☐ | SCP-AC-18 | Cap transactions per user or device per period, above legitimate need but below automation level | CWE-799 · CWE-770 · ASVS V2.4.1 · API4:2023 · API6:2023 |
| ☐ | SCP-AC-19 | Use `Referer` only as a supplementary check, never as the authorization | CWE-293 |
| ☐ | SCP-AC-20 | Re-validate authorization during long sessions; privilege changes take effect immediately | ASVS V8.3.2 |
| ☐ | SCP-AC-21 | Audit accounts and disable unused ones | |
| ☐ | SCP-AC-22 | Support disabling accounts and ending their sessions when authorization ends | CWE-1464 · ASVS V7.4.2 |
| ☐ | SCP-AC-23 | Give service accounts and external-connection accounts least privilege | CWE-250 · ASVS V13.2.2 |
| ☐ | SCP-AC-24 | Document the access-control policy: roles, function, data and field rules | ASVS V8.1.1 · ASVS V8.1.2 · SSDF PO.1.2 |
| ☐ | SCP-AC-25 | † Multi-tenant: take the tenant from the session and enforce it in every query (or DB row-level security) | CWE-639 · ASVS V8.4.1 |
| ☐ | SCP-AC-26 | † Deny by default: a new route or endpoint needs an explicit permission; cover with authz regression tests | ASVS V8.2.1 · SSDF PW.8.2 |
| ☐ | SCP-AC-27 | † Admin interfaces: multiple layers (separate network/hostname, MFA, IP allowlist) | ASVS V8.4.2 |
| ☐ | SCP-AC-28 | † Block mass assignment: bind only allowlisted fields (DTOs, `fields=`, strong params) | CWE-915 · ASVS V15.3.3 · A08:2025 · API3:2023 |
| ☐ | SCP-AC-29 | † CORS: allowlist exact origins; never reflect `Origin` together with credentials; no `null` origin | CWE-942 · ASVS V3.4.2 · A02:2025 |

## 6. Cryptographic Practices (CRY)
Deep dive: [cryptography](../domains/cryptography.md) · [secrets](../domains/secrets.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-CRY-01 | Run crypto that protects secrets from the user on a trusted system (server, HSM, secure enclave); never ship keys to clients | CWE-321 · CWE-602 · A04:2025 |
| ☐ | SCP-CRY-02 | Keep master keys in a KMS/HSM/secrets manager with least-privilege access | CWE-321 · ASVS V13.3.1 · ASVS V13.3.2 · ASVS V13.3.3 |
| ☐ | SCP-CRY-03 | Crypto fails securely: no fallback to plaintext or weaker algorithms; errors reveal no oracle | CWE-636 · CWE-757 · ASVS V11.2.5 |
| ☐ | SCP-CRY-04 | Generate every unguessable value (token, ID, filename, nonce) with a CSPRNG, ≥128 bits; a UUID is not a secret | CWE-330 · CWE-338 · ASVS V11.5.1 · A04:2025 · CERT MSC30-C · CERT MSC02-J |
| ☐ | SCP-CRY-05 | ‡ Use validated crypto modules (FIPS 140-3 where required; SCP cited 140-2) | CWE-327 · ASVS V11.2.1 |
| ☐ | SCP-CRY-06 | Have a documented key lifecycle (generation, storage, rotation, revocation, destruction) and a crypto inventory | ASVS V11.1.1 · ASVS V11.1.2 · ASVS V13.3.4 |
| ☐ | SCP-CRY-07 | † Approved algorithms only: AES-GCM or ChaCha20-Poly1305, SHA-256+; no ECB, DES/3DES, RC4, MD5 or SHA-1 for security | CWE-327 · CWE-328 · ASVS V11.3.1 · ASVS V11.3.2 · ASVS V11.4.1 · A04:2025 |
| ☐ | SCP-CRY-08 | † Use authenticated encryption; never reuse a nonce/IV with the same key | CWE-323 · CWE-329 · ASVS V11.3.3 · ASVS V11.3.4 |
| ☐ | SCP-CRY-09 | † Use high-level, vetted libraries (libsodium, Tink, platform crypto); never invent crypto | CWE-327 · ASVS V11.2.1 |
| ☐ | SCP-CRY-10 | † Compare MACs, tokens and hashes in constant time | CWE-208 · ASVS V11.2.4 |
| ☐ | SCP-CRY-11 | † ≥128-bit security strength; design for crypto agility (post-quantum migration) | CWE-326 · ASVS V11.2.2 · ASVS V11.2.3 |
| ☐ | SCP-CRY-12 | † Never hard-code keys or secrets; load them from a secret store at runtime | CWE-798 · CWE-321 · ASVS V13.3.1 · A07:2025 · CERT MSC41-C · CERT MSC03-J |
| ☐ | SCP-CRY-13 | † Derive keys with an approved KDF (HKDF for keys; Argon2id/scrypt/PBKDF2 for passwords) | CWE-916 · ASVS V11.4.4 |

## 7. Error Handling & Logging (LOG)
Deep dive: [logging-errors](../domains/logging-errors.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-LOG-01 | Error responses disclose no system details, session IDs or account information | CWE-209 · ASVS V16.5.1 · A10:2025 |
| ☐ | SCP-LOG-02 | Error handlers never show stack traces or debug output; debug mode off in production | CWE-209 · CWE-215 · ASVS V13.4.2 · A10:2025 |
| ☐ | SCP-LOG-03 | Return generic error messages and custom error pages | CWE-209 · ASVS V16.5.1 |
| ☐ | SCP-LOG-04 | The app handles its own errors with a last-resort handler; it doesn't rely on server config | CWE-248 · CWE-755 · ASVS V16.5.4 · A10:2025 |
| ☐ | SCP-LOG-05 | Release memory and resources on every error path | CWE-401 · CWE-404 · ASVS V1.4.3 · CERT ERR57-CPP |
| ☐ | SCP-LOG-06 | Error handling in security controls denies by default | CWE-636 · ASVS V16.5.3 · A10:2025 |
| ☐ | SCP-LOG-07 | Implement logging on a trusted system (server side) | |
| ☐ | SCP-LOG-08 | Log both success and failure of specified security events | CWE-778 · ASVS V16.3.1 · ASVS V16.3.3 · A09:2025 |
| ☐ | SCP-LOG-09 | Every log entry says when, where, who and what | CWE-778 · ASVS V16.2.1 |
| ☐ | SCP-LOG-10 | Neutralize untrusted data in logs (encode CR/LF, structured logging) so it can't forge entries or execute in viewers | CWE-117 · ASVS V16.4.1 · A09:2025 · CERT IDS03-J |
| ☐ | SCP-LOG-11 | Only authorized people can read logs; logs cannot be modified | ASVS V16.4.2 |
| ☐ | SCP-LOG-12 | Route all logging through one logging library or wrapper | |
| ☐ | SCP-LOG-13 | Never log passwords, tokens, session IDs, keys or unmasked PII; mask by data classification | CWE-532 · ASVS V16.2.5 · A09:2025 · CERT FIO13-J |
| ☐ | SCP-LOG-14 | Logs feed an analysis and alerting system on a separate host (SIEM) | ASVS V16.4.3 · A09:2025 |
| ☐ | SCP-LOG-15 | Log input-validation failures | ASVS V16.3.3 |
| ☐ | SCP-LOG-16 | Log all authentication attempts, especially failures | CWE-778 · ASVS V16.3.1 |
| ☐ | SCP-LOG-17 | Log access-control failures | CWE-778 · ASVS V16.3.2 |
| ☐ | SCP-LOG-18 | Log apparent tampering, including unexpected changes to state data | ASVS V16.3.3 |
| ☐ | SCP-LOG-19 | Log attempts to use invalid or expired session tokens | CWE-778 |
| ☐ | SCP-LOG-20 | Log system exceptions | ASVS V16.3.4 |
| ☐ | SCP-LOG-21 | Log administrative actions, including security-configuration changes | CWE-778 · ASVS V16.3.3 |
| ☐ | SCP-LOG-22 | Log backend TLS connection failures | ASVS V16.3.4 |
| ☐ | SCP-LOG-23 | Log cryptographic module failures | ASVS V16.3.4 |
| ☐ | SCP-LOG-24 | Protect log integrity (hash chaining, append-only or WORM storage) | ASVS V16.4.2 |
| ☐ | SCP-LOG-25 | † Use synchronized UTC timestamps in security logs | ASVS V16.2.2 |
| ☐ | SCP-LOG-26 | † Never swallow exceptions or ignore return values in security-relevant code | CWE-390 · CWE-252 · CWE-754 · A10:2025 · CERT ERR33-C · CERT ERR00-J |
| ☐ | SCP-LOG-27 | † Stay secure when a dependency fails (timeouts, circuit breakers, no fail-open) | CWE-703 · ASVS V16.5.2 · A10:2025 |

## 8. Data Protection (DP)
Deep dive: [privacy-data-protection](../domains/privacy-data-protection.md) · [secrets](../domains/secrets.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-DP-01 | Least privilege: users get only the functions, data and system information their task needs | CWE-272 · ASVS V8.2.2 |
| ☐ | SCP-DP-02 | Protect cached and temporary copies of sensitive data and purge them as soon as they're not needed | CWE-524 · CWE-459 · ASVS V14.2.2 |
| ☐ | SCP-DP-03 | Encrypt highly sensitive stored data (field-level AEAD), including on the server | CWE-311 · CWE-312 · ASVS V14.2.4 |
| ☐ | SCP-DP-04 | Users cannot download server-side source (`.git`, backups, source maps, `.env`) | CWE-540 · CWE-538 · ASVS V13.4.1 · A01:2025 |
| ☐ | SCP-DP-05 | Never store passwords, connection strings or keys on the client, including JS bundles and compiled/mobile apps | CWE-312 · CWE-798 · ASVS V14.3.3 · MASVS-STORAGE-1 |
| ☐ | SCP-DP-06 | Strip comments that reveal internals from user-accessible code | CWE-615 · A01:2025 |
| ☐ | SCP-DP-07 | Remove unneeded documentation; don't expose internal API docs or monitoring endpoints | ASVS V13.4.5 · API9:2023 |
| ☐ | SCP-DP-08 | No sensitive data in GET parameters or URLs | CWE-598 · ASVS V14.2.1 |
| ☐ | SCP-DP-09 | ‡ Disable autocomplete on sensitive non-credential fields; still allow password managers on login fields (ASVS V6.2.7) | ASVS V6.2.7 |
| ☐ | SCP-DP-10 | Send `Cache-Control: no-store` on sensitive responses | CWE-525 · ASVS V14.3.2 · A06:2025 |
| ☐ | SCP-DP-11 | Support deleting sensitive data when it's no longer needed (retention policy) | ASVS V14.2.7 |
| ☐ | SCP-DP-12 | Access-control server-side sensitive data, including caches and temp files | CWE-732 · CWE-276 · A01:2025 |
| ☐ | SCP-DP-13 | † Classify sensitive data and document the protection required at each level | ASVS V14.1.1 · ASVS V14.1.2 |
| ☐ | SCP-DP-14 | † Return only the fields needed (explicit serializers); no internal objects in responses | CWE-213 · CWE-200 · ASVS V14.2.6 · ASVS V15.3.1 · API3:2023 |
| ☐ | SCP-DP-15 | † Don't send sensitive data to third-party trackers or analytics | CWE-359 · ASVS V14.2.3 |
| ☐ | SCP-DP-16 | † Clear authenticated data from client storage at logout | CWE-922 · ASVS V14.3.1 |
| ☐ | SCP-DP-17 | † Strip metadata (EXIF/GPS, author) from user-uploaded files unless needed | ASVS V14.2.8 |

## 9. Communication Security (COM)
Deep dive: [cryptography](../domains/cryptography.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-COM-01 | Encrypt all sensitive traffic with TLS (prefer all traffic); add message-level encryption where needed | CWE-319 · ASVS V12.2.1 · ASVS V12.3.1 · A04:2025 |
| ☐ | SCP-COM-02 | Certificates are valid, match the hostname, are unexpired and serve the full chain | CWE-295 · CWE-297 · ASVS V12.2.2 · A07:2025 |
| ☐ | SCP-COM-03 | A failed TLS connection never falls back to an insecure one | CWE-757 · A04:2025 |
| ☐ | SCP-COM-04 | Serve all authenticated content over TLS only (HSTS) | CWE-319 · ASVS V12.2.1 · ASVS V3.4.1 |
| ☐ | SCP-COM-05 | Use TLS to external systems that handle sensitive data or functions | CWE-319 · ASVS V12.3.1 |
| ☐ | SCP-COM-06 | Use one standard TLS stack configured for TLS 1.2+ (prefer 1.3) and strong cipher suites | CWE-326 · CWE-327 · ASVS V12.1.1 · ASVS V12.1.2 |
| ☐ | SCP-COM-07 | Specify the character encoding on every connection (`Content-Type: …; charset=utf-8`) | ASVS V4.1.1 |
| ☐ | SCP-COM-08 | Keep sensitive parameters out of `Referer` (`Referrer-Policy`) when linking to external sites | CWE-598 · ASVS V3.4.5 |
| ☐ | SCP-COM-09 | † Never disable certificate validation in clients (`verify=False`, `InsecureSkipVerify`, trust-all managers) | CWE-295 · ASVS V12.3.2 · A07:2025 |
| ☐ | SCP-COM-10 | † HSTS with `max-age` ≥ 31536000 and `includeSubDomains` | CWE-319 · ASVS V3.4.1 |
| ☐ | SCP-COM-11 | † Service-to-service traffic uses TLS/mTLS with trusted certificates | ASVS V12.3.3 · ASVS V12.3.4 · ASVS V12.1.3 |
| ☐ | SCP-COM-12 | † WebSockets: `wss://` only; check `Origin` on the handshake | CWE-1385 · ASVS V4.4.1 · ASVS V4.4.2 |

## 10. System Configuration (CFG)
Deep dive: [iac-containers-cloud](../domains/iac-containers-cloud.md) · [supply-chain](../domains/supply-chain.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-CFG-01 | Run the latest approved versions of servers, frameworks and components | CWE-1104 · ASVS V15.2.1 · A03:2025 · SSDF PW.4.1 |
| ☐ | SCP-CFG-02 | Apply all security patches for the versions in use (automated update PRs) | CWE-1395 · ASVS V15.2.1 · A03:2025 · SSDF RV.2.2 |
| ☐ | SCP-CFG-03 | Turn off directory listings | CWE-548 · ASVS V13.4.3 · A01:2025 |
| ☐ | SCP-CFG-04 | Run web servers, processes and service accounts with least privilege (non-root) | CWE-250 · ASVS V13.2.2 |
| ☐ | SCP-CFG-05 | Fail securely when exceptions occur | CWE-636 · ASVS V16.5.3 · A10:2025 |
| ☐ | SCP-CFG-06 | Remove all unnecessary functionality and files | ASVS V15.2.3 · SSDF PW.9.1 |
| ☐ | SCP-CFG-07 | Remove test code and non-production features before deploying | CWE-489 · ASVS V15.2.3 · A02:2025 |
| ☐ | SCP-CFG-08 | Don't reveal private paths in `robots.txt`; it is not access control | CWE-200 |
| ☐ | SCP-CFG-09 | Define which HTTP methods each route supports | ASVS V4.1.4 |
| ☐ | SCP-CFG-10 | Disable unneeded methods (TRACE, WebDAV); require strong auth for any file-handling method | CWE-650 · ASVS V13.4.4 · ASVS V4.1.4 |
| ☐ | SCP-CFG-11 | All components parse HTTP versions consistently (no request smuggling or desync) | CWE-444 · ASVS V4.2.1 · A06:2025 |
| ☐ | SCP-CFG-12 | Strip OS, server and framework versions from response headers (`Server`, `X-Powered-By`) | CWE-497 · ASVS V13.4.6 · A01:2025 |
| ☐ | SCP-CFG-13 | Keep security configuration in human-readable, auditable form (config-as-code) | SSDF PW.9.1 |
| ☐ | SCP-CFG-14 | Keep an asset/component inventory (SBOM) | ASVS V15.1.2 · A03:2025 · SSDF PS.3.2 |
| ☐ | SCP-CFG-15 | Isolate dev and test environments from production; restrict access to them | SSDF PO.5.1 |
| ☐ | SCP-CFG-16 | Manage changes to code and config in every environment through change control (VCS, reviewed PRs) | SSDF PS.1.1 |
| ☐ | SCP-CFG-17 | † Secure by default: debug off, TLS on, secure cookie flags, no sample or admin features enabled | CWE-1188 · ASVS V13.4.2 · A02:2025 · SSDF PW.9.2 |
| ☐ | SCP-CFG-18 | † No default credentials in config, images or connection settings | CWE-1392 · ASVS V13.2.3 · A07:2025 |
| ☐ | SCP-CFG-19 | † No admin, debug, actuator or monitoring endpoints exposed publicly | ASVS V13.4.5 · API8:2023 |
| ☐ | SCP-CFG-20 | † Inject secrets at runtime from a secrets manager; never commit them to config files | CWE-798 · CWE-260 · ASVS V13.3.1 · A02:2025 |
| ☐ | SCP-CFG-21 | † Web tier serves only intended file extensions (blocks `.git`, `.env`, `*.bak`) | CWE-538 · ASVS V13.4.7 · ASVS V13.4.1 |
| ☐ | SCP-CFG-22 | † Allowlist outbound destinations (egress control) | CWE-918 · ASVS V13.2.4 · ASVS V13.2.5 |

## 11. Database Security (DB)
Deep dive: [sql](../languages/sql.md) · [input-validation-injection](../domains/input-validation-injection.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-DB-01 | Use strongly typed parameterized queries; ORM calls without string-built SQL | CWE-89 · ASVS V1.2.4 · A05:2025 · CERT IDS00-J |
| ☐ | SCP-DB-02 | Validate input and handle metacharacters; if validation fails, don't run the query | CWE-89 · CWE-20 · A05:2025 |
| ☐ | SCP-DB-03 | Convert values to strong types (int, UUID, date) before they reach a query | CWE-704 · ASVS V15.3.5 |
| ☐ | SCP-DB-04 | Connect to the database with the lowest privilege that works | CWE-250 · ASVS V13.2.2 |
| ☐ | SCP-DB-05 | Use strong, unique, rotated database credentials | CWE-1391 · A07:2025 |
| ☐ | SCP-DB-06 | No hard-coded connection strings; keep them encrypted in a secrets manager or protected config | CWE-798 · CWE-260 · ASVS V13.3.1 |
| ☐ | SCP-DB-07 | Where it fits, use stored procedures so base-table permissions can be removed (dynamic SQL inside a procedure is still injectable) | |
| ☐ | SCP-DB-08 | Close connections promptly (pooling, `with`/`using`/`defer`) | CWE-404 · CWE-772 |
| ☐ | SCP-DB-09 | Change default DB admin passwords; use strong passphrases or MFA for admins | CWE-1393 · A07:2025 |
| ☐ | SCP-DB-10 | Turn off unneeded DB features (`xp_cmdshell`, unused UDFs, `LOAD DATA LOCAL`) | |
| ☐ | SCP-DB-11 | Remove default vendor content (sample schemas, test DBs) | |
| ☐ | SCP-DB-12 | Disable unneeded default DB accounts | CWE-1392 |
| ☐ | SCP-DB-13 | Use separate credentials for each trust level (app user, read-only, admin, migrations) | CWE-250 |
| ☐ | SCP-DB-14 | † NoSQL: block operator injection (`$where`, `$ne`); type-check query values | CWE-943 · ASVS V1.2.4 |
| ☐ | SCP-DB-15 | † Dynamic identifiers (ORDER BY column, table names) only via allowlist mapping | CWE-89 · ASVS V1.2.4 |
| ☐ | SCP-DB-16 | † Use TLS with certificate verification for DB connections | CWE-319 · CWE-295 · ASVS V12.3.1 |

## 12. File Management (FILE)
Deep dive: [file-handling](../domains/file-handling.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-FILE-01 | Never pass user data to dynamic `include`/`require`/`import`/template loaders | CWE-98 · CWE-829 · ASVS V5.3.2 · A05:2025 |
| ☐ | SCP-FILE-02 | Require authentication before accepting uploads | CWE-306 |
| ☐ | SCP-FILE-03 | Allow only the file types the business needs (extension + content allowlist) | CWE-434 · ASVS V5.2.2 · A06:2025 |
| ☐ | SCP-FILE-04 | Check file type by content (magic bytes or parse), not extension or `Content-Type` | CWE-434 · ASVS V5.2.2 |
| ☐ | SCP-FILE-05 | Store uploads outside the web root/app context (object storage or DB) | CWE-434 · CWE-552 · ASVS V5.3.1 |
| ☐ | SCP-FILE-06 | Block uploads the server could execute or render as active content (`.php`, `.jsp`, `.html`, inline SVG) | CWE-434 · ASVS V5.3.1 |
| ☐ | SCP-FILE-07 | No execute permission on upload directories | CWE-434 · ASVS V5.3.1 |
| ☐ | SCP-FILE-08 | ‡ Isolate upload storage (separate `noexec` volume, chroot or container; SCP said "UNIX mount/chroot") | ASVS V5.3.1 |
| ☐ | SCP-FILE-09 | For existing files, allowlist names and types; reject anything else or fall back to a fixed default | CWE-22 · CWE-73 · ASVS V5.3.2 · A01:2025 |
| ☐ | SCP-FILE-10 | No user data in redirects; if unavoidable, allow only validated relative paths or allowlisted hosts | CWE-601 · ASVS V3.7.2 · A01:2025 |
| ☐ | SCP-FILE-11 | Map index values to predefined paths instead of accepting paths | CWE-22 · CWE-73 · ASVS V5.3.2 |
| ☐ | SCP-FILE-12 | Never send absolute file paths to the client | CWE-200 · CWE-209 |
| ☐ | SCP-FILE-13 | Application files and resources are read-only at runtime | CWE-732 · A01:2025 |
| ☐ | SCP-FILE-14 | Scan uploads for malware | ASVS V5.4.3 |
| ☐ | SCP-FILE-15 | † Resolve the canonical path (following symlinks) and check it stays inside the base directory | CWE-22 · CWE-59 · ASVS V5.3.2 · A01:2025 · CERT FIO16-J |
| ☐ | SCP-FILE-16 | † Archives: cap uncompressed size and entry count, reject `../` entries (zip slip) and symlinks | CWE-409 · CWE-22 · ASVS V5.2.3 · ASVS V5.2.5 · ASVS V5.3.3 · CERT IDS04-J |
| ☐ | SCP-FILE-17 | † Cap upload size, per-user quota and image pixel dimensions | CWE-400 · CWE-770 · ASVS V5.2.1 · ASVS V5.2.4 · ASVS V5.2.6 |
| ☐ | SCP-FILE-18 | † Generate stored filenames server-side; serve downloads as `attachment` with `nosniff` | CWE-73 · ASVS V5.3.2 · ASVS V5.4.1 · ASVS V5.4.2 |
| ☐ | SCP-FILE-19 | † Create temp files with secure APIs (`mkstemp`, `tempfile`, `Files.createTempFile`) and 0600 permissions | CWE-378 · CWE-379 |
| ☐ | SCP-FILE-20 | † Avoid TOCTOU: open first, then `fstat` the handle; use `O_NOFOLLOW`/`openat` | CWE-367 · ASVS V15.4.2 · CERT FIO45-C · CERT POS35-C |

## 13. Memory Management (MEM)
Deep dive: [memory-safety](../domains/memory-safety.md) · [c-cpp](../languages/c-cpp.md) · [rust](../languages/rust.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-MEM-01 | Bounds-check every length and index that comes from untrusted data | CWE-129 · CWE-20 · CERT ARR30-C |
| ☐ | SCP-MEM-02 | Size buffers from the destination (`sizeof dst`), not the source; double-check allocation size | CWE-120 · CWE-131 · CERT MEM35-C · CERT ARR38-C |
| ☐ | SCP-MEM-03 | `strncpy` may not NUL-terminate: terminate explicitly or use `snprintf`/`strlcpy` | CWE-170 · CERT STR31-C · CERT STR32-C |
| ☐ | SCP-MEM-04 | Check boundaries in loops; never write past the allocation (watch off-by-one) | CWE-787 · CWE-193 · CERT ARR30-C |
| ☐ | SCP-MEM-05 | Truncate input to a sane length before copy or concat functions | CWE-120 · ASVS V1.4.1 |
| ☐ | SCP-MEM-06 | Close resources explicitly (RAII, try-with-resources, `defer`, `using`); don't rely on GC | CWE-404 · CWE-772 · ASVS V1.4.3 · CERT FIO42-C · CERT FIO51-CPP |
| ☐ | SCP-MEM-07 | Use non-executable stacks plus ASLR/PIE, stack protector, RELRO and `_FORTIFY_SOURCE` | SSDF PW.6.2 |
| ☐ | SCP-MEM-08 | Ban known-dangerous functions (`gets`, `strcpy`, `strcat`, `sprintf`, `printf` with a non-constant format) | CWE-676 · CWE-242 · CWE-134 · CERT FIO30-C |
| ☐ | SCP-MEM-09 | Free memory exactly once on every exit path; avoid use-after-free (RAII/smart pointers; NULL after free) | CWE-401 · CWE-415 · CWE-416 · ASVS V1.4.3 · CERT MEM30-C · CERT MEM31-C · CERT MEM50-CPP |
| ☐ | SCP-MEM-10 | † Write new code in a memory-safe language where feasible; isolate and justify `unsafe`/native blocks | CWE-119 |
| ☐ | SCP-MEM-11 | † Check for integer overflow before size arithmetic and allocation | CWE-190 · CWE-680 · ASVS V1.4.2 · CERT INT30-C · CERT INT32-C |
| ☐ | SCP-MEM-12 | † Check pointers for NULL and initialize memory before reading | CWE-476 · CWE-457 · CWE-908 · A10:2025 · CERT EXP33-C · CERT EXP34-C |
| ☐ | SCP-MEM-13 | † Fuzz parsers and run sanitizers (ASan, UBSan, MSan) in CI | CWE-787 · CWE-125 · SSDF PW.8.2 |
| ☐ | SCP-MEM-14 | † Format strings are always constants | CWE-134 · ASVS V1.3.10 · CERT FIO30-C · CERT FIO47-C |

## 14. General Coding Practices (GEN)
Deep dive: [deserialization-parsers](../domains/deserialization-parsers.md) · [ssrf](../domains/ssrf.md) · [business-logic-races](../domains/business-logic-races.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-GEN-01 | Use tested, approved managed code and libraries for common tasks instead of new unmanaged code | SSDF PW.4.1 · SSDF PW.4.2 |
| ☐ | SCP-GEN-02 | Use task-specific APIs for OS tasks; never launch a shell (`system()`, `shell=True`, backticks) | CWE-78 · ASVS V1.2.5 · A05:2025 · CERT ENV33-C · CERT IDS07-J |
| ☐ | SCP-GEN-03 | Verify checksums or signatures of interpreted code, libraries, executables and config (lockfile hashes, SRI) | CWE-494 · CWE-353 · ASVS V3.6.1 · A08:2025 · SSDF PW.4.4 |
| ☐ | SCP-GEN-04 | Use locking or synchronization so simultaneous requests can't race | CWE-362 · ASVS V15.4.1 · A06:2025 |
| ☐ | SCP-GEN-05 | Protect shared variables and resources from concurrent access | CWE-362 · CWE-667 · ASVS V15.4.1 · ASVS V15.4.3 · CERT CON43-C |
| ☐ | SCP-GEN-06 | Initialize every variable and data store before first use | CWE-457 · CWE-665 · CERT EXP33-C |
| ☐ | SCP-GEN-07 | If elevated privileges are needed, raise them as late as possible, drop them as early as possible, and verify the drop | CWE-250 · CWE-271 · CWE-273 · CERT POS36-C · CERT POS37-C |
| ☐ | SCP-GEN-08 | Know your numeric model: overflow, truncation, signedness, casts, NaN, float precision (use decimal for money) | CWE-190 · CWE-197 · CWE-681 · CWE-682 · ASVS V1.4.2 · CERT INT31-C · CERT NUM04-J |
| ☐ | SCP-GEN-09 | No user data in dynamic execution (`eval`, `exec`, `Function()`, SpEL/OGNL/EL, reflection by name) | CWE-94 · CWE-95 · CWE-470 · CWE-917 · ASVS V1.3.2 · A05:2025 · CERT IDS35-PL |
| ☐ | SCP-GEN-10 | Users cannot generate or alter code (no unsandboxed user scripts or plugins) | CWE-94 · A05:2025 |
| ☐ | SCP-GEN-11 | Review every third-party component for business need and safe behavior before adding it | CWE-1357 · CWE-1104 · ASVS V15.1.4 · A03:2025 · SSDF PW.4.4 |
| ☐ | SCP-GEN-12 | Safe updates: sign code, verify signatures in the update client, transport over TLS | CWE-494 · A08:2025 · SSDF PS.2.1 |
| ☐ | SCP-GEN-13 | † Never deserialize untrusted data with native object serializers (pickle, `ObjectInputStream`, `BinaryFormatter`, `unserialize`, unsafe YAML) | CWE-502 · ASVS V1.5.2 · A08:2025 · CERT SER12-J |
| ☐ | SCP-GEN-14 | † XML parsers: disable DTDs and external entities | CWE-611 · CWE-776 · ASVS V1.5.1 · A02:2025 · CERT IDS17-J |
| ☐ | SCP-GEN-15 | † All components parse the same data the same way (duplicate JSON keys, Unicode, numbers) | CWE-436 · ASVS V1.5.3 · A06:2025 |
| ☐ | SCP-GEN-16 | † SSRF: allowlist destinations, block private, link-local and metadata IPs after DNS resolution, don't follow redirects | CWE-918 · ASVS V1.3.6 · ASVS V15.3.2 · A01:2025 · API7:2023 |
| ☐ | SCP-GEN-17 | † Use strict equality and type checks in security decisions (no loose `==` in PHP/JS) | CWE-697 · ASVS V15.3.5 |
| ☐ | SCP-GEN-18 | † Bound resources: timeouts, max body size, pagination caps, bounded loops and recursion | CWE-400 · CWE-770 · CWE-834 · ASVS V15.2.2 · API4:2023 |
| ☐ | SCP-GEN-19 | † Trust `X-Forwarded-*` only from configured proxies | CWE-348 · ASVS V15.3.4 · ASVS V4.1.3 |

## 15. API Security (API)
Deep dive: [api-security](../domains/api-security.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-API-01 | † Check object-level authorization on every endpoint that takes an object ID | CWE-639 · ASVS V8.2.2 · API1:2023 |
| ☐ | SCP-API-02 | † Authenticate every non-public endpoint; rate-limit auth and token endpoints | CWE-287 · CWE-307 · ASVS V6.3.1 · API2:2023 |
| ☐ | SCP-API-03 | † Property level: explicit response schemas (no excessive data) and allowlisted writable fields (no mass assignment) | CWE-213 · CWE-915 · ASVS V8.2.3 · ASVS V15.3.1 · ASVS V15.3.3 · API3:2023 |
| ☐ | SCP-API-04 | † Limit rate, payload size, page size, timeouts, query cost and paid third-party usage | CWE-770 · CWE-400 · ASVS V2.4.1 · ASVS V15.2.2 · API4:2023 |
| ☐ | SCP-API-05 | † Function-level authorization on admin and privileged endpoints and methods | CWE-285 · CWE-862 · ASVS V8.2.1 · API5:2023 |
| ☐ | SCP-API-06 | † Protect sensitive business flows (checkout, signup, posting) from automated abuse | CWE-799 · ASVS V2.4.1 · ASVS V2.4.2 · API6:2023 |
| ☐ | SCP-API-07 | † Any URL fetched from client input goes through SSRF controls (SCP-GEN-16) | CWE-918 · ASVS V1.3.6 · API7:2023 |
| ☐ | SCP-API-08 | † Harden configuration: CORS, security headers, error verbosity, allowed methods, TLS | CWE-942 · ASVS V3.4.2 · ASVS V4.1.4 · API8:2023 |
| ☐ | SCP-API-09 | † Keep an inventory (OpenAPI) of every endpoint and version; retire old ones; no shadow or debug APIs in prod | ASVS V13.4.5 · API9:2023 |
| ☐ | SCP-API-10 | † Treat third-party API responses as untrusted: validate, use TLS, set timeouts, don't follow redirects blindly | CWE-20 · ASVS V15.3.2 · API10:2023 |
| ☐ | SCP-API-11 | † GraphQL: depth and cost limits, introspection off in prod (unless public), authorization in every resolver | CWE-770 · ASVS V4.3.1 · ASVS V4.3.2 |
| ☐ | SCP-API-12 | † Validate request `Content-Type`; responses carry the correct `Content-Type` | ASVS V4.1.1 |
| ☐ | SCP-API-13 | † Webhooks: verify the HMAC/signature and timestamp; reject replays | CWE-345 · CWE-294 · ASVS V4.1.5 |
| ☐ | SCP-API-14 | † WebSocket/gRPC/streams: authenticate the connection and authorize each message | CWE-1385 · ASVS V4.4.2 · ASVS V4.4.3 |

## 16. Software Supply Chain (SUP)
Deep dive: [supply-chain](../domains/supply-chain.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-SUP-01 | † Commit lockfiles with integrity hashes; install in frozen mode (`npm ci`, `pip --require-hashes`, `go.sum`) | CWE-494 · A03:2025 · A08:2025 · SSDF PW.4.4 |
| ☐ | SCP-SUP-02 | † Resolve packages only from the expected registry; prevent dependency confusion (scopes, private registry rules) | ASVS V15.2.4 · A03:2025 |
| ☐ | SCP-SUP-03 | † Vet new dependencies: maintained, reputable, right license, not typosquatted, and **verify AI-suggested packages exist** | CWE-1104 · CWE-1357 · ASVS V15.1.4 · A03:2025 · SSDF PW.4.1 · SSDF PW.4.4 |
| ☐ | SCP-SUP-04 | † Run SCA in CI and fix known-vulnerable dependencies within the documented SLA | CWE-1395 · ASVS V15.1.1 · ASVS V15.2.1 · A03:2025 · SSDF RV.1.1 · SSDF RV.2.2 |
| ☐ | SCP-SUP-05 | † Generate an SBOM (CycloneDX/SPDX) for every release | ASVS V15.1.2 · A03:2025 · SSDF PS.3.2 |
| ☐ | SCP-SUP-06 | † Sign release artifacts and publish provenance (Sigstore, SLSA); verify both before deploy | CWE-494 · CWE-345 · A08:2025 · SSDF PS.2.1 |
| ☐ | SCP-SUP-07 | † Keep dependencies minimal; remove unused ones | A03:2025 · SSDF PW.4.1 |
| ☐ | SCP-SUP-08 | † Browser third-party scripts: self-host, or use SRI plus CSP; keep an inventory of payment-page scripts | CWE-829 · CWE-830 · ASVS V3.6.1 · A08:2025 |
| ☐ | SCP-SUP-09 | † Disable or review package install scripts (`--ignore-scripts`, postinstall hooks) | CWE-506 · A03:2025 |
| ☐ | SCP-SUP-10 | † No unmaintained or end-of-life components | CWE-1104 · ASVS V15.2.1 · A03:2025 |
| ☐ | SCP-SUP-11 | † Protect the source repo: branch protection, required review, no force-push to protected branches | SSDF PS.1.1 |
| ☐ | SCP-SUP-12 | † Archive each release with its SBOM and provenance | SSDF PS.3.1 · SSDF PS.3.2 |
| ☐ | SCP-SUP-13 | Don't propagate obsolete/insecure patterns from legacy code; replace deprecated APIs in touched code | CWE-477 · A03:2025 |
| ☐ | SCP-SUP-14 | New/upgraded components are latest stable, maintained, not deprecated/abandoned, and verified to exist in the expected registry | CWE-1104 · CWE-1357 · ASVS V15.2.4 · A03:2025 |
| ☐ | SCP-SUP-15 | No component with known vulnerabilities, CISA-KEV entries or malicious-package reports; runtimes/frameworks within vendor support | CWE-1395 · CWE-1329 · ASVS V15.2.1 · A03:2025 |

## 17. CI/CD & Build (CICD)
Deep dive: [ci-cd](../domains/ci-cd.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-CICD-01 | † Pipeline tokens are least-privilege (`permissions: contents: read` by default; scoped per job) | CWE-250 · SSDF PO.5.1 |
| ☐ | SCP-CICD-02 | † No secrets in pipeline files or logs; use OIDC short-lived cloud credentials; mask outputs | CWE-798 · CWE-532 · SSDF PO.5.1 |
| ☐ | SCP-CICD-03 | † Pin third-party actions, plugins and images to a commit SHA or digest | CWE-829 · CWE-494 · A08:2025 · SSDF PO.3.2 |
| ☐ | SCP-CICD-04 | † Never run untrusted PR code with secrets or write tokens (`pull_request_target` + head checkout) | CWE-829 · CWE-94 · SSDF PO.5.1 |
| ☐ | SCP-CICD-05 | † Never interpolate event data (PR titles, branch names) into `run:` scripts; pass it via env vars | CWE-78 · CWE-94 · A05:2025 |
| ☐ | SCP-CICD-06 | † Gate merges on SAST, SCA, secret scanning, IaC scanning and tests | SSDF PO.4.1 · SSDF PO.4.2 · SSDF PW.7.2 · SSDF PW.8.2 |
| ☐ | SCP-CICD-07 | † Build on ephemeral, isolated, hardened runners; no self-hosted runners on public repos | SSDF PO.5.1 · SSDF PO.5.2 |
| ☐ | SCP-CICD-08 | † Hermetic/reproducible builds with signed artifacts and provenance | SSDF PS.2.1 · SSDF PW.6.1 |
| ☐ | SCP-CICD-09 | † Turn on compiler/toolchain hardening and warnings-as-errors for security classes | SSDF PW.6.1 · SSDF PW.6.2 |
| ☐ | SCP-CICD-10 | † Protected branches and environments; prod deploys need approval and use separate credentials | SSDF PS.1.1 · SSDF PO.5.1 |
| ☐ | SCP-CICD-11 | † Don't share caches or artifacts between untrusted and trusted workflows | CWE-345 · A08:2025 |
| ☐ | SCP-CICD-12 | † Pipeline-definition changes need CODEOWNERS review and are audit-logged | SSDF PS.1.1 · SSDF PO.3.3 |

## 18. Infrastructure-as-Code, Containers & Cloud (IAC)
Deep dive: [iac-containers-cloud](../domains/iac-containers-cloud.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-IAC-01 | † Containers run as non-root with a read-only root FS, all capabilities dropped, no `privileged`, seccomp on | CWE-250 · SSDF PW.9.1 |
| ☐ | SCP-IAC-02 | † Minimal base images (distroless/slim), pinned by digest and scanned | CWE-1104 · A03:2025 · SSDF PW.4.1 |
| ☐ | SCP-IAC-03 | † No secrets in images, Dockerfiles, build args, committed `.env` or IaC variables; use a secrets manager | CWE-798 · CWE-540 · ASVS V13.3.1 · A07:2025 |
| ☐ | SCP-IAC-04 | † Least-privilege IAM: no `*` actions/resources; one role per workload | CWE-250 · CWE-732 · A01:2025 |
| ☐ | SCP-IAC-05 | † Storage private by default (block public access) and encrypted at rest with managed keys | CWE-732 · CWE-311 · A01:2025 |
| ☐ | SCP-IAC-06 | † Deny-by-default networking: no `0.0.0.0/0` on admin ports or databases; private subnets | CWE-284 · ASVS V13.2.5 |
| ☐ | SCP-IAC-07 | † Enforce IMDSv2 or block the metadata endpoint for workloads that don't need it | CWE-918 · A01:2025 |
| ☐ | SCP-IAC-08 | † Scan IaC and apply policy-as-code in CI (Checkov, tfsec/Trivy, KICS, OPA) | SSDF PW.7.2 · SSDF PO.4.1 |
| ☐ | SCP-IAC-09 | † Kubernetes: least-privilege RBAC, NetworkPolicies, Pod Security Standards "restricted", no hostPath/hostNetwork | CWE-250 |
| ☐ | SCP-IAC-10 | † Cloud audit logging on, retained and tamper-protected | CWE-778 · ASVS V16.4.3 · A09:2025 |
| ☐ | SCP-IAC-11 | † Encrypt remote IaC state and restrict access to it (it contains secrets) | CWE-312 |
| ☐ | SCP-IAC-12 | † Load balancers use TLS with a modern policy and redirect HTTP to HTTPS | CWE-319 · ASVS V12.2.1 |
| ☐ | SCP-IAC-13 | † CPU/memory limits and quotas on every workload | CWE-770 |

## 19. AI/LLM & Agentic Applications (AI)
Deep dive: [ai-llm-apps](../domains/ai-llm-apps.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-AI-01 | † Treat all model input (user text, retrieved docs, web pages, tool results) as untrusted; the prompt is never a security boundary | CWE-1427 · LLM01:2025 |
| ☐ | SCP-AI-02 | † Treat model output as untrusted: validate and encode before rendering, executing (SQL/shell/code) or calling tools | CWE-1426 · CWE-79 · CWE-94 · LLM05:2025 |
| ☐ | SCP-AI-03 | † Least agency: minimal tools, scoped credentials, read-only by default, human approval for irreversible or high-impact actions | CWE-250 · LLM06:2025 |
| ☐ | SCP-AI-04 | † Tools authorize server-side as the end user, not with a privileged agent identity | CWE-862 · CWE-863 · ASVS V8.2.2 · LLM06:2025 |
| ☐ | SCP-AI-05 | † No secrets, credentials or authz rules in system prompts; assume the system prompt leaks | CWE-200 · LLM07:2025 |
| ☐ | SCP-AI-06 | † Minimize and redact sensitive data sent to models and in their outputs; isolate tenants' context | CWE-359 · CWE-200 · LLM02:2025 |
| ☐ | SCP-AI-07 | † RAG/vector stores: enforce per-user/tenant access on retrieval; validate and track provenance of ingested docs | CWE-284 · LLM08:2025 |
| ☐ | SCP-AI-08 | † Model supply chain: verify provenance and hashes, prefer safetensors over pickle, pin versions | CWE-502 · CWE-494 · LLM03:2025 · SSDF PW.4.4 · SSDF PS.1.3 (800-218A) |
| ☐ | SCP-AI-09 | † Training/fine-tuning data: track provenance and check for poisoning before use | LLM04:2025 · SSDF PW.3.1 · SSDF PW.3.2 (800-218A) |
| ☐ | SCP-AI-10 | † Cap tokens, requests, cost, timeouts and agent loop/recursion depth | CWE-770 · CWE-400 · LLM10:2025 |
| ☐ | SCP-AI-11 | † Verify high-stakes outputs (facts, code, package names) before acting; show uncertainty to users | LLM09:2025 |
| ☐ | SCP-AI-12 | † Sandbox model-generated code execution: no secrets, egress allowlist, resource limits, ephemeral | CWE-94 · CWE-250 · LLM05:2025 · LLM06:2025 |
| ☐ | SCP-AI-13 | † Log prompts, tool calls and outputs (redacted) for abuse detection and incident response | CWE-778 · A09:2025 · SSDF RV.1.1 |
| ☐ | SCP-AI-14 | † MCP and tool servers: authenticate them, pin and review tool definitions, treat tool descriptions as untrusted input | LLM01:2025 · LLM03:2025 |

## 20. Mobile (MOB)
Deep dive: [android](../languages/android.md) · [ios-swift](../languages/ios-swift.md) · [cross-platform-mobile](../languages/cross-platform-mobile.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-MOB-01 | † Secrets and tokens only in Keychain/Keystore; nothing sensitive in SharedPreferences, UserDefaults, plain files or external storage | CWE-312 · CWE-922 · MASVS-STORAGE-1 · CERT DRD00 |
| ☐ | SCP-MOB-02 | † No leaks via logs, backups, screenshots/app switcher, clipboard or keyboard cache | CWE-532 · MASVS-STORAGE-2 · CERT DRD04-J |
| ☐ | SCP-MOB-03 | † No API secrets in the app binary; the backend holds them | CWE-798 · MASVS-STORAGE-1 · MASVS-CRYPTO-2 |
| ☐ | SCP-MOB-04 | † Use platform crypto with hardware-backed keys; no insecure defaults (e.g. AES/ECB) | CWE-327 · CWE-321 · MASVS-CRYPTO-1 · MASVS-CRYPTO-2 · CERT DRD17-J |
| ☐ | SCP-MOB-05 | † TLS only: ATS / `cleartextTrafficPermitted=false`; no trust-all or hostname-skip code | CWE-319 · CWE-295 · MASVS-NETWORK-1 · CERT DRD19 |
| ☐ | SCP-MOB-06 | † Pin your own endpoints where risk warrants, with backup pins and a rotation plan | CWE-295 · MASVS-NETWORK-2 |
| ☐ | SCP-MOB-07 | † IPC: explicit intents, `exported=false` unless needed, permission-protected components, validate deep links and URL schemes | CWE-926 · CWE-927 · CWE-939 · MASVS-PLATFORM-1 · CERT DRD16-X · CERT DRD21-J |
| ☐ | SCP-MOB-08 | † WebViews: JS and file access off unless needed, no JS bridge to untrusted content, URL allowlist | CWE-749 · MASVS-PLATFORM-2 · CERT DRD02-J · CERT DRD13 |
| ☐ | SCP-MOB-09 | † Authenticate on the server; bind biometrics to a Keystore/Keychain key, not a boolean result | CWE-287 · CWE-602 · MASVS-AUTH-1 · MASVS-AUTH-2 |
| ☐ | SCP-MOB-10 | † Step-up authentication for sensitive in-app operations | MASVS-AUTH-3 |
| ☐ | SCP-MOB-11 | † Validate all untrusted input: deep links, push payloads, QR codes, files, IPC extras | CWE-20 · MASVS-CODE-4 |
| ☐ | SCP-MOB-12 | † Enforce a minimum OS version and app updates; no SDKs with known vulnerabilities | CWE-1104 · MASVS-CODE-1 · MASVS-CODE-2 · MASVS-CODE-3 |
| ☐ | SCP-MOB-13 | † Release builds are not debuggable and log nothing sensitive | CWE-489 · CERT DRD10-X |
| ☐ | SCP-MOB-14 | † Request minimal permissions; disclose data collection; give users control over their data | MASVS-PRIVACY-1 · MASVS-PRIVACY-3 · MASVS-PRIVACY-4 |
| ☐ | SCP-MOB-15 | † High-risk apps: integrity/attestation (Play Integrity, App Attest) as defense in depth, never the only control | MASVS-RESILIENCE-1 · MASVS-RESILIENCE-2 |
| ☐ | SCP-MOB-16 | † OAuth via the system browser (Custom Tabs, `ASWebAuthenticationSession`) + PKCE, never an embedded WebView | MASVS-AUTH-1 · ASVS V10.2.1 |

## 21. Business Logic & Concurrency (BIZ)
Deep dive: [business-logic-races](../domains/business-logic-races.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-BIZ-01 | † Enforce workflow step order with a server-side state machine | CWE-841 · ASVS V2.3.1 · A06:2025 |
| ☐ | SCP-BIZ-02 | † Document business limits (per-user quotas, amounts, counts) and enforce them | ASVS V2.1.3 · ASVS V2.3.2 · A06:2025 |
| ☐ | SCP-BIZ-03 | † Business operations are atomic transactions: all or nothing | ASVS V2.3.3 |
| ☐ | SCP-BIZ-04 | † Limited resources (stock, seats, balance) use DB locks, constraints or conditional updates to prevent double-spend or double-booking | CWE-362 · CWE-367 · ASVS V2.3.4 · ASVS V15.4.2 · A06:2025 |
| ☐ | SCP-BIZ-05 | † Single-use items (coupons, invites, reset tokens) are consumed atomically; side-effecting endpoints take idempotency keys | CWE-837 · CWE-294 |
| ☐ | SCP-BIZ-06 | † High-value flows need multi-party approval | ASVS V2.3.5 |
| ☐ | SCP-BIZ-07 | † Recompute prices, totals and discounts server-side; check cross-field consistency | CWE-472 · CWE-602 · ASVS V2.2.3 · A06:2025 |
| ☐ | SCP-BIZ-08 | † Reject numeric edge cases: negative quantities, overflow, rounding abuse (use decimal) | CWE-1284 · CWE-682 · ASVS V2.2.1 |
| ☐ | SCP-BIZ-09 | † Anti-automation and realistic human timing on abusable flows | CWE-799 · ASVS V2.4.1 · ASVS V2.4.2 · API6:2023 |
| ☐ | SCP-BIZ-10 | † Lock in a consistent order (no deadlocks); shared objects are thread-safe | CWE-833 · CWE-667 · ASVS V15.4.1 · ASVS V15.4.3 · CERT LCK07-J · CERT CON35-C |
| ☐ | SCP-BIZ-11 | † Threat-model abuse cases for every new flow | A06:2025 · SSDF PW.1.1 |

## 22. Privacy (PRIV)
Deep dive: [privacy-data-protection](../domains/privacy-data-protection.md) · [regulatory](../standards/regulatory.md)

| ☐ | ID | Requirement | Maps to |
|---|---|---|---|
| ☐ | SCP-PRIV-01 | † Data minimization: collect and process only the personal data the purpose needs | ASVS V14.2.6 · MASVS-PRIVACY-1 · GDPR Art. 25(1), Art. 5(1)(c) |
| ☐ | SCP-PRIV-02 | † Privacy by default: most protective settings ship on; optional processing and tracking are opt-in | GDPR Art. 25(2) |
| ☐ | SCP-PRIV-03 | † Enforce retention: TTLs and deletion jobs for personal data, including logs and derived stores | ASVS V14.2.7 · GDPR Art. 5(1)(e) |
| ☐ | SCP-PRIV-04 | † Support data-subject rights: access, export and deletion across primary, derived, cache and index stores | MASVS-PRIVACY-4 · GDPR Art. 15, 17, 20 |
| ☐ | SCP-PRIV-05 | † Pseudonymize or encrypt personal data; keep identifiers apart from attributes | CWE-311 · ASVS V14.2.4 · GDPR Art. 32(1)(a) |
| ☐ | SCP-PRIV-06 | † No personal data in logs, URLs, analytics or error trackers unless needed and masked | CWE-532 · CWE-359 · ASVS V16.2.5 · ASVS V14.2.3 |
| ☐ | SCP-PRIV-07 | † Where consent is the lawful basis, record it with a version and timestamp, and make it revocable | MASVS-PRIVACY-3 · GDPR Art. 7 |
| ☐ | SCP-PRIV-08 | † Tag personal and special-category data in schemas (data inventory) so controls can follow it | ASVS V14.1.1 |
| ☐ | SCP-PRIV-09 | † Send processors (incl. LLM APIs) only the minimal fields needed, under a DPA | ASVS V14.2.3 · LLM02:2025 |
| ☐ | SCP-PRIV-10 | † Breach readiness: logs good enough to scope an incident within the 72-hour GDPR notification window | A09:2025 · GDPR Art. 33 |
| ☐ | SCP-PRIV-11 | † No covert tracking or fingerprinting; use rotating or app-scoped identifiers | CWE-359 · MASVS-PRIVACY-2 |
| ☐ | SCP-PRIV-12 | † Privacy threat-model (LINDDUN) any feature that processes personal data | SSDF PW.1.1 |

## References
- OWASP SCP Quick Reference checklist (source of all un-marked rows): [`../vendor/owasp-scp-quick-reference/v2/en/us/02-checklist/05-checklist.markdown`](../vendor/owasp-scp-quick-reference/v2/en/us/02-checklist/05-checklist.markdown) · https://owasp.org/www-project-secure-coding-practices-quick-reference-guide/
- OWASP ASVS 5.0.0: [`../vendor/owasp-asvs-5.0/5.0/en/`](../vendor/owasp-asvs-5.0/5.0/en/) · https://owasp.org/www-project-application-security-verification-standard/
- OWASP Top 10:2025: [`../vendor/owasp-top10/2025/docs/en/`](../vendor/owasp-top10/2025/docs/en/) · https://owasp.org/Top10/
- OWASP API Security Top 10 2023: [`../vendor/owasp-api-top10-2023/editions/2023/en/`](../vendor/owasp-api-top10-2023/editions/2023/en/) · https://owasp.org/API-Security/
- OWASP Top 10 for LLM Applications 2025: [`../vendor/owasp-llm-top10-2025/2_0_vulns/`](../vendor/owasp-llm-top10-2025/2_0_vulns/) · https://genai.owasp.org/
- OWASP MASVS: [`../vendor/owasp-masvs/controls/`](../vendor/owasp-masvs/controls/) · https://mas.owasp.org/MASVS/
- MITRE CWE List 5.0: https://cwe.mitre.org/ · NIST SP 800-218: https://csrc.nist.gov/pubs/sp/800/218/final · SP 800-218A: https://csrc.nist.gov/pubs/sp/800/218/a/final
- SEI CERT coding standards: https://cmu-sei.github.io/secure-coding-standards/
- Standards index and mapping method: [../standards/README.md](../standards/README.md)

Content derived from OWASP projects (CC BY-SA 4.0). This file is CC BY-SA 4.0.
