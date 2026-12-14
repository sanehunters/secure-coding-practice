# API security (REST, GraphQL, gRPC, WebSocket, webhooks)

Scope: machine-facing interfaces. Organised around the OWASP API Security Top 10 2023, plus protocol-specific rules. Generic authn, authz and injection rules live in their own domain files and are cross-referenced here.

## TL;DR rules
- **API-01** **Object-level authorization** on every handler that takes an ID (→ AUTHZ-03). This is API1:2023, the #1 API risk.
- **API-02** Authenticate every endpoint by default (OAuth 2 bearer, sender-constrained where possible, mTLS for service-to-service). Validate the token's `aud`, `iss`, `exp` and scopes (→ SESS-07).
- **API-03** **Property-level:** bind requests to explicit DTOs (no mass assignment) and return per-role response schemas (no excessive data exposure) (→ AUTHZ-05).
- **API-04** **Limit resource consumption:** rate limits per client, user and IP; maximum page size; maximum body size; timeouts; query cost limits; quotas on expensive operations (SMS, email, AI calls).
- **API-05** **Function-level authorization:** admin and internal operations need explicit permissions per method and route (→ AUTHZ-04).
- **API-06** Protect **sensitive business flows** (signup, checkout, voucher, booking) from automation with per-flow limits and bot detection (→ BIZ rules).
- **API-07** Outbound calls built from input follow the SSRF rules (→ SSRF-01..).
- **API-08** Secure config: TLS only, restrictive CORS, no verbose errors, no debug endpoints, allow-listed HTTP methods, consistent security headers.
- **API-09** Keep an **inventory** of every API, version and environment (OpenAPI/protobuf/GraphQL schema in the repo). Retire old versions; no unprotected staging or "v1" left exposed.
- **API-10** Treat **third-party API responses as untrusted**: validate their schema, bound their size, use TLS and timeouts, and do not follow their redirects blindly.
- **API-11** Validate every request against the **schema** (OpenAPI/JSON Schema/protobuf) at the edge and in the service, and reject unknown fields.
- **API-12** API keys: CSPRNG (≥ 128 bits), prefixed for secret scanning, stored hashed, scoped, expiring, rotatable, never in URLs. Prefer OAuth client credentials or workload identity.
- **API-13** **Idempotency keys** on non-idempotent operations (payments, orders). Store request hash → response; reject the same key with a different body.
- **API-14** GraphQL: depth, complexity and alias limits; persisted queries or an allow-list for first-party clients; introspection off in production; per-field authorization.
- **API-15** Webhooks: **verify the HMAC signature over the raw body** with a constant-time compare, check the timestamp (≤ 5 min), dedupe by event ID, and protect the sender side against SSRF.

## OWASP API Top 10 2023 → controls
| Risk | Don't (insecure) | Do (secure) | Mapping |
|---|---|---|---|
| API1 BOLA | `GET /api/orders/{id}` returns any order | Owner or tenant scoped lookup + policy check; 404 on mismatch | CWE-639 · ASVS 5.0 V8.2.2 · A01:2025 |
| API2 Broken authentication | API keys in query strings; JWT `alg` from the header; no throttle on `/token` | OAuth 2 + PKCE / client credentials; algorithm allow-list; throttling on auth endpoints | CWE-287, CWE-307 · ASVS 5.0 V9.1.2 · A07:2025 |
| API3 BOPLA | `PATCH /users/me` accepts `{"role":"admin"}`; responses return `passwordHash` | Input DTO allow-list; output serializer per role | CWE-915, CWE-213 · ASVS 5.0 V15.3.3, V15.3.1 |
| API4 Unrestricted resource consumption | `?limit=1000000`; unbounded uploads; no timeouts | `limit` ≤ 100 (server-capped); cursor pagination; body caps; per-client rate and cost limits | CWE-770, CWE-400 · ASVS 5.0 V15.2.2 |
| API5 BFLA | `DELETE /api/users/{id}` callable by regular users | Permission per (method, route); separate admin API surface | CWE-285 · ASVS 5.0 V8.2.1 |
| API6 Sensitive business flows | Bots buy all stock or mass-create accounts | Per-flow limits, device or bot signals, human-timing checks, queueing | CWE-799, CWE-837 · ASVS 5.0 V2.4.1, V2.4.2 |
| API7 SSRF | `POST /import {"url": ...}` fetches anything | Allow-list, IP validation at connect, egress proxy | CWE-918 · ASVS 5.0 V1.3.6 |
| API8 Misconfiguration | `Access-Control-Allow-Origin: *` + credentials; stack traces; TRACE enabled | Hardened defaults, method allow-list, generic errors | CWE-942, CWE-209 · ASVS 5.0 V4.1.4, V13.4.4 · A02:2025 |
| API9 Inventory | Forgotten `/v1` without authz, public Swagger UI with try-it on prod data | API catalogue + gateway routing allow-list; docs not exposed unless intended | CWE-1059 · ASVS 5.0 V13.4.5 |
| API10 Unsafe consumption | Trust partner JSON, follow their redirects, deserialize their types | Validate the schema; bound the size; TLS with verification; timeouts; no redirect following | CWE-20, CWE-502 · ASVS 5.0 V15.3.2 |

## Rate limiting and pagination (API-04)
- Layer limits: global (gateway), per API key or client, per user, per IP/ASN, and **per expensive operation** (login, OTP send, search, export, LLM calls). Return `429` with `Retry-After`. ASVS 5.0 V2.4.1.
- Bound every list endpoint: a server-side default (20) and maximum (100) page size; prefer opaque **cursor** pagination over deep `offset` scans.
- Cap request body size, JSON depth and array lengths, multipart parts, header sizes and query parameter counts. Set server read and write timeouts.
- Make cost visible: quotas for SMS, email and paid third-party calls per user and globally, to prevent cost exhaustion (API4:2023).

## Idempotency (API-13)
```python
# POST /payments  with header  Idempotency-Key: <client UUID>
def create_payment(req, user):
    key = req.headers.get("Idempotency-Key")
    if not key or len(key) > 64: raise BadRequest("Idempotency-Key required")
    body_hash = sha256(canonical_json(req.json)).hexdigest()
    with db.transaction():
        row = db.idem.insert_or_get(user.id, key, body_hash, status="in_progress")  # unique(user_id, key)
        if row.existing:
            if row.body_hash != body_hash: raise Conflict("key reused with different body")
            if row.status == "in_progress": raise Conflict("retry later")
            return row.response                     # replay stored result
    resp = payments.charge(user, req.json)
    db.idem.complete(user.id, key, resp)            # keep 24h+
    return resp
```
Mapping: CWE-837 · ASVS 5.0 V2.3.3 (→ BIZ-03).

## Webhooks (API-15)
| Side | Don't | Do | Mapping |
|---|---|---|---|
| Receiver | Accept any POST; verify a signature over re-serialized JSON | HMAC-SHA-256 over the **raw body** + timestamp; constant-time compare; reject if `abs(now-ts) > 300s`; store event IDs to block replays | CWE-345, CWE-294, CWE-208 · ASVS 5.0 V4.1.5 |
| Receiver | Act on the payload contents directly (amount, status) | Treat it as a notification: re-fetch the authoritative state from the provider's API by ID | CWE-345 |
| Receiver | One shared secret for all tenants, never rotated | A secret per endpoint or tenant; support two active secrets during rotation | CWE-798 |
| Sender | Deliver to any user-registered URL | SSRF controls at registration and delivery; no redirects; timeouts; sign every request | CWE-918 |

```js
const sig = req.get("X-Signature");                 // "t=<ts>,v1=<hex>"
const { t, v1 } = Object.fromEntries(sig.split(",").map(p => p.split("=")));
if (Math.abs(Date.now() / 1000 - Number(t)) > 300) return res.sendStatus(400);
const expected = crypto.createHmac("sha256", secret).update(`${t}.${req.rawBody}`).digest();
const given = Buffer.from(v1 ?? "", "hex");
if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return res.sendStatus(401);
```

## API keys (API-12)
| Don't | Do | Mapping |
|---|---|---|
| `?api_key=...` in URLs (logged everywhere) | `Authorization: Bearer <key>` or a custom header | CWE-598 · ASVS 5.0 V14.2.1 |
| Store keys in plaintext; keys never expire | Store SHA-256 (keys are high-entropy, so no slow hash is needed); show the key once; expiry + rotation; last-used tracking | CWE-312, CWE-324 |
| One all-powerful key per account | Scoped keys (resource and action), per environment; revocation | CWE-250 |
| Random opaque strings | A recognisable prefix (`acme_live_…`) so secret scanners and push protection catch leaks | — |
| API keys as user authentication for browser apps | Keys identify *clients*; users authenticate with OAuth/OIDC | CWE-287 |

## GraphQL (API-14)
- **Depth limit** (for example 7–10), **complexity or cost analysis** with a per-request budget, **alias** and **batching** limits (count each aliased or batched operation), a timeout per query. ASVS 5.0 V4.3.1.
- First-party apps: **persisted queries / trusted documents** only; reject arbitrary documents in production.
- **Introspection off** in production unless the API is public; disable field suggestions ("Did you mean…"). ASVS 5.0 V4.3.2.
- Authorize in **resolvers or the domain layer** per object and per field, not only on the top-level query. Nested resolvers re-check access (API1/API3).
- Use parameterised data access in resolvers (→ INJ-05). Paginate connections (`first` ≤ 100).
- CSRF: reject GraphQL over `GET` for mutations and require `Content-Type: application/json` (→ SESS-11).

## gRPC / protobuf
- TLS or mTLS for all channels; never `insecure` credentials outside localhost tests. ASVS 5.0 V12.3.1.
- Authenticate in an **interceptor** applied to every service; authorize per method, and per object in the handler.
- Set `MaxRecvMsgSize`, deadlines or timeouts on every call, and concurrency or stream limits. Validate field ranges (protobuf types are not validation; use `protovalidate`).
- Disable **server reflection** in production unless required. Do not leak internal error details in `status.Message`.

## WebSocket
- `wss://` only; validate `Origin` on the handshake against an allow-list (CSWSH); authenticate the handshake (→ SESS-19). ASVS 5.0 V4.4.1–V4.4.4.
- Authorize **every message** (the action plus the object), not just the connection. Re-check on long-lived connections when permissions change.
- Limit message size, rate per connection and connections per user. Validate each message against a schema.

## HTTP hygiene for APIs
- Allow-list methods per route and return `405` otherwise; disable `TRACE`. ASVS 5.0 V4.1.4.
- Correct `Content-Type` on every response; reject requests whose `Content-Type` does not match the schema. ASVS 5.0 V4.1.1.
- Do not trust `X-Forwarded-*` unless they are set by your own proxy; configure trusted proxy hops explicitly. ASVS 5.0 V4.1.3, V15.3.4. CWE-348.
- Front-end and back-end must agree on message framing (no ambiguous `Content-Length`/`Transfer-Encoding`; HTTP/2 end-to-end where possible) to prevent request smuggling. CWE-444 · ASVS 5.0 V4.2.1.

## References
- [../vendor/owasp-api-top10-2023/editions/2023/en/0x11-t10.md](../vendor/owasp-api-top10-2023/editions/2023/en/0x11-t10.md) and the per-risk files `0xa1`–`0xaa` in that folder
- [../vendor/owasp-cheatsheets/cheatsheets/REST_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/REST_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/GraphQL_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/GraphQL_Cheat_Sheet.md), [gRPC_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/gRPC_Security_Cheat_Sheet.md), [WebSocket_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/WebSocket_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Webhook_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Webhook_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Denial_of_Service_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Denial_of_Service_Cheat_Sheet.md), [HTTP_Request_Smuggling_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/HTTP_Request_Smuggling_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x13-V4-API-and-Web-Service.md](../vendor/owasp-asvs-5.0/5.0/en/0x13-V4-API-and-Web-Service.md)
- IETF Idempotency-Key header draft: https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/ · Standard Webhooks: https://www.standardwebhooks.com/
