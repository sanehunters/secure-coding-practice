# Authorization (access control)

Scope: deciding whether an authenticated subject may perform an action on a resource. Covers function-level, object-level (IDOR/BOLA), field-level (mass assignment), multi-tenant isolation, RBAC/ABAC/ReBAC and policy engines.

## TL;DR rules
- **AUTHZ-01** **Deny by default.** A route, method, message handler or job with no explicit policy is rejected, and the framework enforces this globally.
- **AUTHZ-02** Enforce on the **server, on every request**, in a trusted layer. Hidden buttons, client-side route guards and gateway-only checks are UX, not security.
- **AUTHZ-03** **Object-level checks** on every ID taken from the client (path, query, body, header, GraphQL arg, file name). Scope the query itself by owner or tenant: `WHERE id=? AND tenant_id=?`.
- **AUTHZ-04** **Function-level checks** for every privileged operation, including every HTTP method on a route, admin APIs, internal endpoints and bulk or export actions.
- **AUTHZ-05** **Field-level:** bind input to an explicit allow-listed DTO (no mass assignment). Serialise output through a per-role view (no over-exposure).
- **AUTHZ-06** **Tenant isolation:** derive `tenant_id` from the authenticated principal, never from the request. Back it with DB row-level security or per-tenant keys.
- **AUTHZ-07** Centralise decisions in one policy module or engine (`can(subject, action, resource)`). Do not scatter ad-hoc `if role == "admin"` checks.
- **AUTHZ-08** Take identity and roles from the server-side session or a **verified** token. Never from `X-User-Id`, `role=admin`, hidden fields or unverified JWT claims.
- **AUTHZ-09** Least privilege: grant the minimum roles and scopes, with time-boxed elevation and separation of duties for sensitive operations.
- **AUTHZ-10** Re-check authorization at the time of the action. Apply permission changes and revocations immediately, or bound their delay with short token lifetimes.
- **AUTHZ-11** In service chains, authorize as the **originating user** (token exchange or propagated identity), not with the service's own broad identity (confused deputy).
- **AUTHZ-12** Unguessable IDs (UUIDv4/v7, random) reduce enumeration but **do not replace** AUTHZ-03.
- **AUTHZ-13** Return 404 (or 403 consistently) for objects the caller may not see, and log every denial.
- **AUTHZ-14** Write automated tests that call every endpoint as each role and as another tenant, and assert the expected denials.
- **AUTHZ-15** Protect admin interfaces with extra layers: MFA, a separate host or network, re-authentication, and an audit log.

## Function-level and request-level
| ID | Don't (insecure) | Do (secure) | Why / mapping |
|---|---|---|---|
| AUTHZ-01 | Annotate secure routes and leave the rest open | Global "authenticated + policy required" middleware; explicitly mark public routes | CWE-862 · ASVS 5.0 V8.2.1 · A01:2025 |
| AUTHZ-02 | Hide the admin menu in the UI only | Check the role or permission in the handler or service layer | CWE-602 · ASVS 5.0 V8.3.1 |
| AUTHZ-04 | Protect `GET /users/{id}` but not `DELETE` or `PUT` on the same path | Policy per (route, method); reject unknown methods | CWE-285 · API5:2023 |
| AUTHZ-04 | `/internal/*` or `/admin/*` "not linked anywhere" | Authenticate and authorize them anyway; ideally put them on a separate network or listener | CWE-425 · ASVS 5.0 V8.4.2 |
| AUTHZ-08 | `if (req.headers["x-role"] === "admin")` | Read roles from the server-side session or a signature-verified token | CWE-807, CWE-639 |
| AUTHZ-02 | Authorize in the API gateway only | The gateway does coarse checks; each service re-checks object and function permissions | CWE-284 |
| AUTHZ-16 | Multi-step flow that checks permission only on step 1 | Check on every step and on the final commit | CWE-841 · ASVS 5.0 V2.3.1 |
| AUTHZ-17 | Static files, exports and pre-signed URLs bypass the app | Serve via an authorized handler, or short-lived, user-scoped signed URLs | CWE-552 |

## Object-level (IDOR / BOLA)
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| AUTHZ-03 | `SELECT * FROM invoices WHERE id = :id` | `... WHERE id = :id AND owner_id = :current_user` (or a policy check after load) | CWE-639, CWE-566 · ASVS 5.0 V8.2.2 · API1:2023 · A01:2025 |
| AUTHZ-03 | Check the parent and trust the child ID (`/orgs/1/projects/999`) | Verify that the child belongs to the parent *and* that the caller may access it | CWE-639 |
| AUTHZ-03 | Batch endpoint checks only the first ID | Check every element of the batch, filter or GraphQL list | CWE-863 |
| AUTHZ-03 | `user_id` in the request body sets the owner | Set the owner from the principal on the server | CWE-639 |
| AUTHZ-12 | Sequential IDs as the only "protection" | Random IDs *plus* an ownership check | CWE-639 |

```python
# Scope the query by the principal: the object is never loaded if not owned
def get_invoice(principal, invoice_id):
    inv = (Invoice.query
           .filter_by(id=invoice_id, tenant_id=principal.tenant_id)
           .first())
    if inv is None or not policy.allows(principal, "invoice:read", inv):
        audit.deny(principal, "invoice:read", invoice_id)
        raise NotFound()                   # do not reveal existence
    return inv
```

## Field-level: mass assignment and over-exposure
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| AUTHZ-05 | `User.update(**request.json)` / `Object.assign(user, req.body)` / bind to the entity | Bind to an explicit input DTO or schema with allowed fields per role (`additionalProperties: false`) | CWE-915 · ASVS 5.0 V15.3.3 · API3:2023 · A08:2025 |
| AUTHZ-05 | Rely on the client to omit `isAdmin`, `balance` or `tenantId` | Reject or ignore unknown and protected fields server-side | CWE-915 |
| AUTHZ-05 | Return the ORM entity (`res.json(user)`) and filter in the UI | Output DTO or serializer per role; never include hashes, tokens or internal flags | CWE-213, CWE-200 · ASVS 5.0 V15.3.1, V8.2.3 |
| AUTHZ-05 | One write permission for all fields | Field-level write rules (users may edit `displayName`, only admins `role`) | ASVS 5.0 V8.1.2, V8.2.3 |

## Multi-tenant isolation
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| AUTHZ-06 | `tenant_id` from the subdomain, header or body, trusted as-is | Derive it from the authenticated principal; check that a requested tenant matches the principal's memberships | CWE-639 · ASVS 5.0 V8.4.1 |
| AUTHZ-06 | Remember the `WHERE tenant_id` clause by hand everywhere | ORM global scope, Postgres **row-level security** (`SET app.tenant_id` per transaction), or a separate schema or DB per tenant | CWE-284 |
| AUTHZ-06 | Shared caches, queues, search indexes and object-storage prefixes without a tenant key | Include the tenant in every cache key, index filter, bucket prefix and queue message; verify it on consume | CWE-668 |
| AUTHZ-06 | One data-encryption key for all tenants | Per-tenant keys (envelope encryption) where the risk justifies it | Defence in depth |
| AUTHZ-06 | Background jobs run "as system" with no tenant context | Carry the tenant and originating user in the job payload; re-authorize in the worker | CWE-441 |

```sql
-- Postgres RLS: the DB enforces isolation even if app code forgets
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoices FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON invoices
  USING (tenant_id = current_setting('app.tenant_id')::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id')::uuid);
-- app: SET LOCAL app.tenant_id = '<from principal>' inside each transaction;
-- connect as a non-owner role without BYPASSRLS.
```

## Models and policy engines
| Model | Use when | Notes |
|---|---|---|
| RBAC | Few, stable roles | Map roles to **permissions** and check permissions in code (`invoice:approve`), not role names |
| ABAC | Decisions depend on attributes (owner, department, time, data classification) | Keep attribute sources trusted and fresh (ASVS 5.0 V8.1.3, V8.2.4) |
| ReBAC | Sharing, hierarchies, Google-Drive-style access | Zanzibar-style engines (OpenFGA, SpiceDB). Watch consistency tokens and stale reads |
| Policy-as-code | Many services need the same rules | OPA/Rego, Cedar, Casbin. Version, test and review policies like code |

- **AUTHZ-07** Use one decision point (`authorize(subject, action, resource, context)`) called from every enforcement point. Prefer resource-and-action permissions to role names in code. CWE-285 · ASVS 5.0 V8.1.1.
- **AUTHZ-18** Policy engines **fail closed**: if the PDP errors, times out or returns undefined, deny and log. CWE-636 · ASVS 5.0 V16.5.3 · A10:2025.
- **AUTHZ-19** When a PDP returns filtered data (list endpoints), filter in the query (partial evaluation, `WHERE` generation). Do not fetch everything and filter in memory, which leaks through counts, pagination and timing.
- **AUTHZ-10** Cached decisions or claims (JWT roles) have short TTLs. Revocation (role removed, user disabled) takes effect within a documented bound. ASVS 5.0 V8.3.2.
- **AUTHZ-11** Downstream calls carry the end user's identity (OAuth token exchange RFC 8693, or a signed internal identity token). The callee authorizes the *user*, not merely "service A". CWE-441 · ASVS 5.0 V8.3.3.

## Privileged and sensitive operations
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| AUTHZ-09 | Permanent superuser accounts used daily | Just-in-time elevation with expiry and an audit trail. Break-glass accounts are monitored | CWE-269, CWE-250 |
| AUTHZ-15 | Admin panel on the public host with password-only auth | Separate host, IP allow-list or VPN/ZTNA, MFA, re-auth for dangerous actions | ASVS 5.0 V8.4.2 |
| AUTHZ-20 | A single actor can create *and* approve a payment | Separation of duties; multi-party approval for high-value actions | ASVS 5.0 V2.3.5 |
| AUTHZ-21 | Users can grant roles higher than their own | A grantor can only delegate permissions it holds (no privilege escalation through role assignment) | CWE-269 |

## Testing checklist (AUTHZ-14)
- Build a matrix of endpoint × method × role × tenant and assert allow or deny for each cell in CI.
- For each object endpoint, call it as user B with user A's ID and expect 403/404. Do this for read, update, delete, list and export.
- Send privileged fields (`role`, `tenantId`, `ownerId`, `price`) in create and update bodies and assert they are ignored or rejected.
- Remove the auth header or cookie on every route and expect 401.

## References
- [../vendor/owasp-cheatsheets/cheatsheets/Authorization_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Authorization_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Access_Control_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Access_Control_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Mass_Assignment_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Mass_Assignment_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Authorization_Patterns_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Authorization_Patterns_Cheat_Sheet.md), [Authorization_Testing_Automation_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Authorization_Testing_Automation_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x17-V8-Authorization.md](../vendor/owasp-asvs-5.0/5.0/en/0x17-V8-Authorization.md)
- [../vendor/owasp-top10/2025/docs/en/A01_2025-Broken_Access_Control.md](../vendor/owasp-top10/2025/docs/en/A01_2025-Broken_Access_Control.md)
- [../vendor/owasp-api-top10-2023/editions/2023/en/0xa1-broken-object-level-authorization.md](../vendor/owasp-api-top10-2023/editions/2023/en/0xa1-broken-object-level-authorization.md), [0xa3](../vendor/owasp-api-top10-2023/editions/2023/en/0xa3-broken-object-property-level-authorization.md), [0xa5](../vendor/owasp-api-top10-2023/editions/2023/en/0xa5-broken-function-level-authorization.md)
- OWASP Top 10 2025: https://owasp.org/Top10/2025/ · RFC 8693 Token Exchange: https://www.rfc-editor.org/rfc/rfc8693
