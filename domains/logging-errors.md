# Logging, errors and exception handling

Scope: security event logging, audit trails, log safety (injection, sensitive data), error responses, exception handling, fail-closed behaviour and alerting.

## TL;DR rules
- **LOG-01** Log **security events**: authentication success and failure, MFA, lockout, password or credential changes, authorization denials, input-validation and anti-automation rejections, admin actions, privilege changes, data exports, and config or key changes.
- **LOG-02** Each event records **who, what, when (UTC, synced clock), where (service, host, request ID, source IP), and outcome** in a structured format (JSON) with a stable event name.
- **LOG-03** **Never log secrets**: passwords, session IDs, access or refresh tokens, API keys, private keys, OTPs, full card numbers (PAN), CVV, or reset links. Mask or hash identifiers where the full value is not needed.
- **LOG-04** Minimise PII: log user IDs instead of emails or names; redact centrally in the logger; classify log fields; apply retention limits.
- **LOG-05** Prevent **log injection**: use structured logging with field encoding; never concatenate user input into the message; neutralise CR/LF and control characters in plain-text sinks.
- **LOG-06** Ship logs to a **separate, append-only system** (SIEM) over TLS. The app cannot delete or modify them. Restrict and audit read access.
- **LOG-07** Return a **generic error** to clients (message + correlation ID). Keep stack traces, SQL, paths, versions and internal hostnames in server logs only.
- **LOG-08** **Fail closed**: an exception in authn, authz, validation, crypto or policy code means deny, never allow.
- **LOG-09** Install a **last-resort handler** (global middleware, `uncaughtException`/`unhandledRejection`, thread default handler) that logs and returns a generic 500.
- **LOG-10** Do not swallow exceptions (`catch {}`); catch specific exceptions; check every return value and error code.
- **LOG-11** Release resources and roll back transactions on every error path (`finally`, `using`, `defer`, `with`, RAII).
- **LOG-12** **Alert** on meaningful patterns: brute force, credential stuffing, spikes in authz denials, impossible travel, admin actions out of hours, disabled logging. Route them to an owned on-call channel.
- **LOG-13** Debug mode, verbose errors and stack traces are **off in production** (framework flags, error pages).
- **LOG-14** Audit trails for business-critical actions are tamper-evident (hash-chained or WORM storage) and retained per policy.
- **LOG-15** Protect logging pipelines from abuse: rate-limit noisy events, cap field sizes, and never evaluate lookups or templates on log content (Log4Shell class).

## What to log / never log
| Log (LOG-01/02) | Never log (LOG-03/04) |
|---|---|
| `auth.login.success/failure` (user ID or a hash of the attempted username, reason code, IP, UA, MFA method) | Passwords, including wrong ones (often a real password typed into the username field) |
| `authz.denied` (subject, action, resource ID, policy) | Session IDs, JWTs, refresh tokens, API keys, `Authorization`/`Cookie` headers |
| `account.password_changed`, `mfa.enrolled/removed`, `recovery.requested/used` | OTPs, recovery codes, reset tokens or URLs, TOTP seeds |
| `admin.*` actions with before/after values (non-sensitive) | Encryption keys, connection strings, secrets from env |
| `input.validation_failed` (field name, rule), `ratelimit.triggered` | Full request or response bodies by default |
| `data.export`, `user.impersonation.start/stop` | PAN, CVV, bank details, government IDs, health data, precise location |
| `config.changed`, `key.rotated`, `service.startup/shutdown` | Raw user input in the message template |
| Errors with a correlation ID and exception class | Stack traces sent to the client |

Mapping: CWE-778, CWE-223 · ASVS 5.0 V16.2.1, V16.3.1–V16.3.4 · A09:2025 · CWE-532 · ASVS 5.0 V16.2.5, V14.2.4.

## Don't / Do
| ID | Don't (insecure) | Do (secure) | Why / mapping |
|---|---|---|---|
| LOG-05 | `log.info("Login failed for " + username)` | `log.info("auth.login.failure", extra={"user": username})` with a JSON formatter | CWE-117 · ASVS 5.0 V16.4.1 · A09:2025 |
| LOG-05 | Plain-text logs with raw `\n` from input (forged lines) | Encode CR/LF and control characters, or use JSON lines | CWE-117, CWE-93 |
| LOG-15 | Logging library that resolves `${jndi:…}` or format specifiers in data | Patched library; parameterised messages (`log.info("x={}", v)`); lookups disabled | CWE-917, CWE-134 |
| LOG-03 | `logger.debug(request.headers)` / `log(req.body)` | An allow-list of logged fields; a redaction filter for `authorization`, `cookie`, `password`, `token`, `secret`, `key` | CWE-532 · ASVS 5.0 V16.2.5 |
| LOG-04 | Log emails, phone numbers, full IPs forever | Pseudonymise (keyed hash) where you only need correlation; retention limits; separate the PII audit store | CWE-359 · ASVS 5.0 V14.2.7 |
| LOG-06 | Logs on the same host, writable by the app user | Forward to central storage; immutability or WORM; restricted RBAC | ASVS 5.0 V16.4.2, V16.4.3 · A09:2025 |
| LOG-02 | Local time, unsynchronised clocks, unstructured text | UTC ISO-8601, NTP-synced; common schema (ECS/OTel); request or trace ID on every line | ASVS 5.0 V16.2.2, V16.2.4 |
| LOG-07 | `res.status(500).send(err.stack)`; `DEBUG=True`; detailed DB errors | Generic `{"error":"internal_error","id":"<uuid>"}`; details in the server log under the same ID | CWE-209, CWE-550, CWE-215 · ASVS 5.0 V16.5.1, V13.4.2 · A10:2025 |
| LOG-07 | Distinct errors that reveal state ("user exists", "wrong tenant", "file not found at /srv/…") | Uniform messages; detailed reason only in logs | CWE-204, CWE-209 |
| LOG-08 | `try { authorize() } catch (e) { /* ignore */ }` then continue | On exception, deny, log, and return 403/500 | CWE-636, CWE-755 · ASVS 5.0 V16.5.3 · A10:2025 |
| LOG-10 | `catch (Exception e) {}`; ignoring the `err` in Go; unchecked `read()` return | Catch specific types; handle or propagate; lint for ignored errors (`errcheck`) | CWE-390, CWE-391, CWE-252, CWE-396 · A10:2025 |
| LOG-09 | Unhandled promise rejections crash or hang; default framework error page leaks info | A global error handler and process-level handlers; custom error pages | CWE-248, CWE-756 · ASVS 5.0 V16.5.4 |
| LOG-11 | Error mid-transaction leaves a partial state (money debited, not credited) | Transactions with rollback; idempotent compensations (→ BIZ-04) | CWE-460 · ASVS 5.0 V2.3.3 |
| LOG-08 | The dependency is down, so skip the fraud or AV check | Degrade safely: queue, retry, deny, or circuit-break with a documented safe default | CWE-636 · ASVS 5.0 V16.5.2 |

## Fail-closed patterns (LOG-08)
```python
def is_allowed(user, action, resource) -> bool:
    try:
        decision = pdp.check(user, action, resource, timeout=0.5)
        return decision is True                 # only an explicit True allows
    except Exception:
        log.exception("authz.pdp_error", extra={"action": action, "resource": resource.id})
        return False                            # fail closed
```

```js
// Express: last-resort handler; keep it last
app.use((err, req, res, _next) => {
  const id = crypto.randomUUID();
  logger.error({ event: "http.unhandled_error", id, path: req.path, err }); // logger redacts
  res.status(err.expose ? err.status : 500).json({ error: "internal_error", id });
});
process.on("unhandledRejection", (e) => { logger.fatal({ event: "process.unhandled_rejection", err: e }); process.exit(1); });
```

## Redaction and structured logging
- Configure redaction **in the logger**, not at call sites: `pino` `redact`, `structlog` processors, Logback/Log4j2 masking layouts, Serilog destructuring policies, OpenTelemetry attribute processors.
- Redact by key (`password`, `passwd`, `secret`, `token`, `authorization`, `cookie`, `set-cookie`, `api_key`, `private_key`, `ssn`, `card`) *and* by pattern (JWT `eyJ…`, PAN with a Luhn check, AWS key prefixes).
- Cap field lengths (for example 1 KB) and event rates to stop log flooding and cost-exhaustion attacks.
- Keep audit logs (security and business) separate from debug logs, with different retention and access. ASVS 5.0 V16.1.1, V16.2.3.

## Alerting and monitoring (LOG-12)
| Signal | Example threshold or action |
|---|---|
| Failed logins per account or IP | Throttle and alert past N per 5 min; correlate across accounts (stuffing) |
| `authz.denied` spikes per user | Possible IDOR enumeration; alert and slow down |
| Admin or privilege changes, MFA removal | Notify the user plus the security channel in real time |
| Logging pipeline silent, or agent stopped | Alert on missing heartbeat (CWE-778) |
| WAF, CSP or Trusted Types violation reports | Trend dashboards; alert on new sources |
| Deserialization or XML parser errors from untrusted inputs | Alert (possible exploitation attempts) |

Use the OWASP Logging Vocabulary for consistent event names, and make sure each alert has an owner and a runbook. A09:2025.

## References
- [../vendor/owasp-cheatsheets/cheatsheets/Logging_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Logging_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Logging_Vocabulary_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Logging_Vocabulary_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Error_Handling_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Error_Handling_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/User_Privacy_Protection_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/User_Privacy_Protection_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md](../vendor/owasp-asvs-5.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)
- [../vendor/owasp-top10/2025/docs/en/A09_2025-Security_Logging_and_Alerting_Failures.md](../vendor/owasp-top10/2025/docs/en/A09_2025-Security_Logging_and_Alerting_Failures.md), [A10_2025-Mishandling_of_Exceptional_Conditions.md](../vendor/owasp-top10/2025/docs/en/A10_2025-Mishandling_of_Exceptional_Conditions.md)
- OpenTelemetry semantic conventions: https://opentelemetry.io/docs/specs/semconv/
