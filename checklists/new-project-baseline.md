# New project baseline (secure scaffold)

Scope: whenever you scaffold a new app, service, library, mobile app or repo. Add these by default. They're cheap now and expensive later.

## TL;DR rules
- **BASE-01** Supported runtime/framework versions (check `dep_check.py --eol`) and latest stable deps (`dep_check.py`). Lockfile committed.
- **BASE-02** `.gitignore` covers `.env*`, keys (`*.pem`, `*.key`, `*.p12`), credentials files, build output and IDE files. Ship a `.env.example` with placeholders only.
- **BASE-03** Config from environment/secret manager. Debug off by default; production refuses to start with default or missing secrets.
- **BASE-04** Web: security headers middleware (CSP with nonces, HSTS, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `frame-ancestors`/`X-Frame-Options`, `Permissions-Policy`) and strict CORS.
- **BASE-05** Web: framework CSRF protection on, secure cookie defaults (`HttpOnly; Secure; SameSite=Lax`), session rotation on login.
- **BASE-06** Input validation layer (schema: Zod, Pydantic, Bean Validation, FluentValidation…) at every entry point; ORM or parameterised queries only.
- **BASE-07** Central authn/authz middleware with deny-by-default routing; health checks are the only public routes.
- **BASE-08** Request limits: body size, timeouts, rate limiting on auth and expensive endpoints, pagination caps.
- **BASE-09** Structured logging with redaction of secrets and PII; a generic error handler (no stack traces to clients).
- **BASE-10** Dependency updates automated (Dependabot/Renovate) and secret scanning + push protection enabled on the repo.
- **BASE-11** CI: least-privilege `permissions:`, actions pinned by SHA, tests, lint/type check, and (if the user wants) SAST/SCA from [../detection/audit-mode.md](../detection/audit-mode.md).
- **BASE-12** Containers: pinned minimal base image (digest), non-root user, read-only filesystem where possible, healthcheck, no secrets in layers.
- **BASE-13** Repo hygiene: `SECURITY.md` (how to report vulnerabilities), license, CODEOWNERS for security-sensitive paths, branch protection.
- **BASE-14** Mobile: ATS/Network Security Config HTTPS-only, Keychain/Keystore for secrets, backup exclusions, release builds with obfuscation/stripping and debug off.
- **BASE-15** LLM features: model output treated as untrusted, tool allow-lists, prompt/response logging without secrets, cost/rate limits.

## References
- [master-checklist.md](master-checklist.md) · [../domains/dependency-freshness.md](../domains/dependency-freshness.md) · [../domains/ci-cd.md](../domains/ci-cd.md) · [../domains/iac-containers-cloud.md](../domains/iac-containers-cloud.md)
- OWASP HTTP Headers cheat sheet: [../vendor/owasp-cheatsheets/cheatsheets/HTTP_Headers_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/HTTP_Headers_Cheat_Sheet.md)
