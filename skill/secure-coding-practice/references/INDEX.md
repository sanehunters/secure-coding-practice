# INDEX: what to read for a task

Agents: pick **at most 1–3 files** below. Read only their `## TL;DR rules` first (`head -40`) and go deeper only if needed.
Paths are relative to the repo root (local cache: `~/.cache/secure-coding-practice`).

| If the task involves… | Read |
|---|---|
| anything (always) | `rules/core-rules.md` |
| final self-check before saying "done" | `checklists/quick-check.md` |
| full audit / compliance checklist | `checklists/master-checklist.md` |
| JS/TS, Node, React, Next.js, Vue, Angular | `languages/javascript-typescript.md` |
| Python, Django, Flask, FastAPI | `languages/python.md` |
| Go | `languages/go.md` |
| Java, Kotlin (server), Spring | `languages/java-kotlin.md` |
| PHP, Laravel, Symfony | `languages/php.md` |
| Ruby, Rails | `languages/ruby.md` |
| C#, .NET, ASP.NET | `languages/csharp-dotnet.md` |
| C, C++ | `languages/c-cpp.md` |
| Rust | `languages/rust.md` |
| shell scripts | `languages/shell-bash.md` |
| raw SQL, schema, DB access | `languages/sql.md` |
| iOS, Swift, SwiftUI | `languages/ios-swift.md` |
| Android | `languages/android.md` |
| React Native, Flutter, Capacitor, KMP | `languages/cross-platform-mobile.md` |
| login, passwords, MFA, OAuth/OIDC, SSO | `domains/authentication.md` |
| roles, permissions, multi-tenant, IDOR | `domains/authorization.md` |
| sessions, cookies, JWT, CSRF | `domains/sessions-tokens.md` |
| encryption, hashing, keys, random, TLS | `domains/cryptography.md` |
| API keys, credentials, .env | `domains/secrets.md` |
| forms, parsing input, SQL/command/template injection | `domains/input-validation-injection.md` |
| HTML rendering, XSS, CSP, CORS, headers, redirects | `domains/output-encoding-xss-browser.md` |
| uploads, downloads, paths, archives | `domains/file-handling.md` |
| fetching URLs, webhooks, proxies | `domains/ssrf.md` |
| XML, YAML, serialization | `domains/deserialization-parsers.md` |
| logging, error handling | `domains/logging-errors.md` |
| REST, GraphQL, gRPC, WebSockets | `domains/api-security.md` |
| payments, quotas, workflows, race conditions | `domains/business-logic-races.md` |
| unsafe / native code | `domains/memory-safety.md` |
| adding dependencies, lockfiles, SBOM | `domains/supply-chain.md` |
| GitHub Actions, pipelines | `domains/ci-cd.md` |
| Docker, Kubernetes, Terraform, cloud IAM | `domains/iac-containers-cloud.md` |
| LLM features, RAG, agents, MCP servers | `domains/ai-llm-apps.md` |
| personal data, GDPR, retention | `domains/privacy-data-protection.md` |
| old/legacy code, EOL runtimes, deprecated APIs, migrations | `domains/legacy-code.md` |
| choosing/adding/upgrading any package, SDK, image | `domains/dependency-freshness.md` (+ `scripts/dep_check.py` in the skill) |
| writing tests, fixing bugs, robustness | `domains/security-testing-robustness.md` |
| Electron, Tauri, desktop apps, browser extensions | `domains/desktop-and-extensions.md` |
| scaffolding a new project/repo | `checklists/new-project-baseline.md` |
| rolling out to an organization | `docs/org-rollout.md` |
| how scanners/AI reviewers find bugs (self-review) | `detection/README.md`, `detection/taint-model.md` |
| standards mapping (OWASP, CWE, NIST, CERT, PCI…) | `standards/README.md` |
| deep upstream detail | `vendor/` (OWASP Cheat Sheets, ASVS 5.0, MASVS/MASTG, Top 10s, SCP, Go-SCP) |
