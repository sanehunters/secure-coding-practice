# Authoring style (read before writing or editing any doc)

These documents are read **at runtime by AI coding agents** (Claude Code, Codex, Cursor,
subagents, orchestrators) while they write code. Optimise for *fast, correct application*, not prose.

## Every guidance file MUST
1. Start with a `# Title`, a one-line scope, then a `## TL;DR rules` section of **at most 15 bullets**.
   Agents often read only the first ~40 lines, so the most important rules go first.
2. Use imperative, testable rules: "Use parameterised queries (`cursor.execute(sql, params)`)",
   not "Consider avoiding SQL injection".
3. Prefer **tables**: `| Don't (insecure) | Do (secure) | Why / CWE |`.
4. Show **minimal** code. A secure snippet beats an explanation. No snippet longer than ~25 lines.
5. Tag rules with stable IDs, e.g. `PY-07`, `AUTHN-03`, `SCP-IV-04`. IDs are never reused or renumbered;
   deprecated rules are marked `~~deprecated~~` with a pointer to the replacement.
6. Map to standards inline in a compact form:
   `CWE-89 · ASVS 5.0 V1.2.4 · OWASP A05:2025 · SSDF PW.5.1`
   Only cite IDs you verified in `vendor/` or the official source. Never invent an ID.
7. End with `## References` linking the vendored copy (`../vendor/...`) first, then the official URL.
8. Stay under ~400 lines. Split by sub-topic rather than growing a file.

## Tone & safety
- Defensive only: describe the *vulnerable pattern* and the *fix*. No weaponised exploit payloads.
- Secure-by-default: the "Do" column must be production-ready, not a toy.
- Don't recommend deprecated crypto, libraries or APIs. Prefer the standard library / framework built-in
  security feature over hand-rolled code.
- Write for speed: no introductions, history or marketing.

## Rule ID prefixes
| Area | Prefix | Area | Prefix |
|---|---|---|---|
| Core rules | CORE | Master checklist (OWASP SCP categories) | SCP-xx |
| JavaScript/TypeScript | JS | Python | PY |
| Go | GO | Java/Kotlin (server) | JAVA |
| PHP | PHP | Ruby/Rails | RB |
| C#/.NET | NET | C/C++ | CPP |
| Rust | RS | Shell/Bash | SH |
| SQL | SQL | iOS/Swift | IOS |
| Android | AND | Cross-platform mobile | XMOB |
| Authentication | AUTHN | Authorization | AUTHZ |
| Sessions/tokens | SESS | Cryptography | CRYPTO |
| Input/injection | INJ | Output/XSS/browser | WEB |
| Files/uploads/paths | FILE | SSRF/outbound requests | SSRF |
| Deserialization/parsers | DESER | Logging/errors | LOG |
| APIs (REST/GraphQL/gRPC) | API | Business logic/races | BIZ |
| Memory safety | MEM | Secrets | SECRET |
| Supply chain/deps | SUPPLY | CI/CD | CICD |
| IaC/containers/cloud | IAC | AI/LLM apps & agents | AI |
| Privacy | PRIV | Detection techniques | DET |
| Legacy code | LEG | Dependency freshness | DEP |
| Security testing/robustness | TEST | Desktop & extensions | DESK |
| New-project baseline | BASE | | |
