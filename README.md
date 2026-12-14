# Secure Coding Practice: a skill and knowledge base for AI coding agents

Makes Claude Code, Claude (claude.ai and desktop), subagents, orchestrated workflows and other AI coding agents
(Codex, Cursor, Copilot, Windsurf, Gemini CLI, Cline) **write secure code by default** whenever they build, debug or change software.

Built on OWASP (Secure Coding Practices, ASVS 5.0, Top 10:2025, API Top 10, LLM Top 10, MASVS/MASTG, Cheat Sheets),
MITRE CWE Top 25 / CAPEC / ATT&CK, Lockheed Martin Cyber Kill Chain, NIST SSDF, SEI CERT, CISA Secure by Design,
and the detection logic of SAST/secret/IaC scanners (Semgrep, CodeQL, Bandit, gosec, Gitleaks, Trivy, Checkov, Zizmor).

## Install

**Claude Code (recommended; always-on)**
```
/plugin marketplace add sanehunters/secure-coding-practice
/plugin install secure-coding-practice@sanehunters
```
This installs the skill plus hooks. They inject a ~250-token secure-coding primer at every session start and into every subagent,
and refresh a local cache of this repo in the background.

**Claude.ai / Claude desktop**: download `secure-coding-practice.skill` (or the `.zip`) from
[Releases](https://github.com/sanehunters/secure-coding-practice/releases). Upload it under *Settings → Capabilities → Skills*.
There, the skill triggers on any coding task through its description.

**Claude Code without the plugin**: unzip into `~/.claude/skills/secure-coding-practice/`.

**Other agents**: see [agents/](agents/README.md).

## How it works (fast by design)
| Layer | Cost | What it does |
|---|---|---|
| Hook primer (Claude Code plugin) | ~250 tokens per session/subagent | Always-on core rules; starts a background repo sync |
| `SKILL.md` | ~1k tokens when triggered | 22 core rules, insecure-request policy, self-review pass |
| This repo (cached at `~/.cache/secure-coding-practice`, refreshed daily) | read on demand | Agent reads [INDEX.md](INDEX.md) → TL;DR of 1–3 relevant docs only |
| Bundled `references/` | offline fallback | Core rules, quick-check, TL;DR digest of every doc |

Behaviour: secure-by-default and silent. It speaks up only to flag a real issue, or when the user explicitly asks
for something insecure (then it adds a warning and a `SECURITY TODO`). It never runs scanners. Instead it writes code those scanners wouldn't flag.

## Repository map
| Path | Contents |
|---|---|
| [rules/core-rules.md](rules/core-rules.md) | The always-on rules |
| [checklists/](checklists/) | `master-checklist.md` (full, standards-mapped) · `quick-check.md` (pre-done pass) |
| [languages/](languages/) | JS/TS, Python, Go, Java/Kotlin, PHP, Ruby, C#, C/C++, Rust, Bash, SQL, iOS, Android, cross-platform mobile |
| [domains/](domains/) | Authn, authz, sessions/JWT, crypto, secrets, injection, XSS/browser, files, SSRF, deserialization, logging, APIs, business logic, memory safety, supply chain, CI/CD, IaC/cloud, AI/LLM, privacy |
| [detection/](detection/) | How SAST, secret, IaC and AI reviewers find bugs, turned into "don't write this" guidance; optional audit mode |
| [standards/](standards/) | OWASP, CWE/CAPEC, NIST SSDF, SEI CERT, ATT&CK and Kill Chain, regulatory mappings |
| [vendor/](vendor/SOURCES.md) | Full vendored OWASP sources (weekly auto-sync) |
| `skill/`, `plugin/`, `.claude-plugin/` | Skill source, Claude Code plugin, marketplace |
| [agents/](agents/) | Rule files for other AI agents |

## Maintaining
See [CONTRIBUTING.md](CONTRIBUTING.md) and [STYLE.md](STYLE.md). Issues: *New rule* or *Outdated guidance*. Security concerns: [SECURITY.md](SECURITY.md).

## License
© sanehunters and contributors, [CC BY-SA 4.0](LICENSE.md). Vendored works © OWASP Foundation and their authors, CC BY-SA 4.0 ([sources](vendor/SOURCES.md)).
