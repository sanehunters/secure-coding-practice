# Secrets detection: how scanners find credentials, and how never to give them anything to find

Scope: detection model of Gitleaks, TruffleHog and platform push protection; credential shapes at a high level; coding rules that keep secrets out of code, history, logs and tests; incident response when one leaks.

## TL;DR rules
- **DET-SEC-01** Never write a real or realistic credential literal anywhere: source, config, tests, fixtures, notebooks, docs, comments, commit messages, issue text.
- **DET-SEC-02** Read secrets at runtime from a secret manager or injected env var; fail closed if missing. No fallback default secret.
- **DET-SEC-03** Test fixtures use obviously fake, low-entropy placeholders (`"test-token"`, `"<API_KEY>"`), or generate random values at test time.
- **DET-SEC-04** Never log, print, trace, return in errors, or send to analytics any secret, token, `Authorization` header, cookie or connection string with password.
- **DET-SEC-05** Keep `.env*`, key files (`*.pem`, `*.p12`, `*.key`, `id_*`), `credentials.json`, `*.tfstate`, `kubeconfig` out of git: add to `.gitignore` and commit `.env.example` with placeholders only.
- **DET-SEC-06** Never put secrets in URLs/query strings, Docker `ARG`/`ENV`, image layers, client-side bundles or mobile apps.
- **DET-SEC-07** If a secret was committed or pushed, **rotate/revoke it first**, then clean history. Deleting it in a new commit is not remediation.
- **DET-SEC-08** Do not add allowlist/ignore entries (`gitleaks:allow`, `.gitleaksignore`, baseline files) for real secrets; only for verified false positives, with a reason.
- **DET-SEC-09** Never paste a secret into a prompt, tool call, web request or MCP tool; never print one to read it.
- **DET-SEC-10** Prefer short-lived credentials (OIDC federation, workload identity, STS) over long-lived keys.

Map: CWE-798, CWE-259, CWE-532, CWE-312 · ASVS 5.0 V13.3.1, V13.3.2, V13.3.4, V14.2.1, V16.2.5 · OWASP A07:2025, A09:2025

## How the scanners detect
| Stage | Gitleaks | TruffleHog | GitHub secret scanning / push protection |
|---|---|---|---|
| Scope | Git history (`git` mode: every commit/patch), directories, stdin | Git history, filesystem, S3/GCS, Docker images, CI logs, many SaaS sources | Repo content, history, issues/PRs/discussions; blocks pushes |
| Prefilter | Rule `keywords` (cheap substring) | Detector keywords | Provider partner patterns |
| Match | Per-provider regex rules; generic rule = keyword (`api_key`, `secret`, `password`, `token`) + high-entropy value | ~800+ provider detectors with regex | Provider-issued formats with checksums |
| Entropy | Shannon entropy threshold on the captured group | Used in some detectors | Formats designed to be identifiable |
| Verification | No (pattern only) | **Calls the provider API** to check if the credential is live: `verified` / `unverified` / `unknown` | Partner notification; provider may auto-revoke |
| Suppression | `gitleaks:allow` inline, `.gitleaksignore` fingerprints, config allowlists (paths, regexes, stopwords) | `--results=` filter, exclude paths | Dismiss alert with reason |

**Implications for code you write**
- History is scanned: a secret in any past commit of any branch is found. Rewriting history does not undo exposure for clones/forks/caches.
- Entropy + keyword means random-looking strings next to words like `secret`/`token` get flagged even if fake. Use low-entropy placeholders.
- Verification means a live key is a confirmed incident, not a finding to triage.
- Base64/hex encoding, splitting a key across lines or string concatenation does not make it safe; it only evades some scanners, and AI reviewers still flag it.

## Credential shapes scanners recognise (high level, no real values)
| Provider/type | Recognisable shape |
|---|---|
| AWS | Access key IDs beginning `AKIA` / `ASIA` + 16 uppercase alphanumerics; secret key is 40-char base64-ish near `aws_secret_access_key` |
| GitHub | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_` prefixes |
| GitLab | `glpat-` prefix |
| Slack | `xoxb-`, `xoxp-`, `xoxa-` tokens; `hooks.slack.com/services/` webhook URLs |
| Stripe | `sk_live_`, `rk_live_` (secret/restricted); `pk_` keys are publishable |
| Google | API keys beginning `AIza`; service-account JSON with `"private_key"` |
| Package registries | npm `npm_`, PyPI `pypi-` tokens |
| LLM providers | `sk-` style keys (OpenAI `sk-proj-`, Anthropic `sk-ant-`), Hugging Face `hf_` |
| Private keys | PEM header `-----BEGIN ... PRIVATE KEY-----`, OpenSSH private key blocks, PKCS#12 files |
| Generic | JWTs (`eyJ...` three dot-separated parts), DB URLs with `user:password@`, `Authorization: Basic/Bearer` literals, Azure `AccountKey=` / SAS `sig=` |

## Coding rules
| Don't (insecure) | Do (secure) | Why / CWE |
|---|---|---|
| `API_KEY = "sk_live_..."` | `API_KEY = os.environ["API_KEY"]` (raises if missing) or secret-manager client | CWE-798 |
| `os.getenv("JWT_SECRET", "changeme")` | No default; refuse to start if unset | CWE-1188 |
| `DATABASE_URL=postgres://app:P@ss@db/app` in committed config | Committed `.env.example` with `DATABASE_URL=<set-in-secret-manager>` | CWE-798 |
| `logger.info("calling %s with %s", url, headers)` | Log method, host, status; redact `Authorization`, cookies, tokens | CWE-532 |
| `raise Exception(f"auth failed for key {key}")` | `raise AuthError("auth failed")` + key ID/last 4 chars at most | CWE-209 |
| `ARG NPM_TOKEN` / `ENV NPM_TOKEN=...` in Dockerfile | BuildKit `RUN --mount=type=secret,id=npm_token ...` | CWE-538 |
| Secrets in frontend env (`NEXT_PUBLIC_*`, `VITE_*`) | Keep on server; call via backend | CWE-200 |
| Realistic fake keys in tests | `"test-key"` or `secrets.token_hex(16)` at runtime | Avoids FPs and real leaks |
| `print(os.environ)` / `env` in CI logs | Print only names of variables present | CWE-532 |
| Long-lived cloud keys in CI secrets | OIDC federation to cloud roles | ASVS 5.0 V13.3.4 |

```python
# Do: fail closed, no default, no echo
import os
def require_secret(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"missing required secret {name}")  # name only, never value
    return value
```

```python
# Do: redact structured logs
SENSITIVE = {"authorization", "cookie", "set-cookie", "x-api-key", "password", "token"}
def redact(d: dict) -> dict:
    return {k: ("[REDACTED]" if k.lower() in SENSITIVE else v) for k, v in d.items()}
```

## If a secret lands in code or history (rotate first)
1. **Revoke/rotate** the credential at the provider immediately. Assume it is compromised the moment it is pushed.
2. Check provider audit logs for use since exposure; escalate per incident process.
3. Replace the literal with a runtime lookup (DET-SEC-02).
4. Purge from history only after rotation (`git filter-repo`), coordinate a force-push with the owner, and ask the host to purge caches/PR refs. Forks and clones keep copies.
5. Add a pre-commit secret scan if the user wants one ([audit-mode.md](audit-mode.md)).
6. As an agent: tell the user exactly which file/commit contained it; do not print the secret value in your reply.

## References
- [../vendor/owasp-cheatsheets/cheatsheets/Secrets_Management_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Secrets_Management_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Cloud_Secrets_Management_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Cloud_Secrets_Management_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x22-V13-Configuration.md](../vendor/owasp-asvs-5.0/5.0/en/0x22-V13-Configuration.md)
- [../domains/secrets.md](../domains/secrets.md)
- Gitleaks: https://github.com/gitleaks/gitleaks
- TruffleHog: https://github.com/trufflesecurity/trufflehog
- GitHub secret scanning: https://docs.github.com/en/code-security/secret-scanning
