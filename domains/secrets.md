# Secrets management

Scope: storing, injecting, scoping, rotating and handling application secrets (API keys, DB passwords, signing/encryption keys, tokens) in code, config, containers and CI. Detection side: [../detection/secrets-detection.md](../detection/secrets-detection.md).

## TL;DR rules
- **SECRET-01** No secret literals in code, config, tests, docs, images or history. Load at runtime from a secret manager or injected env/file.
- **SECRET-02** Fail closed when a secret is missing; never fall back to a default or dev value in production code paths.
- **SECRET-03** One secret per service per environment; never share prod secrets with dev/test/CI.
- **SECRET-04** Grant least privilege on both the secret (who can read it) and the credential (what it can do).
- **SECRET-05** Prefer short-lived, automatically issued credentials (OIDC/workload identity, cloud IAM roles, Vault dynamic secrets) over static keys.
- **SECRET-06** Make rotation routine: code must reload secrets without redeploy and accept two valid keys during rollover.
- **SECRET-07** Never log, return, cache in shared stores, or send secrets to analytics/LLMs; redact in logs and error messages.
- **SECRET-08** Never ship backend secrets to clients (browser bundles, mobile apps, desktop apps); anything shipped is public.
- **SECRET-09** Never pass secrets in URLs, CLI arguments (visible in `ps`) or Docker build args; use headers, stdin/files, BuildKit secret mounts.
- **SECRET-10** Keep encryption keys in a KMS/HSM and use envelope encryption; application code handles data keys, not master keys.
- **SECRET-11** Compare secrets/tokens in constant time.
- **SECRET-12** On exposure: revoke/rotate first, then investigate usage, then clean history.

Map: CWE-798, CWE-522, CWE-532, CWE-214 · ASVS 5.0 V13.1.4, V13.3.1, V13.3.2, V13.3.3, V13.3.4, V14.2.1 · OWASP A07:2025, A04:2025

## Storage and injection
| Don't (insecure) | Do (secure) | Why / CWE |
|---|---|---|
| `SECRET_KEY = "s3cr3t"` in settings | `SECRET_KEY = os.environ["SECRET_KEY"]` from secret manager / orchestrator | CWE-798 |
| `.env` committed | `.env` gitignored; `.env.example` with placeholders | CWE-538 |
| Plaintext secrets in Kubernetes manifests / Helm values in git | External Secrets Operator / CSI secret store / sealed or SOPS-encrypted files | CWE-312 |
| `docker build --build-arg TOKEN=...`; `ENV TOKEN=...` | `RUN --mount=type=secret,id=token cat /run/secrets/token` | Persisted in image layers |
| `mysql -p"$PASS"` / `curl https://api?key=...` | `MYSQL_PWD` via file/option file; `Authorization` header | CWE-214, CWE-598 |
| Terraform `variable "db_password" { default = "..." }` | `sensitive = true`, value from secret manager data source; encrypted remote state with restricted access | State stores secrets in plaintext |
| Secrets in CI YAML | CI secret store, scoped to environment with required reviewers; OIDC to cloud | [ci-cd.md](ci-cd.md) |

## Application handling
| Don't | Do | Why / CWE |
|---|---|---|
| `os.getenv("API_KEY", "dev-key")` | Raise at startup if unset | CWE-1188 |
| `if token == expected:` | `hmac.compare_digest(token, expected)` / `crypto.timingSafeEqual` / `subtle.ConstantTimeCompare` | CWE-208 |
| Logging request headers or config objects | Redact `authorization`, `cookie`, `*key*`, `*secret*`, `*token*`, `*password*` fields | CWE-532 |
| `repr`/`toString`/JSON of config including secrets | Mark fields secret (`SecretStr`, `json:"-"`, `@JsonIgnore`) | CWE-200 |
| Store user API tokens in plaintext | Store a hash (SHA-256 of a high-entropy token) and show the token once | CWE-256 |
| Hard-coded JWT/HMAC signing key | Key from KMS/secret manager, with `kid` for rotation | CWE-321 |
| One all-powerful cloud key for the app | Role per service with only needed actions/resources | CWE-250 |
| Secret in exception message, HTTP response, crash dump | Generic error; secret name or ID only | CWE-209 |

```python
from pydantic import SecretStr
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    database_url: SecretStr          # required: startup fails if missing
    stripe_api_key: SecretStr        # repr() shows '**********'

settings = Settings()
client = Stripe(api_key=settings.stripe_api_key.get_secret_value())
```

```go
type Config struct {
    DBPassword string `json:"-"` // never marshaled (gosec G117)
}
```

## Rotation-ready design
- Read secrets through one accessor with a TTL cache, so a rotated value is picked up without redeploy.
- For signing keys, publish multiple active keys (`kid`), sign with the newest, verify with any non-revoked.
- For DB credentials, prefer dynamic per-instance credentials, or two-user rotation (alternate users A/B).
- Document each critical secret, its owner and rotation schedule (ASVS 5.0 V13.1.4).

## Client-side and mobile
- A key embedded in an app or JS bundle is public. Use a backend proxy or per-user tokens obtained after authentication.
- Publishable keys (e.g. Stripe `pk_`) are designed to be public; restricted/secret keys never are.
- Store user tokens in platform secure storage (Keychain/Keystore), never `localStorage` for long-lived credentials (ASVS 5.0 V14.3.3).

## Agent rules
- Do not read `.env`, key files or secret stores unless the task requires it; never echo values into chat, commits, PRs or tool calls.
- When you need a secret for a new feature, add the variable name to config and `.env.example`, and tell the user to provision it.
- When you find a committed secret, tell the user the location and that it must be rotated; do not print it.

## References
- [../vendor/owasp-cheatsheets/cheatsheets/Secrets_Management_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Secrets_Management_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Cloud_Secrets_Management_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Cloud_Secrets_Management_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x22-V13-Configuration.md](../vendor/owasp-asvs-5.0/5.0/en/0x22-V13-Configuration.md)
- [../vendor/owasp-top10/2025/docs/en/A07_2025-Authentication_Failures.md](../vendor/owasp-top10/2025/docs/en/A07_2025-Authentication_Failures.md)
- https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
