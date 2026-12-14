# CI/CD pipeline security (GitHub Actions focus)

Scope: writing and editing CI/CD workflows, mainly GitHub Actions, so they pass zizmor/actionlint/Scorecard and resist poisoned-pipeline attacks: triggers, permissions, expression injection, pinning, OIDC, caches, artifacts, runners.

## TL;DR rules
- **CICD-01** Set `permissions: {}` (or `contents: read`) at workflow level and grant the minimum per job. Never `write-all`.
- **CICD-02** Never interpolate attacker-controllable `${{ }}` expressions into `run:`, `script:` (github-script) or other code. Pass via `env:` and quote the shell variable.
- **CICD-03** Don't use `pull_request_target` or `workflow_run` unless required; if used, never check out or execute PR-head code in that job, and grant no secrets/write permissions to code that touches PR content.
- **CICD-04** Pin every `uses:` to a full 40-char commit SHA with a version comment; pin container images by digest; pin tool versions.
- **CICD-05** `actions/checkout` with `persist-credentials: false` unless a later step must push.
- **CICD-06** Use OIDC (`id-token: write` on the deploying job only) for cloud/registry auth; restrict the cloud trust policy to repo + branch/environment. No long-lived cloud keys in secrets.
- **CICD-07** Put deploy secrets in **environments** with required reviewers and branch restrictions; never `secrets: inherit` or `toJSON(secrets)`.
- **CICD-08** Never write untrusted data to `$GITHUB_ENV`, `$GITHUB_PATH` or `$GITHUB_OUTPUT` without strict validation.
- **CICD-09** Don't restore caches in release/publish workflows; don't let untrusted triggers write caches used by privileged jobs.
- **CICD-10** Treat artifacts from other workflows (`workflow_run`) as untrusted input; verify, don't execute.
- **CICD-11** Don't use self-hosted runners for public repos or untrusted PRs; use ephemeral, isolated runners.
- **CICD-12** Publish packages via Trusted Publishing (OIDC), not long-lived tokens.
- **CICD-13** Don't gate privileged steps on spoofable checks (`github.actor == 'dependabot[bot]'`, `contains()` on strings).

Map: CWE-78, CWE-94, CWE-829, CWE-250, CWE-522 · ASVS 5.0 V13.2.2, V13.3.1, V15.2.4 · OWASP A03:2025, A08:2025, A02:2025

## zizmor audits → don't / do
| Audit | Don't (insecure) | Do (secure) |
|---|---|---|
| `template-injection` | `run: echo "${{ github.event.issue.title }}"` | `env: TITLE: ${{ github.event.issue.title }}` then `run: echo "$TITLE"` |
| `dangerous-triggers` | `on: pull_request_target` + build PR code | `on: pull_request` (no secrets for forks); split privileged follow-up into a job that reads only validated data |
| `dangerous-checkout` | checkout `ref: ${{ github.event.pull_request.head.sha }}` under `pull_request_target` | Never check out PR head in privileged context |
| `excessive-permissions` | No `permissions:` (inherits repo default, often write), `write-all` | `permissions: {}` at top; per-job `contents: read`, add only what's needed |
| `unpinned-uses`, `ref-confusion`, `impostor-commit`, `ref-version-mismatch` | `uses: some/action@v3`, `@main`; SHA from a fork | `uses: some/action@<40-char SHA> # v3.2.1` from the upstream repo |
| `unpinned-images` | `container: node:latest` | `container: node:22@sha256:<digest>` |
| `unpinned-tools`, `adhoc-packages` | `setup-x` with `version: latest`; `pip install foo` in `run:` | Pinned versions; install from lockfile |
| `artipacked` | Default checkout then upload whole workspace as artifact | `persist-credentials: false`; upload explicit paths |
| `cache-poisoning` | `actions/cache` / `setup-*` caching in a release workflow | No cache in publish jobs; separate keys per trust level |
| `github-env` | `echo "X=${{ github.event... }}" >> $GITHUB_ENV` | Validate value; prefer step outputs |
| `secrets-inherit`, `overprovisioned-secrets`, `secrets-outside-env` | `secrets: inherit`; `${{ toJSON(secrets) }}`; prod secret on any job | Pass named secrets; scope via environments |
| `unredacted-secrets` | `fromJSON(secrets.CONFIG).password` | Store each secret separately (structured values may not be redacted) |
| `bot-conditions`, `unsound-contains`, `unsound-condition` | `if: github.actor == 'dependabot[bot]'`; `contains('refs/heads/main', github.ref)`; multi-line `if: \|` with `${{ }}` | Check `github.event.pull_request.user.login` plus trigger; `contains(fromJSON('["a","b"]'), x)`; single-expression `if:` |
| `insecure-commands` | `ACTIONS_ALLOW_UNSECURE_COMMANDS: true` | Use `$GITHUB_ENV`/`$GITHUB_PATH` files |
| `hardcoded-container-credentials` | `credentials: {password: hunter2}` | `${{ secrets.REGISTRY_TOKEN }}` or OIDC |
| `self-hosted-runner` | Self-hosted on public repo | GitHub-hosted or ephemeral isolated runners |
| `known-vulnerable-actions`, `archived-uses`, `typosquat-uses` | Old vulnerable/abandoned/look-alike actions | Maintained, verified-publisher actions at patched SHA |
| `use-trusted-publishing` | `NPM_TOKEN` / `PYPI_API_TOKEN` for publish | OIDC Trusted Publishing |
| `dependabot-execution`, `dependabot-cooldown` | `insecure-external-code-execution: allow`; no cooldown | Leave disabled; set `cooldown` days |
| `github-app` | App token with all repos/permissions, never revoked | Scope `repositories` + `permission-*`; let the action revoke |
| `insecure-url-scheme`, `obfuscation`, `misfeature` | `http://` downloads; obfuscated expressions; `shell: cmd` | HTTPS + checksum; plain expressions; `bash`/`pwsh` |

## Attacker-controllable contexts (never inline into code)
`github.event.issue.title/body`, `github.event.pull_request.title/body/head.ref/head.label`, `github.event.comment.body`, `github.event.review.body`, `github.event.head_commit.message/author.*`, `github.event.commits.*`, `github.head_ref`, `github.event.workflow_run.head_branch`, `github.event.pages.*.page_name`, inputs of `workflow_dispatch`/`repository_dispatch` from less-trusted actors, step outputs derived from any of these.

```yaml
# Do: data via env, quoted; permissions minimal; credentials not persisted
on: pull_request
permissions: {}
jobs:
  lint-title:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<SHA> # vX.Y.Z
        with:
          persist-credentials: false
      - env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: ./scripts/check-title.sh "$PR_TITLE"
```

## OIDC to cloud
```yaml
  deploy:
    runs-on: ubuntu-latest
    environment: production          # required reviewers + branch rule
    permissions:
      contents: read
      id-token: write                # only this job
    steps:
      - uses: aws-actions/configure-aws-credentials@<SHA> # vX.Y.Z
        with:
          role-to-assume: arn:aws:iam::<account>:role/deploy-prod
          aws-region: eu-west-1
```
Trust policy must pin `token.actions.githubusercontent.com:aud = sts.amazonaws.com` and `sub = repo:<org>/<repo>:environment:production` (no wildcards on org/repo). Same idea for GCP Workload Identity Federation (attribute condition on `assertion.repository`) and Azure federated credentials.

## Pipeline-wide controls
| Don't | Do |
|---|---|
| Anyone can push to `main` / edit workflows | Branch protection/rulesets, required reviews, CODEOWNERS on `.github/workflows/` |
| Run fork PR workflows automatically | "Require approval for all external contributors" |
| Deploy from any branch | Environment branch rules; tags signed/protected |
| Build artifacts not traceable | Provenance attestations; SBOM ([supply-chain.md](supply-chain.md)) |
| Secrets echoed in logs (`set -x`, `env`) | `::add-mask::` for derived values; no `set -x` around secrets |
| AI agent actions with write tokens on untrusted triggers | Read-only token, trusted triggers only, no shell on issue/PR text ([ai-llm-apps.md](ai-llm-apps.md)) |
| GitLab: protected variables on unprotected branches; `CI_JOB_TOKEN` broad allowlist | Protected + masked variables, job token scope allowlist, `id_tokens:` for OIDC |

## References
- [../vendor/owasp-cheatsheets/cheatsheets/CI_CD_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/CI_CD_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.md)
- [../vendor/owasp-top10/2025/docs/en/A03_2025-Software_Supply_Chain_Failures.md](../vendor/owasp-top10/2025/docs/en/A03_2025-Software_Supply_Chain_Failures.md)
- zizmor audits: https://docs.zizmor.sh/audits/
- GitHub Actions security hardening: https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions
- GitHub OIDC: https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/about-security-hardening-with-openid-connect
