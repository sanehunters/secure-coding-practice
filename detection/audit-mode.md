# Audit mode (only when the user explicitly asks)

Scope: one-line commands to run each scanner with JSON/SARIF output, and a hardened GitHub Actions snippet. Use only when the user asks for an audit, a scan or security CI. During normal coding, self-review instead ([README.md](README.md)).

## TL;DR rules
- **DET-AUD-01** Do not run scanners by default. Run them only on explicit request ("audit", "scan", "add security CI").
- **DET-AUD-02** Run scanners on untrusted repos only in a sandbox: read-only mount, no credentials, network limited to rule/advisory downloads.
- **DET-AUD-03** Prefer SARIF (`code scanning` upload, IDE viewers) or JSON (scripted triage); write reports outside the source tree or to a gitignored folder.
- **DET-AUD-04** Never print secret-scanner matches to the console or chat; report file, line, rule and fingerprint only (`gitleaks --redact`).
- **DET-AUD-05** Triage every finding: confirm, fix, or suppress with a rule-specific, justified annotation. Don't bulk-suppress or baseline real issues.
- **DET-AUD-06** In CI: pin actions to full commit SHAs, pin tool versions, default `permissions: {}`, `persist-credentials: false`, trigger on `pull_request` (not `pull_request_target`).
- **DET-AUD-07** Scanners that send code to a SaaS (Semgrep AppSec Platform, AI reviewers) need the user's approval for that data flow.

## One-liners
| Tool | Command (pin the tool version you install) |
|---|---|
| Semgrep | `semgrep scan --config p/security-audit --config p/owasp-top-ten --metrics=off --sarif -o semgrep.sarif .` (`--json` for JSON) |
| Opengrep | `opengrep scan --config <local-rules-dir> --sarif -o opengrep.sarif .` (same rule syntax as Semgrep) |
| CodeQL | `codeql database create db --language=<lang> --source-root . && codeql database analyze db codeql/<lang>-queries:codeql-suites/<lang>-security-extended.qls --format=sarif-latest --output=codeql.sarif` |
| Bandit | `bandit -r . -f json -o bandit.json` (`-f sarif` with the `bandit[sarif]` extra) |
| gosec | `gosec -fmt=sarif -out=gosec.sarif ./...` |
| govulncheck | `govulncheck -format sarif ./... > govulncheck.sarif` |
| Brakeman | `brakeman -q -f sarif -o brakeman.sarif` (`-f json` for JSON) |
| ESLint security | `npx eslint . -f json -o eslint.json` (with `eslint-plugin-security`, `eslint-plugin-no-unsanitized` in config) |
| SpotBugs + FindSecBugs | `mvn com.github.spotbugs:spotbugs-maven-plugin:check` with the `findsecbugs-plugin` and `<sarifOutput>true</sarifOutput>` |
| Psalm | `vendor/bin/psalm --taint-analysis --report=psalm.sarif` |
| .NET analyzers | `dotnet build /p:AnalysisMode=All /p:ErrorLog=roslyn.sarif` |
| Gitleaks | `gitleaks git --redact --report-format sarif --report-path gitleaks.sarif` (`gitleaks dir .` for working tree) |
| TruffleHog | `trufflehog git file://. --results=verified,unknown --json > trufflehog.json` |
| OSV-Scanner | `osv-scanner scan source -r --format sarif --output osv.sarif .` |
| Trivy | `trivy fs --scanners vuln,secret,misconfig --format sarif -o trivy.sarif .` (`trivy image <ref>` for images, `trivy config .` for IaC) |
| Checkov | `checkov -d . -o sarif --output-file-path checkov-results` |
| KICS | `kics scan -p . -o kics-results --report-formats sarif,json` |
| zizmor | `zizmor --format sarif . > zizmor.sarif` (`--format json`; add `--offline` without network) |
| Claude Code | `/security-review` in a session on the branch, or the `anthropics/claude-code-security-review` action on trusted PRs |

## GitHub Actions example
Replace each `<SHA>` with the full 40-character commit SHA of the release named in the comment (zizmor `unpinned-uses`, `ref-version-mismatch`).

```yaml
name: security-scan
on:
  pull_request:
  push:
    branches: [main]
permissions: {}            # nothing by default; grant per job
concurrency:
  group: security-${{ github.ref }}
  cancel-in-progress: true
jobs:
  sast:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # upload SARIF only
    steps:
      - uses: actions/checkout@<SHA> # vX.Y.Z
        with:
          persist-credentials: false
      - uses: actions/setup-python@<SHA> # vX.Y.Z
        with:
          python-version: "3.12"
      - run: pipx install "semgrep==<version>" && pipx install "zizmor==<version>"
      - run: semgrep scan --config p/security-audit --metrics=off --sarif -o semgrep.sarif .
      - run: zizmor --format sarif . > zizmor.sarif
```

```yaml
      # continuation of the sast job
      - uses: github/codeql-action/upload-sarif@<SHA> # vX.Y.Z
        if: always()
        with:
          sarif_file: semgrep.sarif
          category: semgrep
      - uses: github/codeql-action/upload-sarif@<SHA> # vX.Y.Z
        if: always()
        with:
          sarif_file: zizmor.sarif
          category: zizmor
  secrets:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<SHA> # vX.Y.Z
        with:
          fetch-depth: 0             # history is scanned
          persist-credentials: false
      - uses: gitleaks/gitleaks-action@<SHA> # vX.Y.Z
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

Notes
- No `${{ github.event.* }}` in `run:` steps (zizmor `template-injection`).
- Dependabot / Renovate keeps the pinned SHAs current; set a cooldown (zizmor `dependabot-cooldown`).
- For AI review actions, require maintainer approval for external contributors first ([ai-security-review.md](ai-security-review.md)).

## References
- [../vendor/owasp-cheatsheets/cheatsheets/CI_CD_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/CI_CD_Security_Cheat_Sheet.md)
- [../domains/ci-cd.md](../domains/ci-cd.md)
- Semgrep CLI: https://semgrep.dev/docs/cli-reference
- CodeQL CLI: https://docs.github.com/en/code-security/codeql-cli
- Gitleaks: https://github.com/gitleaks/gitleaks · TruffleHog: https://github.com/trufflesecurity/trufflehog
- OSV-Scanner: https://google.github.io/osv-scanner/
- Trivy: https://trivy.dev/ · Checkov: https://www.checkov.io/ · KICS: https://docs.kics.io/
- zizmor: https://docs.zizmor.sh/
