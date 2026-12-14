# Dependency freshness: current, maintained, unexploited packages

Scope: every time you add, upgrade, pin, or copy in a package, library, SDK, base image, runtime or GitHub Action.

## TL;DR rules
- **DEP-01** Your training data is stale. **Never trust a version number from memory.** Look up the current latest stable version before you write it into a manifest.
- **DEP-02** Before adding a package, confirm it **exists** and is the **intended** one (exact name, publisher, repo link). AI-hallucinated names get registered by attackers ("slopsquatting"). `CWE-1357`
- **DEP-03** Run `python3 -I <skill>/scripts/dep_check.py <eco>:<name>@<version>` for each new or upgraded dependency. One call, about 2 s. Exit code 1 means don't ship as is.
- **DEP-04** Use the **latest stable** release (not alpha/beta/rc). Don't pick an old major version "because the example used it". `CWE-1395`
- **DEP-05** **Zero known vulnerabilities** for the chosen version (OSV). If every version is affected, choose another package or apply the documented mitigation and leave a `SECURITY TODO`. `CWE-1395 · ASVS 5.0 V15.2.1 · OWASP A03:2025`
- **DEP-06** Anything in **CISA KEV** (actively exploited) or flagged **MAL-** (malicious) is a hard stop. Upgrade or remove it immediately.
- **DEP-07** No **deprecated, abandoned, archived or yanked** packages (e.g. npm `request`, `node-uuid`, PyPI `pycrypto`). Use the named successor. `CWE-1104`
- **DEP-08** Maintained means a release or commit within about 12 months, more than one maintainer for critical deps, and a security policy. Avoid single-function micro-packages; use the standard library.
- **DEP-09** Runtimes, frameworks and base images must be within vendor support. Check with `dep_check.py --eol <product> <version>` (e.g. `python 3.8` → EOL). `CWE-1329`
- **DEP-10** Pin exact versions and commit the lockfile. Install with the frozen/locked mode (`npm ci`, `pip install --require-hashes`, `go mod verify`, `cargo --locked`). Pin GitHub Actions and container images by SHA/digest. `ASVS 5.0 V15.2.4`
- **DEP-11** Install only from the expected registry or scope. Configure scoped registries to prevent dependency confusion. Don't `curl | sh` or install from random Git URLs or tarballs. `ASVS 5.0 V15.2.4`
- **DEP-12** Disable or allow-list install scripts where the tool supports it (`npm --ignore-scripts`, pnpm `onlyBuiltDependencies`), and review `postinstall` of new deps.
- **DEP-13** Fewer dependencies is safer. Each new dependency needs a reason a few lines of your own code can't cover.
- **DEP-14** Upgrade transitive vulnerabilities via overrides/resolutions (`overrides`, `resolutions`, `constraints.txt`, `replace` in go.mod) rather than ignoring them.
- **DEP-15** Keep an SBOM / inventory and a remediation SLA (e.g. critical ≤ 7 days) when the project is a product. `ASVS 5.0 V15.1.1, V15.1.2`

## Workflow when adding a dependency
1. Need it? Check the standard library or framework built-ins first.
2. Find the candidate on the official registry. Check name, publisher, downloads, repo link and last release.
3. `python3 -I dep_check.py npm:<name>` (no version) gives the latest version and whether any version has vulns.
4. Pin `latest` and re-run with `@<latest>`. Expect `✓ no known vulnerabilities`.
5. Add with the package manager (it updates the lockfile). Never hand-edit lockfiles.

## dep_check.py output → action
| Output | Action |
|---|---|
| `DOES NOT EXIST` | Wrong or hallucinated name. Find the real package; never "create" or guess a similar name |
| `MALICIOUS PACKAGE` | Hard stop. Remove it, tell the user, and rotate any secrets on machines that installed it |
| `ACTIVELY EXPLOITED (CISA KEV)` | Upgrade now. Tell the user (one line) |
| `known vulns affect version X` | Use the latest version. If that's still affected, check the advisory's fixed version or pick an alternative |
| `deprecated/abandoned` / `yanked` | Use the successor named in the message or a maintained alternative |
| `outdated` (no vulns) | Prefer latest stable for new code. For existing code, upgrade if in scope (see [legacy-code.md](legacy-code.md)) |
| `END-OF-LIFE` runtime | New code: target a supported version. Existing: flag with `SECURITY TODO` and suggest a migration path |
| `lookup failed` | Offline: apply the rules above manually and say the check couldn't run |

Note: meta-packages (e.g. `rails`) may show no vulns while their components (`actionpack`, `activerecord`) have them. Check the components that are actually installed (in the lockfile).

## Known deprecated → successor (common in AI-generated code)
| Don't | Do |
|---|---|
| npm `request`, `request-promise` | native `fetch` (Node 18+), `undici`, `axios` (latest) |
| npm `node-uuid` | `crypto.randomUUID()` or `uuid` (latest) |
| npm `crypto-js` for new code | WebCrypto / `node:crypto` |
| npm `moment` (new code) | `Temporal` / `date-fns` / `luxon` |
| PyPI `pycrypto` | `cryptography` or `pycryptodome` |
| PyPI `PyYAML` `yaml.load` | `yaml.safe_load` |
| Python `distutils`, `imp`, `asyncore`, `telnetlib`, `cgi` (removed in 3.12/3.13) | `setuptools`, `importlib`, `asyncio`, `subprocess`/libs, `email`/frameworks |
| Java `log4j` 1.x, Log4j 2 < 2.17.1 | Log4j 2 latest / Logback / SLF4J |
| `commons-collections` 3.x ≤ 3.2.1 | 4.x latest |
| .NET `BinaryFormatter`, `Newtonsoft.Json` < 13.0.1 | `System.Text.Json` / Newtonsoft latest |
| Go `io/ioutil`, `github.com/dgrijalva/jwt-go` | `io`/`os`, `github.com/golang-jwt/jwt/v5` |
| PHP `mysql_*`, `mcrypt` | PDO prepared statements, `sodium_*` / OpenSSL AEAD |
| Ruby `open-uri` `open()` with user input | `URI.open` with allow-listed URL or `Net::HTTP` |
| AngularJS 1.x, jQuery < 3.5, Bootstrap 3 | maintained frameworks / jQuery latest / Bootstrap 5 |
| Docker base `:latest` / EOL distros | pinned digest of a supported minimal/distroless image |

## References
- [supply-chain.md](supply-chain.md), [legacy-code.md](legacy-code.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md](../vendor/owasp-asvs-5.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)
- [../vendor/owasp-top10/2025/docs/en/A03_2025-Software_Supply_Chain_Failures.md](../vendor/owasp-top10/2025/docs/en/A03_2025-Software_Supply_Chain_Failures.md)
- OSV.dev https://osv.dev · CISA KEV https://www.cisa.gov/known-exploited-vulnerabilities-catalog · endoflife.date https://endoflife.date
- CWE-1104, CWE-1395, CWE-1357, CWE-1329 https://cwe.mitre.org
