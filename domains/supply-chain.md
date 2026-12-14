# Software supply chain and dependencies

Scope: adding, pinning, verifying and updating third-party packages, models and build inputs; provenance (SLSA, Sigstore), SBOMs, and defences against typosquatting, dependency confusion and slopsquatting of AI-hallucinated packages.

## TL;DR rules
- **SUPPLY-01** Before adding a package, verify it exists, is the one you intend (exact name, owner, repo link), is maintained, and is actually needed. Never install a name you only "remember" or that an LLM suggested without checking the registry.
- **SUPPLY-02** Prefer the standard library or an existing dependency over a new one.
- **SUPPLY-03** Commit lockfiles and install from them in CI (`npm ci`, `pnpm install --frozen-lockfile`, `pip install --require-hashes -r requirements.txt` / `uv sync --locked`, `poetry install --sync`, `cargo build --locked`, `go mod verify`).
- **SUPPLY-04** Pin exact versions (and hashes where the ecosystem supports it); no `latest`, `*`, unbounded ranges or Git branch refs.
- **SUPPLY-05** Pin container base images and CI actions by digest/commit SHA ([ci-cd.md](ci-cd.md), [iac-containers-cloud.md](iac-containers-cloud.md)).
- **SUPPLY-06** Configure private package names to resolve **only** from your private registry (scopes, `--index-url` not `--extra-index-url`, namespace reservation).
- **SUPPLY-07** Disable or allowlist install-time scripts (`npm ci --ignore-scripts`, pnpm `onlyBuiltDependencies`); never `curl | sh` an installer.
- **SUPPLY-08** Don't adopt a release in its first days: use update cooldowns (Dependabot `cooldown`, Renovate `minimumReleaseAge`, pnpm `minimumReleaseAge`, uv `exclude-newer`).
- **SUPPLY-09** Upgrade dependencies with known vulnerabilities within the documented time frame; don't stay on unmaintained packages.
- **SUPPLY-10** Publish with provenance: CI-built, Trusted Publishing (OIDC), signed artifacts/attestations (Sigstore), never from a laptop with a long-lived token.
- **SUPPLY-11** Generate an SBOM (CycloneDX or SPDX) per release artifact and keep it with the artifact.
- **SUPPLY-12** Verify integrity of anything downloaded at build time (checksum or signature) before use.
- **SUPPLY-13** Treat ML models and datasets as dependencies: pin revision, prefer safetensors, never load pickled weights from untrusted sources.

Map: CWE-1395, CWE-1104, CWE-1357, CWE-494, CWE-829, CWE-427 · ASVS 5.0 V15.1.1, V15.1.2, V15.2.1, V15.2.4, V15.2.5 · OWASP A03:2025, A08:2025 · LLM03:2025

## Verify a package before adding it (slopsquatting, typosquatting)
LLMs hallucinate plausible package names; attackers register them ("slopsquatting"). Typosquats imitate popular names (`reqeusts`, `python-dateutil` vs `dateutil`).

1. Query the registry **without installing** (installing runs scripts): `npm view <name> repository.url time.created maintainers`, `pip index versions <name>` or `https://pypi.org/pypi/<name>/json`, `go list -m -versions <module>`, `cargo search <name>`, `gem info -r <name>`.
2. Confirm the name matches the project's official docs/README exactly (scope, hyphens, case).
3. Check signals: source repo exists and links back, age, release history, download counts, maintainers, recent ownership change, install scripts, provenance attestation.
4. Reject if: created very recently, no repo, name one edit away from a popular package, repo does not match, or it is not in the official docs.
5. Add via the package manager so the lockfile records version + integrity hash; tell the user what you added and why.

| Don't (insecure) | Do (secure) | Why / CWE |
|---|---|---|
| `pip install fastapi-auth-helper` because it "sounds right" | Find the library in official docs; verify on registry first | CWE-1357 |
| `npm install` from a README of an unknown repo | Review `package.json` scripts; `npm ci --ignore-scripts` then allowlist builds | CWE-829 |
| `"lodash": "^4"` with no lockfile | Lockfile committed; exact versions for apps | CWE-1395 |
| `pip install --extra-index-url https://internal/simple mylib` | `--index-url https://internal/simple` (proxy that mirrors PyPI), or uv `index` with `explicit = true` | Dependency confusion, CWE-427 |
| Unscoped internal npm package `billing-core` | `@corp/billing-core` with `.npmrc`: `@corp:registry=https://npm.corp/` | Dependency confusion |
| `go get github.com/x/y@master` | `go get github.com/x/y@v1.4.2`; commit `go.sum` | Mutable ref |
| `curl https://get.tool.sh \| sh` in Dockerfile/CI | Download pinned release, verify SHA-256 or Sigstore signature, then run | CWE-494 |
| `FROM node:latest` | `FROM node:22-slim@sha256:<digest>` | Mutable tag |
| `AutoModel.from_pretrained("org/model")` | `from_pretrained("org/model", revision="<commit-sha>", use_safetensors=True)` | Bandit B615; LLM03:2025 |
| `torch.load(path)` on downloaded weights | `torch.load(path, weights_only=True)` or safetensors | CWE-502 |

## Lockfiles and installs per ecosystem
| Ecosystem | Lock / integrity | CI install |
|---|---|---|
| npm / pnpm / Yarn | `package-lock.json` / `pnpm-lock.yaml` / `yarn.lock` (integrity hashes) | `npm ci`, `pnpm install --frozen-lockfile`, `yarn install --immutable` |
| Python | `uv.lock`, `poetry.lock`, or `requirements.txt` compiled with `--generate-hashes` | `uv sync --locked`, `pip install --require-hashes --no-deps -r requirements.txt` |
| Go | `go.sum` + checksum DB (`GOSUMDB`, keep `GOFLAGS=-mod=readonly`) | `go mod download && go mod verify` |
| Rust | `Cargo.lock` | `cargo build --locked` |
| Java | Gradle dependency locking + `verification-metadata.xml`; Maven enforcer | `gradle --write-verification-metadata sha256` once, then verify |
| Ruby | `Gemfile.lock` | `bundle config set frozen true && bundle install` |
| .NET | `packages.lock.json` (`RestorePackagesWithLockFile`) | `dotnet restore --locked-mode` |

## Provenance, signing, SBOM
| Control | What to write |
|---|---|
| SLSA v1.0 Build track | Build on hosted CI from version-controlled definitions (L1/L2); isolated, non-forgeable provenance from the build platform (L3), e.g. GitHub artifact attestations or the SLSA GitHub generator |
| Sigstore | Sign images/blobs keylessly in CI: `cosign sign <image>@<digest>`; verify with `cosign verify --certificate-identity ... --certificate-oidc-issuer ...` before deploy |
| npm | `npm publish --provenance` from CI with OIDC; consumers `npm audit signatures` |
| PyPI | Trusted Publishing (OIDC) from CI; attestations are generated by `pypa/gh-action-pypi-publish` |
| SBOM | `syft <image> -o cyclonedx-json` / `trivy image --format cyclonedx` / `cdxgen`; attach as an attestation; one SBOM per artifact, regenerated each build |
| Admission | Verify signature + provenance at deploy (Kyverno/Sigstore policy-controller) |

## How scanners judge this (so your change passes)
- SCA (OSV-Scanner, Trivy, Dependabot) reads **lockfiles/SBOMs** and matches resolved versions to OSV/GHSA advisories, reachable or not. Upgrade the resolved version; don't just bump the range.
- Reachability tools (govulncheck) flag only called vulnerable symbols; still upgrade.
- zizmor flags `adhoc-packages`, `unpinned-uses`, `unpinned-images`, `unpinned-tools`, `typosquat-uses`, `use-trusted-publishing`; Checkov/Trivy flag `:latest` base images.
- AI reviewers flag new dependencies with no clear need, look-alike names and install scripts.

## References
- [../vendor/owasp-cheatsheets/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Dependency_Graph_SBOM_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Dependency_Graph_SBOM_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/NPM_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/NPM_Security_Cheat_Sheet.md)
- [../vendor/owasp-top10/2025/docs/en/A03_2025-Software_Supply_Chain_Failures.md](../vendor/owasp-top10/2025/docs/en/A03_2025-Software_Supply_Chain_Failures.md)
- [../vendor/owasp-llm-top10-2025/2_0_vulns/LLM03_SupplyChain.md](../vendor/owasp-llm-top10-2025/2_0_vulns/LLM03_SupplyChain.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md](../vendor/owasp-asvs-5.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)
- SLSA: https://slsa.dev/spec/v1.0/ · Sigstore: https://docs.sigstore.dev/ · OSV: https://osv.dev/
- CycloneDX: https://cyclonedx.org/ · SPDX: https://spdx.dev/
