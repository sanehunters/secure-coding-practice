# NIST SSDF (SP 800-218 v1.1) & SP 800-218A for AI

Scope: the Secure Software Development Framework practices and tasks, what an AI coding agent concretely does for each, and the AI-specific additions in SP 800-218A.

## TL;DR rules
- SSDF is **outcome-based**: it says *what* to achieve, not *how*. Our checklists supply the "how". Cite tasks as `SSDF PW.5.1`.
- Four groups: **PO** Prepare the Organization · **PS** Protect the Software · **PW** Produce Well-Secured Software · **RV** Respond to Vulnerabilities.
- The task an agent touches most is **PW.5.1** (follow secure coding practices). Every coding row in the master checklist maps to it implicitly.
- Agents also own **PW.4.1/PW.4.4** (vetting reused components), **PW.7.2** (reviewing code), **PW.8.2** (testing), **PW.9.1/PW.9.2** (secure defaults) and **RV.3.3** (fixing similar bugs).
- Org-level tasks (PO.2 roles/training, PO.1.3 third-party requirements, RV.1.3 disclosure policy) are human responsibilities. Agents support them but don't satisfy them alone.
- Some v1.1 IDs are **moved/withdrawn**: PW.3.1 → PO.1.3, PW.3.2 → PW.4.4, PW.4.3 → PW.1.3, PW.4.5 → PW.4.1 + PW.4.4, PW.5.2 → PW.5.1. Don't cite these in SP 800-218 context.
- **SP 800-218A** (July 2024) reuses the PW.3 practice ID for AI training-data integrity and adds PO.5.3, PS.1.2, PS.1.3, PW.3.1–PW.3.3. Write `(800-218A)` after the ID.
- US federal software suppliers attest to SSDF practices (CISA Secure Software Development Attestation Form); keep evidence such as CI logs, SBOMs and review records.

## PO: Prepare the Organization
| Practice / task | What it requires | What an AI coding agent does |
|---|---|---|
| PO.1 Define security requirements: PO.1.1, PO.1.2, PO.1.3 | Document security requirements for infrastructure/processes, for the software, and for third parties | Reads and follows repo security requirements (`SECURITY.md`, this KB); flags features with no stated requirement; records new requirements (e.g. authz policy, SCP-AC-24) |
| PO.2 Roles and responsibilities: PO.2.1, PO.2.2, PO.2.3 | Assign roles, train people, get management commitment | Not agent-owned. Agent follows CODEOWNERS and the escalation paths humans define |
| PO.3 Supporting toolchains: PO.3.1, PO.3.2, PO.3.3 | Specify tools, deploy them securely, have them generate evidence artifacts | Runs the configured linters, SAST, SCA and secret scanners; pins tool versions; doesn't disable or skip checks; keeps reports as artifacts (SCP-CICD-03, -06, -12) |
| PO.4 Security check criteria: PO.4.1, PO.4.2 | Define pass/fail criteria and collect data to check them | Treats failing security gates as blocking; reports quick-check results with IDs ([quick-check](../checklists/quick-check.md)) |
| PO.5 Secure environments: PO.5.1, PO.5.2 | Separate and protect dev/build/test/prod environments; harden dev endpoints | Never uses prod credentials in dev; respects sandboxing; least-privilege CI tokens; doesn't exfiltrate code or secrets to untrusted services (SCP-CICD-01, -02, -07) |

## PS: Protect the Software
| Practice / task | What it requires | What an AI coding agent does |
|---|---|---|
| PS.1 Protect all forms of code: PS.1.1 | Store code and config-as-code with least privilege and tamper protection | Works through branches and PRs; never force-pushes protected branches or bypasses review; keeps secrets out of the repo (SCP-SUP-11, SCP-CFG-16) |
| PS.2 Release integrity: PS.2.1 | Make integrity-verification information available (hashes, signatures) | Adds or keeps artifact signing and provenance steps (Sigstore/SLSA) in release workflows (SCP-SUP-06, SCP-CICD-08) |
| PS.3 Archive and protect releases: PS.3.1, PS.3.2 | Archive release files; collect and share provenance data (e.g. SBOM) for all components | Generates an SBOM per release; keeps lockfiles committed (SCP-SUP-05, -12, SCP-CFG-14) |

## PW: Produce Well-Secured Software
| Practice / task | What it requires | What an AI coding agent does |
|---|---|---|
| PW.1 Design to meet requirements and mitigate risk: PW.1.1, PW.1.2, PW.1.3 | Threat-model and risk-assess; track design decisions; use standardized security features | Runs a quick STRIDE/abuse-case pass for new flows ([threat modeling](threat-modeling-attack-killchain.md)); uses framework security features instead of custom code (SCP-BIZ-11, SCP-AUTH-03) |
| PW.2 Review the design: PW.2.1 | A qualified reviewer checks the design against requirements and risks | Writes a short security note in the PR (trust boundaries, authz model) so a human can review it |
| PW.4 Reuse well-secured software: PW.4.1, PW.4.2, PW.4.4 | Acquire, create and verify components; check third-party components meet requirements | Prefers stdlib and existing deps; vets new packages (exist, maintained, no CVEs, not typosquatted); pins with hashes (SCP-SUP-01, -03, -04) |
| PW.5 Secure coding: PW.5.1 | Follow secure coding practices suited to the language and environment | Applies [master-checklist](../checklists/master-checklist.md) and language docs (e.g. [python](../languages/python.md)); runs [quick-check](../checklists/quick-check.md) before "done" |
| PW.6 Secure build config: PW.6.1, PW.6.2 | Use compilers and build tools that improve security; choose and apply hardening flags | Keeps or turns on hardening (`-D_FORTIFY_SOURCE`, PIE, stack protector, `-Werror` for format issues); never downgrades warnings to get a build passing (SCP-MEM-07, SCP-CICD-09) |
| PW.7 Code review/analysis: PW.7.1, PW.7.2 | Decide on review/analysis approach; perform it and record results | Self-reviews the diff with the quick check; runs SAST; documents findings with rule and CWE IDs; asks for human review on security-sensitive changes |
| PW.8 Test executable code: PW.8.1, PW.8.2 | Decide on and perform security testing (dynamic, fuzz, pen test) | Writes negative tests (authz denial, invalid input, oversized payloads); adds fuzz targets for parsers (SCP-AC-26, SCP-MEM-13) |
| PW.9 Secure defaults: PW.9.1, PW.9.2 | Define a secure baseline and ship it as the default | Ships debug off, TLS on, least privilege and no default creds; makes insecure options explicit opt-in (SCP-CFG-17, -18) |

## RV: Respond to Vulnerabilities
| Practice / task | What it requires | What an AI coding agent does |
|---|---|---|
| RV.1 Identify and confirm vulnerabilities: RV.1.1, RV.1.2, RV.1.3 | Monitor sources (advisories, reports); review/test code for new vulns; have a disclosure policy | Triages SCA and advisory alerts on the repo; reproduces reported issues with a failing test; doesn't publish exploit details |
| RV.2 Assess, prioritize, remediate: RV.2.1, RV.2.2 | Analyse each vuln; plan and implement risk responses | Fixes with the smallest safe change, adds a regression test, notes CWE/severity in the PR (SCP-SUP-04, SCP-CFG-02) |
| RV.3 Root-cause analysis: RV.3.1, RV.3.2, RV.3.3, RV.3.4 | Find root causes; look for patterns; fix similar vulnerabilities; improve the SDLC | After a fix, greps for the same pattern elsewhere (RV.3.3); proposes a lint rule or checklist row to prevent recurrence (RV.3.4) |

## SP 800-218A: AI model development additions
SP 800-218A, *Secure Software Development Practices for Generative AI and Dual-Use Foundation Models: An SSDF Community Profile* (July 2024), adds AI-specific recommendations to existing SSDF tasks plus these new items:

| ID (800-218A) | Requirement | Agent action / master IDs |
|---|---|---|
| PO.5.3 | Continuously monitor software execution performance and behavior in development environments for suspicious activity | Don't disable environment monitoring; report anomalous tool or agent behavior |
| PS.1.2 | Protect training, testing, fine-tuning and aligning data from unauthorized access and modification | Least-privilege access to datasets; no datasets in public buckets (SCP-IAC-05) |
| PS.1.3 | Protect model weights and configuration parameters from unauthorized access and modification | Store weights with access control and integrity hashes; verify on load (SCP-AI-08) |
| PW.3 / PW.3.1 | Analyse data for poisoning, bias, homogeneity and tampering before use in training, testing, fine-tuning or aligning | Validate and filter datasets in pipelines (SCP-AI-09) |
| PW.3.2 | Track provenance of all training/testing/fine-tuning/aligning data; document data with unknown provenance | Record dataset source and hash in metadata (SCP-AI-09) |
| PW.3.3 | Include adversarial samples in training and testing data | Add adversarial and prompt-injection test cases to eval suites (SCP-AI-01) |

800-218A also attaches AI recommendations to existing tasks, e.g. RV.1.1 (log, monitor and analyse model inputs and outputs → SCP-AI-13) and RV.1.2 (scan and test AI models frequently). It cites the OWASP LLM Top 10 as an informative reference.

## References
- NIST SP 800-218 v1.1 (Feb 2022): https://csrc.nist.gov/pubs/sp/800/218/final · PDF https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218.pdf
- NIST SP 800-218A (July 2024): https://csrc.nist.gov/pubs/sp/800/218/a/final · PDF https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218A.pdf
- CISA Secure Software Development Attestation Form: https://www.cisa.gov/secure-software-attestation-form
- Repo: [../checklists/master-checklist.md](../checklists/master-checklist.md) · [regulatory.md](regulatory.md)
