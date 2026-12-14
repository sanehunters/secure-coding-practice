# Threat Modeling, Cyber Kill Chain & MITRE ATT&CK for Developers

Scope: how STRIDE, LINDDUN, the Lockheed Martin Cyber Kill Chain and MITRE ATT&CK relate to secure coding, and which controls in this repo break each attacker step.

## TL;DR rules
- These are **threat models and adversary-behavior catalogs, not coding standards**. They tell you *what could go wrong* and *how attackers operate*. The coding rules live in [master-checklist.md](../checklists/master-checklist.md).
- For any new feature that crosses a trust boundary (new endpoint, upload, auth flow, agent tool), spend 5 minutes on **STRIDE**: write down the boundary, the threats, and the master IDs that mitigate them.
- If the feature processes personal data, add a **LINDDUN** pass (privacy threats).
- Use the **Kill Chain** to explain *why* a control matters: most app-level controls break **Exploitation** (stage 4), and secrets/logging controls break later stages.
- Cite **ATT&CK technique IDs** (e.g. `T1190`) only in detection, incident or threat-intel contexts, never as a code requirement.
- Record threat-model output in the PR description or a `docs/threat-model.md`. This satisfies SSDF PW.1.1 and ASVS-style documentation requirements.

## STRIDE (security threats per element)
| Threat | Violated property | Typical code-level cause | Master IDs that mitigate |
|---|---|---|---|
| **S**poofing | Authentication | Missing or weak auth, unverified tokens, default credentials | SCP-AUTH-01, -08, -19, -32, -34, -36 · SCP-SESS-09 |
| **T**ampering | Integrity | Injection, mass assignment, unsigned client state, unpinned dependencies | SCP-DB-01 · SCP-OE-* · SCP-AC-16, -28 · SCP-SUP-01, -06 |
| **R**epudiation | Non-repudiation | No audit log, logs forgeable or deletable | SCP-LOG-08, -09, -10, -21, -24 |
| **I**nformation disclosure | Confidentiality | IDOR, verbose errors, secrets in code or logs, cleartext transport | SCP-AC-10 · SCP-LOG-01, -13 · SCP-CRY-12 · SCP-COM-01 · SCP-DP-14 |
| **D**enial of service | Availability | No limits, ReDoS, zip bombs, unbounded agent loops | SCP-GEN-18 · SCP-IV-17 · SCP-FILE-16, -17 · SCP-API-04 · SCP-AI-10 |
| **E**levation of privilege | Authorization | Missing function-level checks, injection to RCE, deserialization, over-privileged runtime | SCP-AC-05, -09 · SCP-GEN-02, -09, -13 · SCP-IAC-01, -04 · SCP-AI-03 |

**5-minute agent procedure:** (1) list the entry points and trust boundaries the change adds; (2) for each, ask the six STRIDE questions; (3) map each credible threat to master IDs; (4) implement them, or list the open ones in the PR.

## LINDDUN (privacy threats)
| Threat | Example in code | Master IDs |
|---|---|---|
| Linking | Same stable user ID shared with every third party | SCP-PRIV-11, SCP-DP-15 |
| Identifying | Re-identifiable "anonymous" exports; precise geolocation | SCP-PRIV-05, SCP-DP-17 |
| Non-repudiation | Logging that permanently ties users to sensitive actions they should be able to deny (e.g. whistle-blowing) | SCP-PRIV-06 |
| Detecting | Response differences reveal that a person has an account | SCP-AUTH-11 |
| Data disclosure | Over-collection, over-sharing, long retention | SCP-PRIV-01, -03, -09 · SCP-DP-14 |
| Unawareness | Hidden collection; no export or deletion path | SCP-PRIV-04, -07 · SCP-MOB-14 |
| Non-compliance | No lawful basis, no DPA, retention not enforced | SCP-PRIV-02, -03 · [regulatory.md](regulatory.md) |

## Lockheed Martin Cyber Kill Chain → controls that break each stage
| # | Stage | Attacker goal against an app | Secure-coding controls that break it |
|---|---|---|---|
| 1 | Reconnaissance | Find endpoints, versions, leaked code and secrets | Strip version headers and debug endpoints (SCP-CFG-12, -19); no `.git`/source maps (SCP-DP-04); no secrets in repos (SCP-CRY-12); API inventory, no shadow APIs (SCP-API-09); generic errors (SCP-LOG-01) |
| 2 | Weaponization | Build an exploit for a known weakness or vulnerable dependency | Patch and SCA (SCP-CFG-02, SCP-SUP-04); no EOL components (SCP-SUP-10). Fewer known vulns = nothing to weaponize |
| 3 | Delivery | Malicious request, upload, package, PR, or prompt-injected document | Input validation (SCP-IV-*); upload controls (SCP-FILE-03..07); dependency vetting and pinning (SCP-SUP-01..03); CI isolation of untrusted PRs (SCP-CICD-04); untrusted-content handling for LLMs (SCP-AI-01) |
| 4 | Exploitation | Trigger the bug: injection, XSS, deserialization, IDOR, memory corruption, SSRF | Parameterized queries, encoding, no shell or `eval` (SCP-DB-01, SCP-OE-03, SCP-GEN-02, -09); safe deserialization (SCP-GEN-13); authz on every object (SCP-AC-10); memory safety (SCP-MEM-*); SSRF allowlists (SCP-GEN-16) |
| 5 | Installation | Persist: web shell, backdoored dependency, modified pipeline | Non-executable, out-of-webroot uploads (SCP-FILE-05..07); read-only app files and containers (SCP-FILE-13, SCP-IAC-01); signed artifacts and provenance (SCP-SUP-06); protected branches and pipelines (SCP-CICD-10, -12) |
| 6 | Command & Control | Call out to attacker infrastructure | Egress allowlists (SCP-CFG-22); SSRF controls (SCP-GEN-16); sandboxed agent code without network (SCP-AI-12) |
| 7 | Actions on Objectives | Exfiltrate data, escalate, ransom, fraud | Least privilege everywhere (SCP-AC-23, SCP-DB-04, SCP-IAC-04); encryption at rest (SCP-DP-03); minimal responses (SCP-DP-14); rate and business limits (SCP-BIZ-02, SCP-API-04); security logging and alerting (SCP-LOG-08, -14) |

Defense in depth means breaking **several** stages: an exploited bug (stage 4) in a least-privileged, egress-restricted, well-logged service rarely reaches stage 7.

## MITRE ATT&CK (Enterprise) techniques relevant to application code
| Technique | Name | Typical app weakness | Preventive controls (master IDs) |
|---|---|---|---|
| T1190 | Exploit Public-Facing Application | Injection, deserialization, path traversal, SSRF, auth bypass | SCP-IV-*, SCP-OE-*, SCP-DB-01, SCP-GEN-13, SCP-GEN-16, SCP-FILE-15, SCP-CFG-02 |
| T1059 | Command and Scripting Interpreter | Command/code injection, `eval`, CI script injection | SCP-GEN-02, SCP-GEN-09, SCP-OE-06, SCP-CICD-05 |
| T1059.007 | Command and Scripting Interpreter: JavaScript | XSS, DOM injection | SCP-OE-03, SCP-OE-08, SCP-OE-09 |
| T1078 | Valid Accounts | Weak or default creds, no MFA, credential stuffing | SCP-AUTH-16, -19, -31, -32, -34 |
| T1078.004 | Valid Accounts: Cloud Accounts | Leaked long-lived cloud keys | SCP-CICD-02, SCP-IAC-03, SCP-IAC-04 |
| T1110.003 / T1110.004 | Brute Force: Password Spraying / Credential Stuffing | No throttling or breach checks | SCP-AUTH-16, SCP-AUTH-19, SCP-AUTH-31 |
| T1552.001 | Unsecured Credentials: Credentials In Files | Secrets in code, config, images, logs | SCP-CRY-12, SCP-CFG-20, SCP-IAC-03, SCP-LOG-13 |
| T1552.005 | Unsecured Credentials: Cloud Instance Metadata API | SSRF to the metadata endpoint | SCP-GEN-16, SCP-IAC-07 |
| T1195.001 | Supply Chain Compromise: Compromise Software Dependencies and Development Tools | Typosquats, dependency confusion, malicious install scripts | SCP-SUP-01..03, SCP-SUP-09 |
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Tampered builds or updates | SCP-SUP-06, SCP-GEN-12, SCP-CICD-03, -08 |
| T1505.003 | Server Software Component: Web Shell | Executable uploads in the web root | SCP-FILE-03..07, SCP-FILE-13 |
| T1539 | Steal Web Session Cookie | XSS plus non-HttpOnly cookies; session IDs in URLs | SCP-SESS-12, SCP-SESS-18..20, SCP-OE-03 |
| T1528 / T1550.001 | Steal Application Access Token / Use Alternate Authentication Material: Application Access Token | Tokens in localStorage or logs; no audience check; long-lived tokens | SCP-SESS-22, -23, SCP-AUTH-36, -37, SCP-LOG-13 |
| T1606 | Forge Web Credentials | Unverified JWT signature, `alg:none`, weak HMAC key | SCP-AUTH-36, SCP-CRY-12 |
| T1212 | Exploitation for Credential Access | Auth logic flaws, timing oracles | SCP-AUTH-10, -11, SCP-CRY-10 |
| T1068 | Exploitation for Privilege Escalation | Memory corruption in privileged code, over-privileged services | SCP-MEM-*, SCP-GEN-07, SCP-IAC-01 |
| T1213 / T1530 | Data from Information Repositories / Data from Cloud Storage | IDOR, public buckets | SCP-AC-10, SCP-IAC-05 |
| T1499.003 | Endpoint Denial of Service: Application Exhaustion Flood | Unbounded expensive operations | SCP-GEN-18, SCP-API-04, SCP-AI-10 |
| T1565 | Data Manipulation | Mass assignment, missing integrity checks, business-logic races | SCP-AC-28, SCP-BIZ-04, SCP-BIZ-07 |
| T1070 | Indicator Removal | Writable or deletable logs | SCP-LOG-11, SCP-LOG-24, SCP-IAC-10 |
| T1659 | Content Injection | Missing TLS/HSTS, untrusted third-party scripts | SCP-COM-01, SCP-COM-10, SCP-SUP-08 |

MITRE ATLAS (https://atlas.mitre.org/) is the ATT&CK-style catalog for attacks on AI/ML systems. Use it with [ai-llm-apps](../domains/ai-llm-apps.md) and LLM Top 10 mappings.

## References
- OWASP Threat Modeling Cheat Sheet: [`../vendor/owasp-cheatsheets/cheatsheets/Threat_Modeling_Cheat_Sheet.md`](../vendor/owasp-cheatsheets/cheatsheets/Threat_Modeling_Cheat_Sheet.md) · https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html
- OWASP Abuse Case Cheat Sheet: [`../vendor/owasp-cheatsheets/cheatsheets/Abuse_Case_Cheat_Sheet.md`](../vendor/owasp-cheatsheets/cheatsheets/Abuse_Case_Cheat_Sheet.md)
- LINDDUN: https://www.linddun.org/
- Lockheed Martin Cyber Kill Chain: https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html
- MITRE ATT&CK Enterprise: https://attack.mitre.org/ · MITRE ATLAS: https://atlas.mitre.org/
- CAPEC attack patterns per CWE: [cwe-top25-capec.md](cwe-top25-capec.md)
