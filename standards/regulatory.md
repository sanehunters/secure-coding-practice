# Regulatory & Compliance Frameworks → Coding Obligations

Scope: what common regulations and control frameworks require of application code and the SDLC, translated into concrete engineering tasks and master-checklist IDs.

> **Disclaimer:** This is engineering guidance, not legal advice. Confirm scope and interpretation with your compliance or legal team.

## TL;DR rules
- Regulations rarely name coding techniques. They require **secure development processes, specific technical safeguards, and evidence**. Our checklists provide the techniques; your CI provides the evidence.
- Almost every framework asks for the same core: **secure SDLC + training**, **code review/testing before release**, **known-vulnerability management (SBOM, patch SLAs)**, **access control + MFA**, **encryption in transit/at rest**, **audit logging**, **change control**, **secure defaults**.
- Keep evidence automatically: PR reviews, SAST/SCA/secret-scan reports, SBOMs, signed artifacts, test results. Agents: don't delete or bypass these.
- **PCI DSS 4.0.1 Req 6.2.4** is the most code-specific requirement here. It lists attack classes you must prevent, and maps almost 1:1 to IV/OE/DB/MEM/CRY/BIZ/AC.
- **EU CRA** (Regulation (EU) 2024/2847) makes secure-by-default, no known exploitable vulns, SBOMs, security updates and vulnerability handling **legal obligations** for products with digital elements sold in the EU.
- Personal or health data in scope → also apply [PRIV](../checklists/master-checklist.md#22-privacy-priv) and [privacy-data-protection](../domains/privacy-data-protection.md).

## PCI DSS v4.0.1: Requirement 6 (Develop and maintain secure systems and software)
| Req | Obligation (paraphrased) | Concrete coding/SDLC action | Master IDs |
|---|---|---|---|
| 6.2.1 | Develop bespoke and custom software securely, per industry standards, with security throughout the SDLC | Follow this KB; threat-model new flows | SCP-BIZ-11, all categories |
| 6.2.2 | Train developers in secure coding (incl. relevant tools) at least every 12 months | Human/org task; this KB can support training | n/a |
| 6.2.3 | Review bespoke/custom code before release to find and fix coding vulnerabilities | PR review + SAST on every change; block merge on findings | SCP-CICD-06 |
| 6.2.3.1 | Manual reviews: by someone other than the author, knowledgeable in code review, approved by management before release | Required reviewers / CODEOWNERS; no self-approval | SCP-SUP-11, SCP-CICD-10 |
| 6.2.4 | Use engineering techniques to prevent common attacks: injection (SQL, LDAP, XPath, OS command, etc.); attacks on data and data structures (buffer, pointer, input, shared-data manipulation); attacks on crypto usage; business-logic attacks (API abuse, XSS, CSRF); attacks on access-control mechanisms; high-risk vulns from 6.3.1 | Parameterize, encode, validate, memory-safe code, vetted crypto, server-side business rules, CSRF tokens, authz on every request | SCP-IV-*, SCP-OE-*, SCP-DB-*, SCP-MEM-*, SCP-CRY-*, SCP-BIZ-*, SCP-SESS-16, SCP-AC-* |
| 6.3.1 | Identify security vulnerabilities from industry sources and risk-rank them | SCA and advisory monitoring in CI | SCP-SUP-04 |
| 6.3.2 | Keep an inventory of bespoke/custom software and third-party components | SBOM per release | SCP-SUP-05, SCP-CFG-14 |
| 6.3.3 | Install critical/high security patches within one month of release | Automated dependency PRs with an SLA | SCP-CFG-02, SCP-SUP-04 |
| 6.4.1 / 6.4.2 | Protect public-facing web apps: (6.4.2) an automated technical solution (e.g. WAF) that detects and prevents web attacks | Deploy and configure a WAF; still fix root causes in code | SCP-CFG-* |
| 6.4.3 | Manage payment-page scripts in the browser: authorize each one, assure integrity, keep an inventory with justification | SRI + CSP + script inventory | SCP-SUP-08, SCP-OE-09 |
| 6.5.1–6.5.6 | Change management: documented changes; separate pre-prod; separation of duties; no live PANs in pre-prod; remove test data and accounts before production | Protected envs, approvals, synthetic test data, strip test accounts | SCP-CFG-15, -16, SCP-CFG-07, SCP-CICD-10 |

Related: Req 8 (authentication: e.g. 8.3.6 passwords ≥12 chars, MFA per 8.4) → SCP-AUTH-*; Req 4 (strong crypto in transit) → SCP-COM-*; Req 10 (audit logs) → SCP-LOG-*; 11.6.1 (change/tamper detection on payment pages) → SCP-SUP-08.

## ISO/IEC 27001:2022 Annex A (technological controls for development)
| Control | Title | Concrete coding/SDLC action | Master IDs |
|---|---|---|---|
| A.8.25 | Secure development life cycle | Defined secure SDLC: requirements → design review → secure coding → testing → release gates | SCP-CICD-06, SCP-BIZ-11, [nist-ssdf](nist-ssdf.md) |
| A.8.26 | Application security requirements | Write security requirements per feature (authn, authz, data classification, logging) | SCP-AC-24, SCP-DP-13 |
| A.8.27 | Secure system architecture and engineering principles | Defense in depth, least privilege, secure defaults, fail closed | SCP-AC-03, SCP-CFG-17, SCP-IAC-04 |
| A.8.28 | Secure coding | Apply secure coding standards; review code; manage third-party libraries | All of [master-checklist](../checklists/master-checklist.md), SCP-SUP-03 |
| A.8.29 | Security testing in development and acceptance | SAST/DAST/SCA, security unit tests, acceptance tests for security requirements | SCP-AC-26, SCP-MEM-13, SCP-CICD-06 |

Neighbouring controls developers touch: A.8.4 Access to source code (SCP-SUP-11) · A.8.8 Management of technical vulnerabilities (SCP-SUP-04) · A.8.9 Configuration management (SCP-CFG-13) · A.8.15 Logging (SCP-LOG-*) · A.8.24 Use of cryptography (SCP-CRY-*) · A.8.31 Separation of development, test and production environments (SCP-CFG-15) · A.8.32 Change management (SCP-CFG-16) · A.8.33 Test information (SCP-PRIV-01).

## GDPR (Regulation (EU) 2016/679)
| Article | Obligation | Concrete coding action | Master IDs |
|---|---|---|---|
| Art. 25(1) | Data protection by design: appropriate technical measures (e.g. pseudonymisation, data minimisation) built into processing | Collect only needed fields; pseudonymize; privacy threat model | SCP-PRIV-01, -05, -12 |
| Art. 25(2) | Data protection by default: only data necessary for each purpose; not public by default | Private defaults; opt-in for optional processing; minimal API responses | SCP-PRIV-02, SCP-DP-14 |
| Art. 32(1)(a) | Pseudonymisation and encryption of personal data | Field-level encryption, TLS everywhere, key management | SCP-PRIV-05, SCP-DP-03, SCP-COM-01, SCP-CRY-06 |
| Art. 32(1)(b) | Ongoing confidentiality, integrity, availability and resilience | Access control, integrity checks, rate limits, backups | SCP-AC-*, SCP-GEN-18 |
| Art. 32(1)(c) | Restore availability and access in a timely manner after an incident | Tested backup/restore; no single points of failure | n/a (ops) |
| Art. 32(1)(d) | Regularly test and evaluate the effectiveness of measures | Security tests in CI; periodic pentest | SCP-CICD-06 |
| Art. 5(1)(e), 17 | Storage limitation; right to erasure | TTL/deletion jobs; delete across derived stores | SCP-PRIV-03, -04, SCP-DP-11 |
| Art. 33 | Notify the supervisory authority within 72 hours of becoming aware of a breach | Logging sufficient to scope an incident | SCP-PRIV-10, SCP-LOG-08 |

## HIPAA Security Rule: technical safeguards (45 CFR 164.312)
(R) = required, (A) = addressable (implement it, or document why an equivalent alternative is reasonable).

| Standard | Implementation spec | Concrete coding action | Master IDs |
|---|---|---|---|
| 164.312(a)(1) Access control | (a)(2)(i) Unique user identification (R) | No shared accounts; every action tied to a user ID | SCP-AUTH-01, SCP-LOG-09 |
| | (a)(2)(ii) Emergency access procedure (R) | Audited break-glass access path | SCP-AC-27, SCP-LOG-21 |
| | (a)(2)(iii) Automatic logoff (A) | Idle and absolute session timeouts | SCP-SESS-07, -08 |
| | (a)(2)(iv) Encryption and decryption (A) | Encrypt ePHI at rest | SCP-DP-03, SCP-IAC-05 |
| 164.312(b) Audit controls | — | Record and examine activity on systems containing ePHI | SCP-LOG-08..24 |
| 164.312(c)(1) Integrity | (c)(2) Mechanism to authenticate ePHI (A) | Integrity checks/MACs; prevent unauthorized modification | SCP-AC-16, SCP-CRY-08 |
| 164.312(d) Person or entity authentication | — | Strong auth, MFA | SCP-AUTH-08, -34 |
| 164.312(e)(1) Transmission security | (e)(2)(i) Integrity controls (A); (e)(2)(ii) Encryption (A) | TLS 1.2+ everywhere, cert validation | SCP-COM-01, -06, -09 |

HHS published a proposed rule (NPRM, January 2025) to strengthen the Security Rule, including making most specs required and requiring encryption and MFA. Check its current status before relying on the (A)/(R) split.

## EU Cyber Resilience Act (Regulation (EU) 2024/2847)
In force 10 Dec 2024; reporting obligations apply from 11 Sep 2026; most obligations, including Annex I, apply from 11 Dec 2027.

| Annex I ref | Essential requirement (paraphrased) | Concrete coding action | Master IDs |
|---|---|---|---|
| Part I (2)(a) | No known exploitable vulnerabilities when placed on the market | SCA gate on release; fix or justify every known vuln | SCP-SUP-04, SCP-CFG-02 |
| Part I (2)(b) | Secure-by-default configuration, with a way to reset to the original state | Secure defaults; factory reset | SCP-CFG-17, -18 |
| Part I (2)(c) | Vulnerabilities fixable through security updates (automatic by default, with opt-out) | Signed, automatic update mechanism | SCP-GEN-12, SCP-MOB-12 |
| Part I (2)(d) | Protection from unauthorized access (authn, identity and access management), reporting possible unauthorized access | Authn/authz, MFA, logging of access failures | SCP-AUTH-*, SCP-AC-*, SCP-LOG-16, -17 |
| Part I (2)(e) | Confidentiality of stored, transmitted and processed data (state-of-the-art encryption) | Encryption at rest and in transit | SCP-CRY-*, SCP-COM-*, SCP-DP-03 |
| Part I (2)(f) | Integrity of data, commands, programs and configuration; report corruption | Signed code and config, integrity checks, input validation | SCP-GEN-03, SCP-SUP-06, SCP-IV-* |
| Part I (2)(g) | Data minimisation | Process only what's necessary | SCP-PRIV-01 |
| Part I (2)(h) | Availability of essential functions, incl. resilience against DoS | Resource limits, rate limiting | SCP-GEN-18, SCP-API-04 |
| Part I (2)(i) | Minimise negative impact on other devices and networks | Bounded outbound traffic; no amplification | SCP-CFG-22 |
| Part I (2)(j) | Limit attack surfaces, including external interfaces | Remove unused endpoints, features, ports | SCP-CFG-06, -19, SCP-API-09 |
| Part I (2)(k) | Reduce incident impact with exploitation-mitigation mechanisms | Memory safety, hardening flags, sandboxing, least privilege | SCP-MEM-07, -10, SCP-IAC-01 |
| Part I (2)(l) | Record and monitor relevant internal activity (with user opt-out) | Security event logging | SCP-LOG-08..23 |
| Part I (2)(m) | Users can securely and easily remove all data and settings | Secure wipe / account deletion | SCP-PRIV-04 |
| Part II (1) | Identify and document vulnerabilities and components, incl. a machine-readable SBOM | SBOM per release | SCP-SUP-05 |
| Part II (2)–(3) | Remediate without delay; regular security testing and review | Patch SLAs; security tests in CI | SCP-SUP-04, SCP-CICD-06 |
| Part II (4)–(6) | Publicly disclose fixed vulnerabilities; coordinated vulnerability disclosure policy; contact address | `SECURITY.md`, CVD process, advisories | n/a (process) |
| Part II (7)–(8) | Distribute updates securely; disseminate security updates without delay and free of charge | Signed update channel | SCP-GEN-12, SCP-SUP-06 |

## NIST SP 800-53 Rev. 5 (release 5.2.0): developer-facing controls
| Control | Title | Concrete action | Master IDs |
|---|---|---|---|
| SA-8 | Security and Privacy Engineering Principles | Least privilege, fail-secure, minimize attack surface | SCP-AC-03, SCP-CFG-06 |
| SA-11 | Developer Testing and Evaluation | Security test plan and evidence per release | SCP-CICD-06 |
| SA-11(1) | Static Code Analysis | SAST in CI | SCP-CICD-06 |
| SA-11(2) | Threat Modeling and Vulnerability Analyses | STRIDE per feature ([threat modeling](threat-modeling-attack-killchain.md)) | SCP-BIZ-11 |
| SA-11(4) | Manual Code Reviews | Required human review on security-relevant changes | SCP-SUP-11 |
| SA-11(5) | Penetration Testing | Periodic pentest | n/a |
| SA-11(8) | Dynamic Code Analysis | DAST, fuzzing | SCP-MEM-13 |
| SA-11(9) | Interactive Application Security Testing | IAST in test environments | n/a |
| SA-15 | Development Process, Standards, and Tools | Documented secure SDLC, toolchain config | SCP-CICD-*, [nist-ssdf](nist-ssdf.md) |
| SA-15(5) | Attack Surface Reduction | Remove unused features and endpoints | SCP-CFG-06, SCP-API-09 |
| SA-15(7) | Automated Vulnerability Analysis | SCA and vulnerability scanning | SCP-SUP-04 |
| SI-10 | Information Input Validation | Validate syntax and semantics of inputs | SCP-IV-* |
| SI-10(5) | Restrict Inputs to Trusted Sources and Approved Formats | Allowlisted sources and schemas | SCP-IV-14, SCP-IV-18 |
| SI-10(6) | Injection Prevention | Parameterization and encoding | SCP-DB-01, SCP-OE-* |
| SI-11 | Error Handling | Generic errors, no sensitive details | SCP-LOG-01..04 |
| SR-4 | Provenance | Track component and artifact provenance | SCP-SUP-05, -06 |

## CISA Secure by Design Pledge (May 2024): seven goals
| Goal | What to demonstrate | Master IDs |
|---|---|---|
| Multi-factor authentication | Measurably increase MFA use across products | SCP-AUTH-34 |
| Default passwords | Measurably reduce default passwords | SCP-AUTH-32, SCP-CFG-18 |
| Reducing entire classes of vulnerability | Measurable reduction of a vulnerability class (e.g. SQLi via parameterized queries, memory safety via memory-safe languages) | SCP-DB-01, SCP-OE-03, SCP-MEM-10 |
| Security patches | Increase customers' installation of security patches | SCP-GEN-12 |
| Vulnerability disclosure policy | Publish a VDP authorizing good-faith testing | n/a (process) |
| CVEs | Publish CVEs with CWE (and CPE) fields, in a timely manner | [cwe-top25-capec](cwe-top25-capec.md) |
| Evidence of intrusions | Give customers logs to gather evidence of intrusions | SCP-LOG-08, SCP-IAC-10 |

## SOC 2 (AICPA Trust Services Criteria): CC8.1 Change management
CC8.1: the entity authorizes, designs, develops or acquires, configures, documents, tests, approves and implements changes to infrastructure, data, software and procedures to meet its objectives.

| Evidence auditors expect | Concrete action | Master IDs |
|---|---|---|
| Every prod change is traceable to an approved ticket or PR | Protected branches, required review, linked issues | SCP-SUP-11, SCP-CFG-16 |
| Changes are tested before deploy | CI tests + security scans gate merges | SCP-CICD-06 |
| Separation of duties | Author ≠ approver; deploy approvals for prod | SCP-CICD-10 |
| Emergency changes are reviewed after the fact | Post-hoc review of break-glass deploys | SCP-CICD-12 |
| Infra and config changes are controlled | IaC in VCS with review and policy checks | SCP-IAC-08, SCP-CFG-13 |

## References
- PCI DSS v4.0.1 (June 2024): https://www.pcisecuritystandards.org/document_library/
- ISO/IEC 27001:2022: https://www.iso.org/standard/27001
- GDPR: https://eur-lex.europa.eu/eli/reg/2016/679/oj
- HIPAA Security Rule 45 CFR 164.312: https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C/section-164.312
- EU Cyber Resilience Act (Regulation (EU) 2024/2847): https://eur-lex.europa.eu/eli/reg/2024/2847/oj
- NIST SP 800-53 Rev. 5: https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final
- CISA Secure by Design Pledge: https://www.cisa.gov/securebydesign/pledge
- AICPA Trust Services Criteria: https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022
- Repo: [../checklists/master-checklist.md](../checklists/master-checklist.md) · [nist-ssdf.md](nist-ssdf.md) · [owasp.md](owasp.md)
