# OWASP Standards → Repo Coverage

Scope: maps each item of the main OWASP standards to the repo docs and master-checklist IDs that implement it.

## TL;DR rules
- **Top 10:2025** is an awareness list of risk categories. Use it for reporting, not as a complete spec.
- **ASVS 5.0.0** is the verifiable requirement set. Cite requirement IDs (`V8.2.2`), not chapters, when you can.
- **API Top 10 2023**, **LLM Top 10 2025** and **MASVS** cover what the web Top 10 doesn't: APIs, GenAI and mobile.
- The **SCP Quick Reference** is the backbone of [master-checklist.md](../checklists/master-checklist.md); every SCP item is a row there.
- Top 10:2025 changes vs 2021: SSRF folded into **A01**, new **A03 Software Supply Chain Failures**, new **A10 Mishandling of Exceptional Conditions**, and XSS stays in **A05 Injection**.
- ASVS 5.0 renumbered every chapter. Don't reuse 4.0.3 IDs.
- Cite as `A01:2025`, `API1:2023`, `LLM01:2025`, `MASVS-STORAGE-1`, `ASVS V8.2.2`.

## OWASP Top 10:2025
| ID | Name | Repo docs | Master IDs |
|---|---|---|---|
| A01:2025 | Broken Access Control | [authorization](../domains/authorization.md), [ssrf](../domains/ssrf.md), [file-handling](../domains/file-handling.md) | SCP-AC-*, SCP-GEN-16, SCP-SESS-16, SCP-FILE-09/15 |
| A02:2025 | Security Misconfiguration | [iac-containers-cloud](../domains/iac-containers-cloud.md), [output-encoding-xss-browser](../domains/output-encoding-xss-browser.md) | SCP-CFG-*, SCP-IAC-*, SCP-GEN-14, SCP-SESS-18/19 |
| A03:2025 | Software Supply Chain Failures | [supply-chain](../domains/supply-chain.md), [ci-cd](../domains/ci-cd.md) | SCP-SUP-*, SCP-CICD-*, SCP-CFG-01/02 |
| A04:2025 | Cryptographic Failures | [cryptography](../domains/cryptography.md), [secrets](../domains/secrets.md) | SCP-CRY-*, SCP-COM-*, SCP-AUTH-08 |
| A05:2025 | Injection | [input-validation-injection](../domains/input-validation-injection.md), [output-encoding-xss-browser](../domains/output-encoding-xss-browser.md), [sql](../languages/sql.md) | SCP-IV-*, SCP-OE-*, SCP-DB-*, SCP-GEN-02/09 |
| A06:2025 | Insecure Design | [business-logic-races](../domains/business-logic-races.md), [threat-modeling](threat-modeling-attack-killchain.md) | SCP-BIZ-*, SCP-FILE-03, SCP-GEN-04 |
| A07:2025 | Authentication Failures | [authentication](../domains/authentication.md), [sessions-tokens](../domains/sessions-tokens.md) | SCP-AUTH-*, SCP-SESS-* |
| A08:2025 | Software or Data Integrity Failures | [deserialization-parsers](../domains/deserialization-parsers.md), [supply-chain](../domains/supply-chain.md) | SCP-GEN-03/12/13, SCP-SUP-06/08, SCP-AC-16/28 |
| A09:2025 | Security Logging and Alerting Failures | [logging-errors](../domains/logging-errors.md) | SCP-LOG-08..25 |
| A10:2025 | Mishandling of Exceptional Conditions | [logging-errors](../domains/logging-errors.md), [memory-safety](../domains/memory-safety.md) | SCP-LOG-01..06, SCP-LOG-26/27, SCP-MEM-12 |

## OWASP ASVS 5.0.0 chapters
| Chapter | Title | Repo docs | Master categories |
|---|---|---|---|
| V1 | Encoding and Sanitization | [input-validation-injection](../domains/input-validation-injection.md), [output-encoding-xss-browser](../domains/output-encoding-xss-browser.md), [deserialization-parsers](../domains/deserialization-parsers.md), [memory-safety](../domains/memory-safety.md) | OE, IV, DB, GEN, MEM |
| V2 | Validation and Business Logic | [input-validation-injection](../domains/input-validation-injection.md), [business-logic-races](../domains/business-logic-races.md) | IV, BIZ |
| V3 | Web Frontend Security | [output-encoding-xss-browser](../domains/output-encoding-xss-browser.md), [sessions-tokens](../domains/sessions-tokens.md) | OE, SESS, AC-29, SUP-08 |
| V4 | API and Web Service | [api-security](../domains/api-security.md) | API, CFG-09..11 |
| V5 | File Handling | [file-handling](../domains/file-handling.md) | FILE |
| V6 | Authentication | [authentication](../domains/authentication.md) | AUTH |
| V7 | Session Management | [sessions-tokens](../domains/sessions-tokens.md) | SESS |
| V8 | Authorization | [authorization](../domains/authorization.md) | AC, API-01/05 |
| V9 | Self-contained Tokens | [sessions-tokens](../domains/sessions-tokens.md) | AUTH-36, SESS-22 |
| V10 | OAuth and OIDC | [authentication](../domains/authentication.md) | AUTH-37, MOB-16 |
| V11 | Cryptography | [cryptography](../domains/cryptography.md) | CRY |
| V12 | Secure Communication | [cryptography](../domains/cryptography.md) | COM |
| V13 | Configuration | [secrets](../domains/secrets.md), [iac-containers-cloud](../domains/iac-containers-cloud.md) | CFG, CRY-02 |
| V14 | Data Protection | [privacy-data-protection](../domains/privacy-data-protection.md) | DP, PRIV |
| V15 | Secure Coding and Architecture | [supply-chain](../domains/supply-chain.md), [business-logic-races](../domains/business-logic-races.md), [ssrf](../domains/ssrf.md) | GEN, SUP, BIZ |
| V16 | Security Logging and Error Handling | [logging-errors](../domains/logging-errors.md) | LOG |
| V17 | WebRTC | none yet (TURN/media servers): use ASVS V17 directly | n/a |

ASVS levels: L1 = minimum for all apps, L2 = apps handling sensitive data (the default target), L3 = high-assurance.

## OWASP API Security Top 10 2023
| ID | Name | Repo docs | Master IDs |
|---|---|---|---|
| API1:2023 | Broken Object Level Authorization | [authorization](../domains/authorization.md), [api-security](../domains/api-security.md) | SCP-API-01, SCP-AC-10 |
| API2:2023 | Broken Authentication | [authentication](../domains/authentication.md) | SCP-API-02, SCP-AUTH-* |
| API3:2023 | Broken Object Property Level Authorization | [api-security](../domains/api-security.md) | SCP-API-03, SCP-AC-13, SCP-AC-28 |
| API4:2023 | Unrestricted Resource Consumption | [api-security](../domains/api-security.md) | SCP-API-04, SCP-GEN-18 |
| API5:2023 | Broken Function Level Authorization | [authorization](../domains/authorization.md) | SCP-API-05, SCP-AC-09 |
| API6:2023 | Unrestricted Access to Sensitive Business Flows | [business-logic-races](../domains/business-logic-races.md) | SCP-API-06, SCP-BIZ-09 |
| API7:2023 | Server Side Request Forgery | [ssrf](../domains/ssrf.md) | SCP-API-07, SCP-GEN-16 |
| API8:2023 | Security Misconfiguration | [api-security](../domains/api-security.md), [iac-containers-cloud](../domains/iac-containers-cloud.md) | SCP-API-08, SCP-CFG-* |
| API9:2023 | Improper Inventory Management | [api-security](../domains/api-security.md) | SCP-API-09, SCP-DP-07 |
| API10:2023 | Unsafe Consumption of APIs | [api-security](../domains/api-security.md) | SCP-API-10, SCP-IV-02 |

## OWASP Top 10 for LLM Applications 2025
| ID | Name | Repo docs | Master IDs |
|---|---|---|---|
| LLM01:2025 | Prompt Injection | [ai-llm-apps](../domains/ai-llm-apps.md) | SCP-AI-01, SCP-AI-14 |
| LLM02:2025 | Sensitive Information Disclosure | [ai-llm-apps](../domains/ai-llm-apps.md), [privacy-data-protection](../domains/privacy-data-protection.md) | SCP-AI-06, SCP-PRIV-09 |
| LLM03:2025 | Supply Chain | [ai-llm-apps](../domains/ai-llm-apps.md), [supply-chain](../domains/supply-chain.md) | SCP-AI-08, SCP-AI-14 |
| LLM04:2025 | Data and Model Poisoning | [ai-llm-apps](../domains/ai-llm-apps.md) | SCP-AI-09 |
| LLM05:2025 | Improper Output Handling | [ai-llm-apps](../domains/ai-llm-apps.md), [output-encoding-xss-browser](../domains/output-encoding-xss-browser.md) | SCP-AI-02, SCP-AI-12 |
| LLM06:2025 | Excessive Agency | [ai-llm-apps](../domains/ai-llm-apps.md), [authorization](../domains/authorization.md) | SCP-AI-03, SCP-AI-04, SCP-AI-12 |
| LLM07:2025 | System Prompt Leakage | [ai-llm-apps](../domains/ai-llm-apps.md), [secrets](../domains/secrets.md) | SCP-AI-05 |
| LLM08:2025 | Vector and Embedding Weaknesses | [ai-llm-apps](../domains/ai-llm-apps.md) | SCP-AI-07 |
| LLM09:2025 | Misinformation | [ai-llm-apps](../domains/ai-llm-apps.md) | SCP-AI-11, SCP-SUP-03 |
| LLM10:2025 | Unbounded Consumption | [ai-llm-apps](../domains/ai-llm-apps.md) | SCP-AI-10 |

## OWASP MASVS (v2 controls)
| Control | Statement (short) | Repo docs | Master IDs |
|---|---|---|---|
| MASVS-STORAGE-1 / -2 | Store sensitive data securely; prevent leakage | [android](../languages/android.md), [ios-swift](../languages/ios-swift.md) | SCP-MOB-01..03 |
| MASVS-CRYPTO-1 / -2 | Strong crypto; proper key management | [cryptography](../domains/cryptography.md) | SCP-MOB-04 |
| MASVS-AUTH-1 / -2 / -3 | Secure auth protocols; local auth; step-up | [authentication](../domains/authentication.md) | SCP-MOB-09, -10, -16 |
| MASVS-NETWORK-1 / -2 | Secure traffic; pinning to own endpoints | [cross-platform-mobile](../languages/cross-platform-mobile.md) | SCP-MOB-05, -06 |
| MASVS-PLATFORM-1 / -2 / -3 | IPC, WebViews, UI | [android](../languages/android.md), [ios-swift](../languages/ios-swift.md) | SCP-MOB-07, -08, -02 |
| MASVS-CODE-1..4 | Up-to-date platform; enforced updates; no vulnerable components; validate input | [supply-chain](../domains/supply-chain.md) | SCP-MOB-11, -12 |
| MASVS-RESILIENCE-1..4 | Platform integrity, anti-tamper, anti-static/dynamic analysis | [android](../languages/android.md), [ios-swift](../languages/ios-swift.md) | SCP-MOB-15 |
| MASVS-PRIVACY-1..4 | Minimize access; no identification; transparency; user control | [privacy-data-protection](../domains/privacy-data-protection.md) | SCP-MOB-14, SCP-PRIV-* |

## OWASP Secure Coding Practices Quick Reference (SCP)
All 14 SCP checklist sections are reproduced (rephrased) as master-checklist sections 1–14:
Input Validation → IV · Output Encoding → OE · Authentication and Password Management → AUTH · Session Management → SESS ·
Access Control → AC · Cryptographic Practices → CRY · Error Handling and Logging → LOG · Data Protection → DP ·
Communication Security → COM · System Configuration → CFG · Database Security → DB · File Management → FILE ·
Memory Management → MEM · General Coding Practices → GEN. Items where current guidance supersedes SCP are marked ‡ in the checklist
(e.g. password composition and rotation → ASVS V6.2.5 / V6.2.10).

## OWASP Top 10 Proactive Controls 2024
| ID | Control | Repo docs | Master IDs |
|---|---|---|---|
| C1 | Implement Access Control | [authorization](../domains/authorization.md) | SCP-AC-* |
| C2 | Use Cryptography to Protect Data | [cryptography](../domains/cryptography.md), [secrets](../domains/secrets.md) | SCP-CRY-*, SCP-COM-* |
| C3 | Validate all Input & Handle Exceptions | [input-validation-injection](../domains/input-validation-injection.md), [logging-errors](../domains/logging-errors.md) | SCP-IV-*, SCP-LOG-01..06 |
| C4 | Address Security from the Start | [threat-modeling](threat-modeling-attack-killchain.md), [business-logic-races](../domains/business-logic-races.md) | SCP-BIZ-11, SCP-PRIV-12 |
| C5 | Secure By Default Configurations | [iac-containers-cloud](../domains/iac-containers-cloud.md) | SCP-CFG-17, SCP-CFG-* |
| C6 | Keep your Components Secure | [supply-chain](../domains/supply-chain.md) | SCP-SUP-* |
| C7 | Secure Digital Identities | [authentication](../domains/authentication.md), [sessions-tokens](../domains/sessions-tokens.md) | SCP-AUTH-*, SCP-SESS-* |
| C8 | Leverage Browser Security Features | [output-encoding-xss-browser](../domains/output-encoding-xss-browser.md) | SCP-OE-09, SCP-SESS-18..20, SCP-COM-10 |
| C9 | Implement Security Logging and Monitoring | [logging-errors](../domains/logging-errors.md) | SCP-LOG-08..25 |
| C10 | Stop Server Side Request Forgery | [ssrf](../domains/ssrf.md) | SCP-GEN-16, SCP-API-07 |

## References
- Top 10:2025: [`../vendor/owasp-top10/2025/docs/en/`](../vendor/owasp-top10/2025/docs/en/) · https://owasp.org/Top10/
- ASVS 5.0.0: [`../vendor/owasp-asvs-5.0/5.0/en/`](../vendor/owasp-asvs-5.0/5.0/en/) · https://owasp.org/www-project-application-security-verification-standard/
- API Security Top 10 2023: [`../vendor/owasp-api-top10-2023/editions/2023/en/`](../vendor/owasp-api-top10-2023/editions/2023/en/) · https://owasp.org/API-Security/
- LLM Top 10 2025: [`../vendor/owasp-llm-top10-2025/2_0_vulns/`](../vendor/owasp-llm-top10-2025/2_0_vulns/) · https://genai.owasp.org/llm-top-10/
- MASVS: [`../vendor/owasp-masvs/controls/`](../vendor/owasp-masvs/controls/) · https://mas.owasp.org/MASVS/
- SCP Quick Reference: [`../vendor/owasp-scp-quick-reference/`](../vendor/owasp-scp-quick-reference/) · https://owasp.org/www-project-secure-coding-practices-quick-reference-guide/
- Proactive Controls 2024: https://top10proactive.owasp.org/
- Cheat Sheet Series: [`../vendor/owasp-cheatsheets/cheatsheets/`](../vendor/owasp-cheatsheets/cheatsheets/) · https://cheatsheetseries.owasp.org/
