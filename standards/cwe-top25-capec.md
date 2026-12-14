# CWE Top 25 (2025) & CAPEC

Scope: the 2025 CWE Top 25 Most Dangerous Software Weaknesses, where each is prevented in this repo, and the related CAPEC attack patterns.

## TL;DR rules
- **"SANS Top 25" = CWE Top 25.** It's the same list: MITRE publishes it (originally with SANS). Cite it as "CWE Top 25 (2025)".
- The 2025 list is ranked from NVD CVE data (June 2024 – June 2025). Rank is prevalence × severity, not "what to fix first in your code".
- Five of the top 10 are injection or output-handling flaws (79, 89, 78, 94, plus 22). Parameterize, encode, avoid shells and `eval`, and confine paths.
- Seven entries are memory-safety bugs (787, 416, 125, 120, 476, 121, 122). The structural fix is a memory-safe language; otherwise follow [memory-safety](../domains/memory-safety.md).
- Five are authorization/authentication gaps (862, 863, 284, 639, 306). Default-deny and object-level checks on every request.
- Use the specific CWE (e.g. CWE-639) when reporting, not a pillar like CWE-284, unless nothing more specific fits.
- CAPEC describes **how attackers exploit** a weakness. Use it in threat models and test plans, not as a coding rule.

## 2025 CWE Top 25
| Rank | CWE | Name | Prevent with (repo) | Master IDs |
|---|---|---|---|---|
| 1 | CWE-79 | Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') | [output-encoding-xss-browser](../domains/output-encoding-xss-browser.md) | SCP-OE-03, -07, -08, -09 |
| 2 | CWE-89 | Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') | [sql](../languages/sql.md), [input-validation-injection](../domains/input-validation-injection.md) | SCP-DB-01, -15, SCP-OE-05 |
| 3 | CWE-352 | Cross-Site Request Forgery (CSRF) | [sessions-tokens](../domains/sessions-tokens.md) | SCP-SESS-16, -17, -20 |
| 4 | CWE-862 | Missing Authorization | [authorization](../domains/authorization.md) | SCP-AC-05, -09, -26, SCP-API-05 |
| 5 | CWE-787 | Out-of-bounds Write | [memory-safety](../domains/memory-safety.md), [c-cpp](../languages/c-cpp.md) | SCP-MEM-02, -04, -10, -13 |
| 6 | CWE-22 | Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal') | [file-handling](../domains/file-handling.md) | SCP-FILE-09, -11, -15, -16 |
| 7 | CWE-416 | Use After Free | [memory-safety](../domains/memory-safety.md), [c-cpp](../languages/c-cpp.md), [rust](../languages/rust.md) | SCP-MEM-09, -10 |
| 8 | CWE-125 | Out-of-bounds Read | [memory-safety](../domains/memory-safety.md) | SCP-MEM-01, -13 |
| 9 | CWE-78 | Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') | [input-validation-injection](../domains/input-validation-injection.md), [shell-bash](../languages/shell-bash.md) | SCP-GEN-02, SCP-OE-06 |
| 10 | CWE-94 | Improper Control of Generation of Code ('Code Injection') | [input-validation-injection](../domains/input-validation-injection.md), [ai-llm-apps](../domains/ai-llm-apps.md) | SCP-GEN-09, -10, SCP-OE-10, SCP-AI-02 |
| 11 | CWE-120 | Buffer Copy without Checking Size of Input ('Classic Buffer Overflow') | [c-cpp](../languages/c-cpp.md) | SCP-MEM-02, -05, -08 |
| 12 | CWE-434 | Unrestricted Upload of File with Dangerous Type | [file-handling](../domains/file-handling.md) | SCP-FILE-03..07 |
| 13 | CWE-476 | NULL Pointer Dereference | [memory-safety](../domains/memory-safety.md) | SCP-MEM-12 |
| 14 | CWE-121 | Stack-based Buffer Overflow | [c-cpp](../languages/c-cpp.md) | SCP-MEM-02, -07 |
| 15 | CWE-502 | Deserialization of Untrusted Data | [deserialization-parsers](../domains/deserialization-parsers.md) | SCP-GEN-13, SCP-AI-08 |
| 16 | CWE-122 | Heap-based Buffer Overflow | [c-cpp](../languages/c-cpp.md) | SCP-MEM-02, -11 |
| 17 | CWE-863 | Incorrect Authorization | [authorization](../domains/authorization.md) | SCP-AC-01, -02, -15, SCP-AI-04 |
| 18 | CWE-20 | Improper Input Validation | [input-validation-injection](../domains/input-validation-injection.md) | SCP-IV-* |
| 19 | CWE-284 | Improper Access Control | [authorization](../domains/authorization.md) | SCP-AC-* |
| 20 | CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | [privacy-data-protection](../domains/privacy-data-protection.md), [logging-errors](../domains/logging-errors.md) | SCP-DP-14, SCP-LOG-01, -13 |
| 21 | CWE-306 | Missing Authentication for Critical Function | [authentication](../domains/authentication.md) | SCP-AUTH-01, -12, SCP-API-02 |
| 22 | CWE-918 | Server-Side Request Forgery (SSRF) | [ssrf](../domains/ssrf.md) | SCP-GEN-16, SCP-API-07, SCP-IAC-07 |
| 23 | CWE-77 | Improper Neutralization of Special Elements used in a Command ('Command Injection') | [input-validation-injection](../domains/input-validation-injection.md) | SCP-GEN-02, SCP-CICD-05 |
| 24 | CWE-639 | Authorization Bypass Through User-Controlled Key | [authorization](../domains/authorization.md), [api-security](../domains/api-security.md) | SCP-AC-10, -25, SCP-API-01 |
| 25 | CWE-770 | Allocation of Resources Without Limits or Throttling | [api-security](../domains/api-security.md) | SCP-GEN-18, SCP-API-04, SCP-AI-10 |

## CAPEC attack patterns for key Top 25 entries
CAPEC IDs come from the "Related Weaknesses" field of the CAPEC catalog (view 1000). Use them to name test cases and threat-model attacks.

| CWE | CAPEC (ID: name) |
|---|---|
| CWE-79 | CAPEC-63: Cross-Site Scripting (XSS) · CAPEC-588: DOM-Based XSS · CAPEC-591: Reflected XSS · CAPEC-592: Stored XSS |
| CWE-89 | CAPEC-66: SQL Injection · CAPEC-7: Blind SQL Injection · CAPEC-108: Command Line Execution through SQL Injection |
| CWE-352 | CAPEC-62: Cross Site Request Forgery · CAPEC-111: JSON Hijacking (aka JavaScript Hijacking) |
| CWE-22 | CAPEC-126: Path Traversal · CAPEC-64: Using Slashes and URL Encoding Combined to Bypass Validation Logic |
| CWE-78 | CAPEC-88: OS Command Injection |
| CWE-77 | CAPEC-248: Command Injection · CAPEC-136: LDAP Injection · CAPEC-183: IMAP/SMTP Command Injection |
| CWE-94 | CAPEC-242: Code Injection |
| CWE-120 | CAPEC-100: Overflow Buffers · CAPEC-10: Buffer Overflow via Environment Variables · CAPEC-14: Client-side Injection-induced Buffer Overflow |
| CWE-125 | CAPEC-540: Overread Buffers |
| CWE-434 | CAPEC-1: Accessing Functionality Not Properly Constrained by ACLs (related: CAPEC-650: Upload a Web Shell to a Web Server) |
| CWE-502 | CAPEC-586: Object Injection |
| CWE-918 | CAPEC-664: Server Side Request Forgery |
| CWE-770 | CAPEC-197: Exponential Data Expansion · CAPEC-229: Serialized Data Parameter Blowup · CAPEC-469: HTTP DoS |
| CWE-200 | CAPEC-116: Excavation · CAPEC-169: Footprinting |
| CWE-306 | CAPEC-36: Using Unpublished Interfaces or Functionality |
| CWE-862 / 863 / 639 | No direct link in CAPEC's related-weakness data. Use CAPEC-122: Privilege Abuse and CAPEC-1: Accessing Functionality Not Properly Constrained by ACLs in threat models |
| CWE-787 / 416 / 476 / 121 / 122 | No direct CAPEC link. For overflow classes use CAPEC-100: Overflow Buffers; for pointer abuse, CAPEC-129: Pointer Manipulation |

Other CAPEC patterns worth modelling: CAPEC-61: Session Fixation · CAPEC-593: Session Hijacking · CAPEC-600: Credential Stuffing ·
CAPEC-49: Password Brute Forcing · CAPEC-70: Try Common or Default Usernames and Passwords · CAPEC-221: Data Serialization External Entities Blowup ·
CAPEC-492: Regular Expression Exponential Blowup · CAPEC-29: Leveraging Time-of-Check and Time-of-Use (TOCTOU) Race Conditions ·
CAPEC-538: Open-Source Library Manipulation · CAPEC-695: Repo Jacking · CAPEC-186: Malicious Software Update · CAPEC-676: NoSQL Injection.

## Notes for agents
- Score a finding by **exploitability in context**, not by rank. A rank-25 CWE-770 on a public endpoint can matter more than a rank-5 bug in dead code.
- Several Top 25 entries are Class or Pillar CWEs (20, 284, 200). When you report, prefer a child (e.g. CWE-639 under CWE-284, CWE-532 under CWE-200).
- The 2024 list is archived at https://cwe.mitre.org/top25/archive/2024/2024_cwe_top25.html. Don't mix ranks from different years.

## References
- 2025 CWE Top 25: https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html
- CWE List 5.0: https://cwe.mitre.org/data/index.html
- CAPEC (view 1000 CSV used for the mappings above): https://capec.mitre.org/data/definitions/1000.html
- Related repo files: [../checklists/master-checklist.md](../checklists/master-checklist.md) · [owasp.md](owasp.md)
