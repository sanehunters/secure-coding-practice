# Standards Index & Mapping Method

Scope: which external standards this repo maps to, how to read a mapping string, and which file covers each standard.

## TL;DR rules
- Mappings are **traceability, not requirements**. The rule text in our docs is what you implement; the mapping tells auditors and tools which standard asks for it.
- Every ID cited here was checked against `../vendor/` or the official source. **Never add an ID you haven't verified.** If unsure, leave the mapping out.
- Map with the most specific ID that fits: a CWE Base/Variant beats a Class; an ASVS requirement (`V8.2.2`) beats a chapter (`V8`).
- Cite versions exactly: ASVS **5.0.0**, Top 10 **2025**, API Top 10 **2023**, LLM Top 10 **2025**, CWE List **5.0**, SSDF **SP 800-218 v1.1**.
- Don't cite deprecated CWEs. CWE 5.0 deprecated e.g. CWE-613 (use CWE-1462 descendants such as CWE-1463/1465/1466) and CWE-377 (use CWE-378/379).
- ASVS 4.0.3 IDs (e.g. `V5.3.4`) are **not** valid in 5.0. Chapters were renumbered.
- Agents: when you report a finding, cite our rule ID first (`SCP-AC-10`, `AUTHZ-03`), then at most 3 external IDs.
- Regulatory pages are engineering guidance, **not legal advice**.

## Mapping string format
`CWE-639 · ASVS V8.2.2 · A01:2025 · API1:2023 · SSDF PW.5.1`

| Token | Meaning | Verified against |
|---|---|---|
| `CWE-n` | MITRE CWE weakness (List 5.0) | https://cwe.mitre.org/ (CSV export of view 1000) |
| `ASVS Vc.s.r` | OWASP ASVS 5.0.0 requirement (chapter.section.requirement) | `../vendor/owasp-asvs-5.0/5.0/en/` |
| `A0n:2025` | OWASP Top 10:2025 category | `../vendor/owasp-top10/2025/docs/en/` |
| `APIn:2023` | OWASP API Security Top 10 2023 | `../vendor/owasp-api-top10-2023/editions/2023/en/` |
| `LLMnn:2025` | OWASP Top 10 for LLM Applications 2025 | `../vendor/owasp-llm-top10-2025/2_0_vulns/` |
| `MASVS-GROUP-n` | OWASP MASVS v2 control | `../vendor/owasp-masvs/controls/` |
| `SSDF PW.5.1` | NIST SP 800-218 v1.1 task (800-218A adds AI tasks) | https://csrc.nist.gov/pubs/sp/800/218/final |
| `CERT XXXnn-L` | SEI CERT rule (C, CPP, J, PL; Android `DRDnn[-X/J/C]`) | https://cmu-sei.github.io/secure-coding-standards/ |
| `CAPEC-n` | MITRE CAPEC attack pattern | https://capec.mitre.org/ |
| `T1190` | MITRE ATT&CK Enterprise technique | https://attack.mitre.org/ |

## Files in this folder
| File | Covers | Use it when |
|---|---|---|
| [owasp.md](owasp.md) | Top 10:2025, ASVS 5.0 chapters, API Top 10 2023, LLM Top 10 2025, MASVS, SCP, Proactive Controls 2024 | You need "which repo doc covers OWASP X?" |
| [cwe-top25-capec.md](cwe-top25-capec.md) | 2025 CWE Top 25 (== "SANS Top 25"), CAPEC links | Triaging a finding by CWE; prioritising reviews |
| [nist-ssdf.md](nist-ssdf.md) | SP 800-218 PO/PS/PW/RV, 800-218A AI additions | Showing SSDF conformance; what an agent does per practice |
| [sei-cert.md](sei-cert.md) | CERT C, C++, Java, Perl, Android rules | Working in those languages; citing CERT rule IDs |
| [threat-modeling-attack-killchain.md](threat-modeling-attack-killchain.md) | STRIDE, LINDDUN, Cyber Kill Chain, MITRE ATT&CK | Designing a feature; explaining why a control matters |
| [regulatory.md](regulatory.md) | PCI DSS 4.0.1 Req 6, ISO 27001:2022 A.8.25–8.29, GDPR 25/32, HIPAA 164.312, EU CRA, NIST 800-53, CISA SbD, SOC 2 CC8.1 | Code is in scope for an audit or regulation |

## Where the rules live
- One-row-per-requirement checklist with mappings: [../checklists/master-checklist.md](../checklists/master-checklist.md)
- End-of-task 25-item check: [../checklists/quick-check.md](../checklists/quick-check.md)
- Topic deep dives: `../domains/*.md` (e.g. [authorization](../domains/authorization.md), [input-validation-injection](../domains/input-validation-injection.md), [supply-chain](../domains/supply-chain.md), [ai-llm-apps](../domains/ai-llm-apps.md))
- Language rules: `../languages/*.md` (e.g. [python](../languages/python.md), [c-cpp](../languages/c-cpp.md), [java-kotlin](../languages/java-kotlin.md))

## How to add or change a mapping
1. Find the requirement in the vendored source (`grep -rn "8.2.2" vendor/owasp-asvs-5.0/5.0/en/`) or on the official page.
2. Check that the ID is current. For CWE, check the status isn't Deprecated and that the mapping-usage note isn't "Prohibited".
3. Add it to the rule row using the format above. Don't renumber our own rule IDs. Deprecate with `~~ID~~` and point to the replacement.
4. When a standard releases a new version (e.g. a new CWE Top 25), update the version-specific file and note the change in the commit.

## References
- Vendored sources and commits: [../vendor/SOURCES.md](../vendor/SOURCES.md)
- Authoring rules: [../STYLE.md](../STYLE.md)
- CWE: https://cwe.mitre.org/ · CAPEC: https://capec.mitre.org/ · ATT&CK: https://attack.mitre.org/
