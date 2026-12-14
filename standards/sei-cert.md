# SEI CERT Coding Standards

Scope: what the SEI CERT standards (C, C++, Java, Perl, Android) cover, the highest-value rules per language, and which repo docs apply them.

## TL;DR rules
- CERT rule IDs look like `STR31-C`, `MEM50-CPP`, `IDS00-J`, `IDS34-PL`, `DRD04-J`. The suffix is the language (`-C`, `-CPP`, `-J`, `-PL`); Android uses `DRDnn` with an optional `-J`/`-X`/`-C`.
- **Rules** (numbered 30+ in C/Perl, 50+ in C++, 00+ in Java) are normative: violations are defects. **Recommendations** are advisory. Cite rules in findings.
- Each rule has a risk-assessment **priority** (severity × likelihood × remediation cost) giving levels L1–L3. Fix L1 rules first.
- Standards now live at `cmu-sei.github.io/secure-coding-standards` (the old `wiki.sei.cmu.edu` URLs redirect there).
- The Android standard is officially a **work in progress** and some entries carry legacy API-level context. Cite it, but check current platform docs.
- CERT doesn't cover Python, JS, Go, Rust, etc. For those, use our language docs and CWE.
- Every rule cited below was checked against the current SEI site.

## Coverage by standard
| Standard | Rule families (examples) | Repo docs |
|---|---|---|
| SEI CERT C (2016 edition + wiki updates) | PRE, DCL, EXP, INT, FLP, ARR, STR, MEM, FIO, ENV, SIG, ERR, CON, MSC, POS, WIN | [c-cpp](../languages/c-cpp.md), [memory-safety](../domains/memory-safety.md) |
| SEI CERT C++ (2016) | DCL, EXP, INT, CTR, STR, MEM, FIO, ERR, OOP, CON, MSC | [c-cpp](../languages/c-cpp.md), [memory-safety](../domains/memory-safety.md) |
| SEI CERT Oracle Java | IDS, DCL, EXP, NUM, STR, OBJ, MET, ERR, VNA, LCK, THI, TPS, TSM, FIO, SER, SEC, ENV, JNI, MSC, DRD | [java-kotlin](../languages/java-kotlin.md), [android](../languages/android.md) |
| SEI CERT Perl | DCL, EXP, IDS, FIO, OOP, STR, MSC | no dedicated doc: use [input-validation-injection](../domains/input-validation-injection.md) and [shell-bash](../languages/shell-bash.md) |
| Android Secure Coding Standard | DRD (DRD00–DRD28) | [android](../languages/android.md) |

## Top rules: C
| Rule | Title | Master ID |
|---|---|---|
| STR31-C | Guarantee that storage for strings has sufficient space for character data and the null terminator | SCP-MEM-03 |
| STR32-C | Do not pass a non-null-terminated character sequence to a library function that expects a string | SCP-MEM-03 |
| ARR30-C | Do not form or use out-of-bounds pointers or array subscripts | SCP-MEM-01, SCP-MEM-04 |
| ARR38-C | Guarantee that library functions do not form invalid pointers | SCP-MEM-02 |
| MEM30-C | Do not access freed memory | SCP-MEM-09 |
| MEM31-C | Free dynamically allocated memory when no longer needed | SCP-MEM-09 |
| MEM35-C | Allocate sufficient memory for an object | SCP-MEM-02 |
| INT30-C | Ensure that unsigned integer operations do not wrap | SCP-MEM-11 |
| INT32-C | Ensure that operations on signed integers do not result in overflow | SCP-MEM-11 |
| INT31-C | Ensure that integer conversions do not result in lost or misinterpreted data | SCP-GEN-08 |
| EXP33-C | Do not read uninitialized memory | SCP-MEM-12, SCP-GEN-06 |
| EXP34-C | Do not dereference null pointers | SCP-MEM-12 |
| FIO30-C | Exclude user input from format strings | SCP-MEM-14 |
| FIO45-C | Avoid TOCTOU race conditions while accessing files | SCP-FILE-20 |
| ENV33-C | Do not call system() | SCP-GEN-02 |
| ERR33-C | Detect and handle standard library errors | SCP-LOG-26 |
| MSC30-C | Do not use the rand() function for generating pseudorandom numbers | SCP-CRY-04 |
| MSC41-C | Never hard code sensitive information | SCP-CRY-12 |
| POS36-C / POS37-C | Observe correct revocation order while relinquishing privileges / Ensure that privilege relinquishment is successful | SCP-GEN-07 |
| CON43-C | Do not allow data races in multithreaded code | SCP-GEN-05 |

## Top rules: C++
| Rule | Title | Master ID |
|---|---|---|
| MEM50-CPP | Do not access freed memory | SCP-MEM-09 |
| MEM51-CPP | Properly deallocate dynamically allocated resources | SCP-MEM-09 |
| MEM52-CPP | Detect and handle memory allocation errors | SCP-MEM-12 |
| CTR50-CPP | Guarantee that container indices and iterators are within the valid range | SCP-MEM-01 |
| CTR52-CPP | Guarantee that library functions do not overflow | SCP-MEM-02 |
| STR50-CPP | Guarantee that storage for strings has sufficient space for character data and the null terminator | SCP-MEM-03 |
| STR53-CPP | Range check element access | SCP-MEM-01 |
| EXP53-CPP | Do not read uninitialized memory | SCP-MEM-12 |
| EXP54-CPP | Do not access an object outside of its lifetime | SCP-MEM-09 |
| EXP61-CPP | A lambda object must not outlive any of its reference captured objects | SCP-MEM-09 |
| ERR51-CPP | Handle all exceptions | SCP-LOG-04 |
| ERR57-CPP | Do not leak resources when handling exceptions | SCP-LOG-05 |
| FIO51-CPP | Close files when they are no longer needed | SCP-MEM-06 |
| MSC50-CPP | Do not use std::rand() for generating pseudorandom numbers | SCP-CRY-04 |
| CON53-CPP | Avoid deadlock by locking in a predefined order | SCP-BIZ-10 |

## Top rules: Java
| Rule | Title | Master ID |
|---|---|---|
| IDS00-J | Prevent SQL injection | SCP-DB-01 |
| IDS01-J | Normalize strings before validating them | SCP-IV-05, SCP-IV-07 |
| IDS03-J | Do not log unsanitized user input | SCP-LOG-10 |
| IDS04-J | Safely extract files from ZipInputStream | SCP-FILE-16 |
| IDS07-J | Sanitize untrusted data passed to the Runtime.exec() method | SCP-GEN-02 |
| IDS08-J | Sanitize untrusted data included in a regular expression | SCP-IV-17 |
| IDS16-J | Prevent XML Injection | SCP-OE-05 |
| IDS17-J | Prevent XML External Entity Attacks | SCP-GEN-14 |
| SER12-J | Prevent deserialization of untrusted data | SCP-GEN-13 |
| FIO16-J | Canonicalize path names before validating them | SCP-FILE-15 |
| ERR00-J | Do not suppress or ignore checked exceptions | SCP-LOG-26 |
| ERR01-J | Do not allow exceptions to expose sensitive information | SCP-LOG-01 |
| FIO13-J | Do not log sensitive information outside a trust boundary | SCP-LOG-13 |
| MSC02-J | Generate strong random numbers | SCP-CRY-04 |
| MSC03-J | Never hard code sensitive information | SCP-CRY-12 |
| NUM00-J | Detect or prevent integer overflow | SCP-GEN-08 |
| LCK07-J | Avoid deadlock by requesting and releasing locks in the same order | SCP-BIZ-10 |
| SEC05-J | Do not use reflection to increase accessibility of classes, methods, or fields | SCP-GEN-09 |
| ENV06-J | Production code must not contain debugging entry points | SCP-CFG-07 |

## Top rules: Perl
| Rule | Title | Master ID |
|---|---|---|
| IDS30-PL | Exclude user input from format strings | SCP-MEM-14 |
| IDS31-PL | Do not use the two-argument form of open() | SCP-FILE-09 |
| IDS32-PL | Validate any integer that is used as an array index | SCP-IV-12 |
| IDS33-PL | Sanitize untrusted data passed across a trust boundary | SCP-IV-02 |
| IDS34-PL | Do not pass untrusted, unsanitized data to a command interpreter | SCP-GEN-02 |
| IDS35-PL | Do not invoke the eval form with a string argument | SCP-GEN-09 |
| EXP31-PL | Do not suppress or ignore exceptions | SCP-LOG-26 |
| EXP32-PL | Do not ignore function return values | SCP-LOG-26 |

## Top rules: Android
| Rule | Title | Master ID |
|---|---|---|
| DRD00 | Do not store sensitive information on external storage (SD card) unless encrypted first | SCP-MOB-01 |
| DRD01-X | Limit the accessibility of an app's sensitive content provider | SCP-MOB-07 |
| DRD02-J | Do not allow WebView to access sensitive local resource through file scheme | SCP-MOB-08 |
| DRD03-J | Do not broadcast sensitive information using an implicit intent | SCP-MOB-07 |
| DRD04-J | Do not log sensitive information | SCP-MOB-02 |
| DRD07-X | Protect exported services with strong permissions | SCP-MOB-07 |
| DRD10-X | Do not release apps that are debuggable | SCP-MOB-13 |
| DRD13 | Do not provide addJavascriptInterface method access in a WebView which could contain untrusted content | SCP-MOB-08 |
| DRD16-X | Explicitly define the exported attribute for private components | SCP-MOB-07 |
| DRD17-J | Do not use the Android cryptographic security provider encryption default for AES | SCP-MOB-04 |
| DRD19 | Properly verify server certificate on SSL/TLS | SCP-MOB-05 |
| DRD21-J | Always pass explicit intents to a PendingIntent | SCP-MOB-07 |

## How agents should use CERT
1. In C/C++/Java/Perl code, cite the CERT rule next to the CWE in findings: `CWE-416 · CERT MEM30-C`.
2. Enforce rules with tools rather than memory: clang-tidy `cert-*` checks, cppcheck CERT addon, SpotBugs/Find Security Bugs, PMD, Perl::Critic.
3. Don't claim "CERT compliant" from a clean scan. Conformance needs every applicable rule checked, including ones tools can't detect.

## References
- SEI CERT standards (current home): https://cmu-sei.github.io/secure-coding-standards/
- C: https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/ · C++: https://cmu-sei.github.io/secure-coding-standards/sei-cert-cpp-coding-standard/
- Java: https://cmu-sei.github.io/secure-coding-standards/sei-cert-oracle-coding-standard-for-java/ · Perl: https://cmu-sei.github.io/secure-coding-standards/sei-cert-perl-coding-standard/
- Android: https://cmu-sei.github.io/secure-coding-standards/android-secure-coding-standard/
- Repo: [../checklists/master-checklist.md](../checklists/master-checklist.md) · [cwe-top25-capec.md](cwe-top25-capec.md)
