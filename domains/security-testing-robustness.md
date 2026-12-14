# Security testing & robustness: prove it, don't assume it

Scope: any change to security-relevant code (auth, authz, input handling, parsers, money/quotas, file/URL handling, crypto), and any bug fix.

## TL;DR rules
- **TEST-01** Every security control you add or touch gets a **negative test**: the attack input is rejected (wrong user gets 403/404, `' OR 1=1--` is treated as data, `../../etc/passwd` is refused, an oversized body gets 413).
- **TEST-02** Authorization tests per endpoint: anonymous, wrong user, wrong tenant, lower role → all denied. Test object IDs belonging to someone else (IDOR). `CWE-639 · OWASP A01:2025`
- **TEST-03** Every bug fix comes with a regression test that fails before the fix. For security bugs, test the whole **variant class** (all sinks of the same kind), not just the one line.
- **TEST-04** Test boundaries: empty, null, max length + 1, negative, zero, huge numbers, Unicode/emoji, mixed encodings, duplicate keys, extra fields (mass assignment).
- **TEST-05** Parsers, decoders and protocol handlers get **fuzz/property tests** (Hypothesis, fast-check, Go native fuzzing, cargo-fuzz/libFuzzer, Jazzer). Run them with sanitizers (ASan/UBSan) for C/C++/unsafe Rust.
- **TEST-06** Concurrency-sensitive logic (balances, coupons, inventory, rate limits) gets a parallel-request test proving that only one succeeds. `CWE-362`
- **TEST-07** Error paths are tested: failures fail closed, return generic messages, and leak no stack traces, secrets or PII.
- **TEST-08** Never weaken a test to make it pass (deleting assertions, skipping, broad `except`). Fix the code.
- **TEST-09** Test data uses obviously fake secrets (`test-not-a-secret`) and synthetic PII. No real credentials or production data in fixtures.
- **TEST-10** Robust code: handle every error return/exception explicitly; close resources (`with`/`defer`/`using`/RAII); set timeouts on all I/O; no unbounded loops, recursion or allocations from input.
- **TEST-11** Use the strictest type/lint settings the project allows (TypeScript `strict`, mypy/pyright strict, `-Wall -Werror`, Kotlin/Swift null safety, `#![deny(unsafe_op_in_unsafe_fn)]`), and leave them clean.
- **TEST-12** Keep tests deterministic and fast so they run on every change: no network calls to real services, and use the injected clock and randomness.

## Abuse-case test templates
| Control | Test asserts |
|---|---|
| Authz on `GET /orders/{id}` | User B gets 404/403 for user A's order; admin-only route denies a normal user |
| SQL/NoSQL query | Payloads `' OR '1'='1`, `{"$ne": null}` return no extra rows |
| HTML output | `<script>alert(1)</script>` renders escaped |
| File path | `../`, absolute paths, encoded `%2e%2e/`, symlinks are rejected |
| URL fetch (SSRF) | `http://169.254.169.254/`, `http://127.0.0.1`, `http://[::1]`, decimal IP, and a redirect to internal are all blocked |
| Login | wrong password and unknown user give an identical response; Nth attempt is rate-limited |
| JWT | `alg: none`, wrong key, expired, wrong `aud` are all rejected |
| Upload | oversized file, wrong magic bytes, double extension `x.php.jpg` are rejected |
| Payment/quota | N parallel redeems of one coupon → exactly 1 succeeds; negative quantity rejected |
| Deserialization/XML | DTD/external entity input is rejected or inert |

## References
- [../vendor/owasp-asvs-5.0/5.0/en/](../vendor/owasp-asvs-5.0/5.0/en/) (each requirement is a test candidate) · OWASP WSTG https://owasp.org/www-project-web-security-testing-guide/
- [../detection/taint-model.md](../detection/taint-model.md), [business-logic-races.md](business-logic-races.md), [memory-safety.md](memory-safety.md)
