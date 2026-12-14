# Legacy code: don't propagate it, modernise it safely

Scope: reading, extending, debugging, migrating or copying from old code: old frameworks, EOL runtimes, deprecated APIs, "how it's done elsewhere in this repo", or snippets from old tutorials and Stack Overflow answers.

## TL;DR rules
- **LEG-01** **Existing code is not a style guide for security.** Never copy an insecure or deprecated pattern into new code just because the codebase already uses it. New code follows the current rules even if neighbouring code doesn't. `CWE-477`
- **LEG-02** Before you change behaviour, **pin it with tests** (characterisation tests for the code you touch). No refactor without a test that would catch a regression.
- **LEG-03** Fix what you touch, within scope. When you edit a function that has an obvious security bug (string-built SQL, missing authz, `eval`, disabled TLS), fix it and add a test. For larger issues outside the task, leave a `SECURITY TODO:` and mention it once. Don't silently rewrite unrelated code.
- **LEG-04** When **extending** legacy code, put new logic behind a clean, secure interface (adapter/strangler-fig). Don't grow the legacy surface.
- **LEG-05** Replace deprecated/obsolete APIs you touch with their modern equivalents (table below). Never introduce a deprecated API in new code. `CWE-477`
- **LEG-06** Check runtimes and frameworks for EOL (`dep_check.py --eol <product> <version>`). Don't write new code that targets an EOL version. Flag EOL as a `SECURITY TODO` with an upgrade path. `CWE-1329`
- **LEG-07** Every dependency you add or bump goes through [dependency-freshness.md](dependency-freshness.md) (latest stable, no known/exploited vulns, not deprecated). Don't "match" an old vulnerable version already in the repo.
- **LEG-08** Upgrade in small, reversible steps: one major version at a time, read the official migration guide and changelog (security notes first), and run the tests after each step.
- **LEG-09** Make implicit legacy assumptions explicit: input validation, encoding, authz and error handling the old code "got for free" from a removed layer must be re-added.
- **LEG-10** Remove dead code, debug endpoints, backdoor flags, sample credentials and commented-out secrets you encounter in touched files (rotate the secrets).
- **LEG-11** Bug-free bar for changed code: handle errors explicitly (no swallowed exceptions), check nulls/bounds, use types (TypeScript strict, mypy, Kotlin null-safety), avoid shared mutable state, and leave the linter/type-checker clean.
- **LEG-12** Don't trust old comments or docs about security ("input is sanitised upstream"). Verify in code.
- **LEG-13** Snippets from old tutorials, Q&A sites or your own memory may predate current guidance. Re-check them against the language guide in `languages/` before use.

## Deprecated / obsolete → modern (don't write the left column)
| Area | Legacy | Modern |
|---|---|---|
| SQL | string concatenation, PHP `mysql_*`, `addslashes` | prepared statements / ORM parameters |
| Crypto | MD5/SHA-1 passwords, DES/3DES, RC4, ECB, `mcrypt`, `pycrypto` | Argon2id/bcrypt; AES-256-GCM / ChaCha20-Poly1305 via vetted libs |
| Random | `Math.random`, `rand()`, `java.util.Random` for secrets | OS CSPRNG (`crypto.randomBytes`, `secrets`, `SecureRandom`, `crypto/rand`) |
| TLS | SSLv3/TLS 1.0/1.1, `verify=False`, trust-all managers | TLS 1.3 (1.2 min), full cert + hostname verification |
| Serialization | Java native, `BinaryFormatter`, `pickle`, `unserialize`, `Marshal`, `yaml.load` | JSON + schema validation, `yaml.safe_load` |
| XML | default parsers with DTD/external entities | parsers with DTD/XXE disabled (`defusedxml`, secure `XMLInputFactory`) |
| Web | jQuery `.html()` with data, AngularJS 1.x, inline scripts, no CSP | framework auto-escaping, Trusted Types, nonce-based CSP |
| Auth | homegrown session IDs, MD5 tokens, JWT `none`/HS with weak secret | framework sessions, OIDC + PKCE, passkeys, verified JWT `alg`/`exp`/`aud` |
| Shell | `os.system`, `exec` with string, backticks | argv arrays without a shell (`subprocess.run([...])`, `execFile`) |
| Python | 2.x, `distutils`, `imp`, `cgi`, `telnetlib` | supported 3.x, `importlib`, frameworks |
| Java | Java 8 EOL builds, Log4j 1.x, Struts 1 | supported LTS (17/21/25), Log4j 2 latest/Logback, maintained frameworks |
| .NET | .NET Framework web apps, `WebClient`, `BinaryFormatter` | supported .NET LTS, `HttpClient` via `IHttpClientFactory`, `System.Text.Json` |
| Node | `new Buffer()`, `request`, callback `fs` without path checks | `Buffer.from/alloc`, `fetch`/`undici`, `fs/promises` + path confinement |
| C/C++ | `gets`, `strcpy`, `sprintf`, `strcat` | `fgets`, `strlcpy`/`snprintf`, `std::string`/`std::span`, bounds checks |
| Mobile | `UIWebView`, `MODE_WORLD_READABLE`, mutable `PendingIntent` | `WKWebView`, private storage + Keystore/Keychain, `FLAG_IMMUTABLE` |

## Workflow on a legacy task
1. Identify versions: runtime, framework, key deps. Run `dep_check.py --eol` for runtimes and `dep_check.py` on the deps you touch.
2. Write or extend tests around the code you'll change.
3. Implement the change in modern, secure style (LEG-01, LEG-04).
4. Fix security bugs in touched code (LEG-03). Record the rest as `SECURITY TODO`.
5. Run tests, linter and type checker. Self-review the diff (taint: source → sink).
6. Tell the user in one line about EOL runtimes or exploited deps found. Nothing else.

## References
- [dependency-freshness.md](dependency-freshness.md), [supply-chain.md](supply-chain.md), [../detection/taint-model.md](../detection/taint-model.md)
- [../vendor/owasp-top10/2025/docs/en/A03_2025-Software_Supply_Chain_Failures.md](../vendor/owasp-top10/2025/docs/en/A03_2025-Software_Supply_Chain_Failures.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.md)
- CWE-477 Use of Obsolete Function, CWE-1329, CWE-1104: https://cwe.mitre.org · Strangler fig: https://martinfowler.com/bliki/StranglerFigApplication.html
