# SAST rule families: what each tool flags and what to write instead

Scope: the main rule families of Semgrep/Opengrep, CodeQL, Bandit, gosec, Brakeman, ESLint security plugins, SpotBugs/FindSecBugs, Psalm taint analysis and .NET Roslyn analyzers, as "don't write → write instead" guidance.

## TL;DR rules
- **DET-SAST-01** Write the safe API variant even for constant input; pattern rules match the call, not your intent (`shell=True`, `eval`, `yaml.load`, `md5`).
- **DET-SAST-02** Never format/concat into SQL, shell, HTML, template source or file paths (every tool's taint family).
- **DET-SAST-03** Use CSPRNG for anything security-relevant: `secrets`, `crypto.randomBytes`/`crypto.randomUUID`, `crypto/rand`, `SecureRandom`, `RandomNumberGenerator`.
- **DET-SAST-04** Use modern crypto: AES-GCM/ChaCha20-Poly1305, SHA-256+, Argon2id/scrypt/bcrypt for passwords, RSA ≥ 3072 or Ed25519/ECDSA P-256. Never MD5/SHA-1/DES/RC4/ECB for security.
- **DET-SAST-05** Never disable TLS verification (`verify=False`, `InsecureSkipVerify: true`, `rejectUnauthorized: false`, trust-all managers).
- **DET-SAST-06** Never deserialize untrusted data with native serializers (pickle, Java/.NET binary, `Marshal`, `unserialize`); use JSON into typed DTOs.
- **DET-SAST-07** Configure XML parsers to reject DTDs/external entities.
- **DET-SAST-08** Set timeouts on every outbound request and server (`requests` `timeout=`, Go `ReadHeaderTimeout`).
- **DET-SAST-09** Don't swallow exceptions (`except: pass`) or ignore Go `err` on security-relevant calls.
- **DET-SAST-10** Restrictive file permissions (`0o600`/`0o640` files, `0o700`/`0o750` dirs) and `tempfile`/`os.CreateTemp`, never fixed `/tmp` names.
- **DET-SAST-11** Disable debug modes in code paths reachable in production; bind to specific interfaces unless intended.
- **DET-SAST-12** Suppressions (`# nosec Bxxx`, `//nolint:gosec`, `// nosemgrep: rule-id`, `@SuppressFBWarnings`, `#pragma warning disable CA...`) must name the rule and the reason; never blanket.

## Semgrep / Opengrep
Model: AST pattern matching (`pattern`, `pattern-not`, `pattern-inside`, `metavariable-regex`) plus intra/inter-procedural **taint mode** (`pattern-sources`, `pattern-sinks`, `pattern-sanitizers`, `pattern-propagators`). Rulesets: `p/default`, `p/security-audit` (broad, audit-grade, more FPs), `p/owasp-top-ten`, `p/secrets`, language packs (`p/python`, `p/javascript`, `p/golang`, `p/java`). Opengrep is the LGPL fork with the same rule syntax.

| Family (example rule namespace) | Don't | Do |
|---|---|---|
| `*.lang.security.audit.formatted-sql-query`, `sqlalchemy-execute-raw-query` | `text(f"... {x}")` | `text("... :x").bindparams(x=x)` |
| `dangerous-subprocess-use`, `subprocess-shell-true` | `subprocess.run(cmd, shell=True)` | `subprocess.run([bin, arg], check=True)` |
| `express.security.injection.*`, `detect-child-process` | `` exec(`git ${x}`) `` | `execFile("git", ["log", "--", x])` |
| `*.xss.*` (`dangerouslysetinnerhtml`, `raw-html-format`, `template-unescaped`) | `el.innerHTML = x` | `el.textContent = x` or sanitize with DOMPurify |
| `*.ssrf.*` (`tainted-url-host`) | `requests.get(user_url)` | Allowlisted host + IP range check |
| `insecure-deserialization`, `avoid-pickle` | `pickle.loads(body)` | `json.loads(body)` + schema |
| `jwt.security.*` (`jwt-none-alg`, `unverified-jwt-decode`) | `jwt.decode(t, options={"verify_signature": False})` | `jwt.decode(t, key, algorithms=["RS256"], audience=AUD)` |
| `*.crypto.*` (`insecure-hash`, `insecure-cipher-mode-ecb`) | `hashlib.md5(pw)` | `argon2.PasswordHasher().hash(pw)` |
| `detected-*` secrets rules | `API_KEY = "sk_live_..."` | `os.environ["API_KEY"]` / secret manager |
| framework misconfig (`django-debug-true`, `flask-wtf-csrf-disabled`, `cors-wildcard`) | `DEBUG = True`, `WTF_CSRF_ENABLED=False` | Env-driven config, secure default `False`/enabled |

## CodeQL
Model: compiles code into a relational database; queries use global data-flow/taint tracking with modelled sources, sinks, sanitizers and barriers ("models-as-data" for libraries). Suites: `default` (high precision), `security-extended` (more queries, lower precision), `security-and-quality`. Queries are tagged with CWE and `security-severity`.

| Query family (examples) | Don't | Do |
|---|---|---|
| Injection: `py/sql-injection`, `js/sql-injection`, `java/sql-injection`, `go/sql-injection` | Concat into query | Bound parameters |
| Command: `py/command-line-injection`, `js/command-line-injection`, `js/shell-command-constructed-from-input` | Build a shell string | argv array, no shell |
| Code: `py/code-injection`, `js/code-injection` | `eval(input)` | Parser / lookup table |
| XSS: `js/xss`, `js/reflected-xss`, `py/reflective-xss`, `js/xss-through-dom` | Write tainted data as HTML | Autoescape / `textContent` |
| Path: `py/path-injection`, `js/path-injection`, `go/path-injection`, `java/path-injection` | `open(base + name)` | Resolve + containment check, or generated IDs |
| SSRF: `py/full-ssrf`, `py/partial-ssrf`, `js/request-forgery`, `go/request-forgery`, `java/ssrf` | Tainted URL/host | Allowlist |
| Deserialization: `py/unsafe-deserialization`, `java/unsafe-deserialization`, `js/unsafe-deserialization` | Native deserializers on input | JSON + DTO |
| Data exposure: `py/clear-text-logging-sensitive-data`, `js/clear-text-storage-of-sensitive-data`, `py/stack-trace-exposure` | Log tokens/passwords; return stack traces | Redact; generic error to client |
| Crypto: `py/weak-cryptographic-algorithm`, `py/weak-sensitive-data-hashing`, `js/insecure-randomness`, `js/hardcoded-credentials` | MD5 for passwords, `Math.random()` tokens | Argon2id; `crypto.randomBytes` |
| Regex: `js/redos`, `js/regex-injection`, `py/polynomial-redos` | `new RegExp(input)`, nested quantifiers | Escape input; RE2; length cap |
| Web: `js/missing-token-validation` (CSRF), `py/flask-debug`, `js/cors-misconfiguration-for-credentials`, `js/prototype-polluting-assignment` | Cookie auth w/o CSRF; reflect any Origin with credentials | Framework CSRF; Origin allowlist; `Map`/null-proto objects |

## Bandit (Python)
Model: AST plugins, IDs by group: B1xx misc, B2xx framework misconfig, B3xx blacklisted calls, B4xx blacklisted imports, B5xx crypto/TLS, B6xx injection, B7xx XSS/templates.

| IDs | Don't | Do |
|---|---|---|
| B101 `assert_used` | `assert user.is_admin` for checks (stripped under `-O`) | `if not user.is_admin: raise PermissionDenied` |
| B102 `exec_used`, B307 `eval` | `exec(code)`, `eval(s)` | `ast.literal_eval` for literals; no dynamic code |
| B103 `set_bad_file_permissions` | `os.chmod(p, 0o777)` | `0o600`/`0o640` |
| B104 `hardcoded_bind_all_interfaces` | `host="0.0.0.0"` hard-coded | Config-driven bind address |
| B105–B107 hardcoded passwords | `password="hunter2"` | `os.environ[...]` / secret manager |
| B108 `hardcoded_tmp_directory`, B306 `mktemp_q` | `open("/tmp/x")`, `tempfile.mktemp()` | `tempfile.NamedTemporaryFile()` / `mkstemp` |
| B110/B112 try-except-pass/continue | `except Exception: pass` | Handle or log and re-raise |
| B113 `request_without_timeout` | `requests.get(url)` | `requests.get(url, timeout=10)` |
| B201 `flask_debug_true` | `app.run(debug=True)` | Debug only via dev env var |
| B202 `tarfile_unsafe_members` | `tar.extractall(dest)` | `tar.extractall(dest, filter="data")` |
| B301/B403 pickle, B302 marshal, B506 `yaml_load`, B614 `pytorch_load` | `pickle.loads`, `yaml.load(s)`, `torch.load(f)` | JSON; `yaml.safe_load`; `torch.load(f, weights_only=True)` / safetensors |
| B303/B324 weak hash, B304/B305 ciphers/modes, B505 weak key | `hashlib.md5(x)`, DES, ECB, RSA 1024 | SHA-256; AES-GCM; RSA ≥ 3072 (or `usedforsecurity=False` for non-security MD5) |
| B311 `random` | `random.choice` for tokens | `secrets.token_urlsafe(32)` |
| B310 `urllib_urlopen` | `urlopen(user_url)` (allows `file:`) | `requests` with scheme/host allowlist |
| B313–B320, B405–B411 XML | `xml.etree` on untrusted XML | `defusedxml` |
| B323, B501–B504 TLS | `verify=False`, `_create_unverified_context`, `PROTOCOL_SSLv3` | Default context; TLS ≥ 1.2 |
| B507 `ssh_no_host_key_verification` | `AutoAddPolicy()` | `RejectPolicy()` + known_hosts |
| B602–B607 subprocess/shell | `shell=True`, `os.system`, partial paths | argv list, absolute binary path |
| B608 `hardcoded_sql_expressions`, B610/B611 Django `extra`/`RawSQL` | f-string SQL | Params / ORM |
| B615 `huggingface_unsafe_download` | `from_pretrained(repo)` unpinned | `revision="<commit sha>"` |
| B701 jinja2 autoescape off, B702 mako, B703/B704 `mark_safe`/`Markup` | `Environment(autoescape=False)`, `mark_safe(x)` | `select_autoescape()`; sanitize first |

## gosec (Go)
Model: AST + type info rules (G1xx–G6xx) and SSA-based taint rules (G7xx).

| IDs | Don't | Do |
|---|---|---|
| G101 creds, G117 secret marshaling | `const token = "..."`; struct with `Password` field marshaled to JSON | env/secret manager; `json:"-"` on secret fields |
| G102 bind all | `net.Listen("tcp", ":8080")` unintended | Configured address |
| G104 unchecked errors | `f.Close()` / `rows.Err()` ignored | Check and handle `err` |
| G106, G402, G123 TLS/SSH | `InsecureSkipVerify: true`, `ssh.InsecureIgnoreHostKey()` | `MinVersion: tls.VersionTLS12`; `knownhosts.New` |
| G107/G704 SSRF, G119 redirects | `http.Get(userURL)` | Allowlist + custom `CheckRedirect` stripping auth headers |
| G108 pprof | `import _ "net/http/pprof"` on public mux | Separate internal-only listener |
| G110, G120 unbounded reads | `io.Copy(dst, gzipReader)`, unbounded `ParseMultipartForm` | `io.LimitReader`; `http.MaxBytesReader` |
| G112, G114 timeouts | `http.ListenAndServe(addr, h)` | `&http.Server{ReadHeaderTimeout: 5*time.Second, ...}` |
| G115, G109 int conversion | `int32(n)` from user int | Range check before conversion |
| G124 cookies | Cookie without `Secure/HttpOnly/SameSite` | Set all three |
| G201/G202/G701 SQL | `fmt.Sprintf` / `+` into `db.Query` | Placeholders `$1`/`?` |
| G203/G705 XSS | `template.HTML(userInput)` | Let `html/template` escape |
| G204/G702 command | `exec.Command("sh", "-c", s)` | `exec.CommandContext(ctx, bin, args...)` |
| G301–G307 perms/temp | `0777`, `os.Create` world-readable | `0o600`/`0o750`; `os.CreateTemp` |
| G304/G703, G305, G122 paths | `os.Open(r.URL.Query().Get("f"))`; zip entry join | `os.Root` / `filepath.Rel` containment; check entries |
| G401/G405/G406, G501–G507 crypto | `crypto/md5`, `crypto/des`, `crypto/rc4`, `crypto/sha1` for security | `crypto/sha256`, AES-GCM |
| G403 RSA < 2048, G404 `math/rand`, G407 fixed IV | `rsa.GenerateKey(r, 1024)`; `math/rand` tokens; constant nonce | ≥ 3072; `crypto/rand`; random nonce per message |
| G706 log injection, G707 SMTP, G708 `text/template` SSTI, G709 deser, G710 redirect | Tainted data into logs/mail headers/templates/redirects | Structured logs, header validation, `html/template` with fixed templates, relative redirects |

## Brakeman (Rails)
Model: Rails-aware data flow over controllers/models/views; warning types with confidence High/Medium/Weak.

| Warning type | Don't | Do |
|---|---|---|
| SQL Injection | `where("name = '#{params[:n]}'")` | `where(name: params[:n])` / `where("name = ?", n)` |
| Command Injection | `` `ls #{x}` ``, `system("cmd #{x}")` | `system("cmd", x)` (array form) |
| Cross-Site Scripting | `raw(x)`, `x.html_safe` | Default ERB escaping; `sanitize` |
| Mass Assignment | `User.new(params[:user])`, `permit!` | `params.require(:user).permit(:name, :email)` |
| Remote Code Execution / Unsafe Reflection / Dangerous Send | `constantize`, `send(params[:m])` | Allowlist map to methods/classes |
| Unsafe Deserialization | `Marshal.load`, `YAML.load` on input | `JSON.parse`; `YAML.safe_load` |
| File Access / Dynamic Render Path | `send_file(params[:f])`, `render params[:t]` | ID lookup; fixed templates |
| Redirect | `redirect_to params[:url]` | `redirect_to path, allow_other_host: false` |
| Cross-Site Request Forgery | Missing `protect_from_forgery` | Keep Rails CSRF defaults |
| Unscoped Find | `Order.find(params[:id])` | `current_user.orders.find(params[:id])` |
| Session Setting / Weak Hash / Format Validation | Secret in repo; MD5; regex with `^$` | Credentials store; bcrypt; `\A...\z` anchors |

## ESLint security (JS/TS)
`eslint-plugin-security` rules plus `eslint-plugin-no-unsanitized`, `react/no-danger`.

| Rule | Don't | Do |
|---|---|---|
| `detect-eval-with-expression`, `no-implied-eval`, `no-new-func` | `eval(s)`, `setTimeout("...")` | Functions, JSON.parse |
| `detect-child-process` | `exec(cmd)` with variables | `execFile`/`spawn` with args array |
| `detect-non-literal-fs-filename` | `fs.readFile(req.query.f)` | Resolve + containment check |
| `detect-non-literal-require` | `require(name)` | Static imports / allowlist map |
| `detect-non-literal-regexp`, `detect-unsafe-regex` | `new RegExp(input)`, `(a+)+` | Escape; RE2; avoid nested quantifiers |
| `detect-object-injection` | `obj[userKey] = v` | `Map`, `Object.hasOwn` + allowlist |
| `detect-possible-timing-attacks` | `token === expected` | `crypto.timingSafeEqual` on equal-length buffers |
| `detect-pseudoRandomBytes`, `detect-new-buffer`, `detect-buffer-noassert` | `crypto.pseudoRandomBytes`, `new Buffer(n)` | `crypto.randomBytes`; `Buffer.alloc` |
| `detect-disable-mustache-escape`, `detect-no-csrf-before-method-override` | `escapeMarkup = false`; `methodOverride` before csrf | Keep escaping; CSRF first |
| `detect-bidi-characters` | Bidi control chars in source (Trojan Source) | Plain source; review unicode |
| `no-unsanitized/property`, `/method`, `react/no-danger` | `el.innerHTML = x`, `insertAdjacentHTML`, `dangerouslySetInnerHTML` | `textContent`; DOMPurify; Trusted Types |

## SpotBugs + FindSecBugs (Java/Kotlin bytecode)
| Bug pattern | Don't | Do |
|---|---|---|
| `SQL_INJECTION_JDBC/_JPA/_SPRING_JDBC` | `createQuery("..." + x)` | `setParameter`, `PreparedStatement` |
| `COMMAND_INJECTION` | `Runtime.exec("sh -c " + x)` | `ProcessBuilder(List.of(bin, arg))` |
| `PATH_TRAVERSAL_IN/OUT` | `new File(base, userName)` | `normalize()` + `startsWith(base)` on real path |
| `XXE_DOCUMENT/_SAXPARSER/_XMLREADER` | Default `DocumentBuilderFactory` | `setFeature(".../disallow-doctype-decl", true)` |
| `OBJECT_DESERIALIZATION` | `ObjectInputStream.readObject` on input | JSON + DTO; `ObjectInputFilter` |
| `SPEL_INJECTION`, `EL_INJECTION`, `SCRIPT_ENGINE_INJECTION`, `TEMPLATE_INJECTION_*` | Evaluate user expressions/templates | Fixed expressions; data as variables |
| `PREDICTABLE_RANDOM`, `WEAK_MESSAGE_DIGEST_*`, `ECB_MODE`, `CIPHER_INTEGRITY`, `STATIC_IV`, `DES_USAGE` | `java.util.Random`, MD5, `AES/ECB`, `AES/CBC` w/o MAC | `SecureRandom`, SHA-256, `AES/GCM/NoPadding` + random IV |
| `HARD_CODE_PASSWORD`, `HARD_CODE_KEY` | Literal secrets | Secret manager |
| `WEAK_TRUST_MANAGER`, `WEAK_HOSTNAME_VERIFIER` | Trust-all | Default TLS validation |
| `UNVALIDATED_REDIRECT`, `XSS_SERVLET`, `CRLF_INJECTION_LOGS`, `INSECURE_COOKIE`, `HTTPONLY_COOKIE` | Reflect input | Encode; allowlist; secure cookie flags |

## Psalm taint analysis (PHP)
Run with `--taint-analysis`; issues named by sink kind. Mark real escapers with `@psalm-taint-escape <kind>`; never mark a function an escaper unless it truly is.

| Issue | Don't | Do |
|---|---|---|
| `TaintedSql` | `$pdo->query("... $id")` | `$pdo->prepare(...)->execute([$id])` |
| `TaintedShell` | `shell_exec("cmd $x")` | `escapeshellarg` only if no alternative; prefer `proc_open` with array (PHP ≥ 7.4) |
| `TaintedHtml`, `TaintedTextWithQuotes` | `echo $_GET['q']` | `htmlspecialchars($q, ENT_QUOTES, 'UTF-8')` / Twig autoescape |
| `TaintedInclude`, `TaintedFile` | `include $_GET['p']` | Allowlist map |
| `TaintedSSRF`, `TaintedHeader`, `TaintedCookie` | `file_get_contents($url)`, `header("Location: $u")` | Allowlist host; relative redirects |
| `TaintedUnserialize`, `TaintedEval`, `TaintedCallable` | `unserialize($in)`, `eval`, `$fn()` | `json_decode`; allowlisted callables |
| `TaintedUserSecret`, `TaintedSystemSecret` | Echo/log secrets | Redact |

## .NET Roslyn analyzers
Built-in `Microsoft.CodeAnalysis.NetAnalyzers` security rules (CA2xxx/CA3xxx/CA5xxx); taint rules CA3001–CA3012 need enabling (`AnalysisMode` / `.editorconfig`).

| Rule | Don't | Do |
|---|---|---|
| CA2100, CA3001 SQL | `new SqlCommand("..." + x)` | `SqlParameter` / EF LINQ; `FromSqlInterpolated` not `FromSqlRaw` with concat |
| CA3002 XSS, CA3003 file path, CA3006 command, CA3007 open redirect, CA3012 regex injection | Tainted data to `Response.Write`, `File.Open`, `Process.Start`, `Redirect`, `new Regex` | Encoders, containment check, `ProcessStartInfo.ArgumentList`, `LocalRedirect`, `Regex.Escape` + timeout |
| CA3075, CA3077 XML | `XmlDocument` with resolver | `XmlReaderSettings { DtdProcessing = Prohibit }` |
| CA2300–CA2330 deserialization | `BinaryFormatter`, `TypeNameHandling.All` | `System.Text.Json` |
| CA5350/CA5351 weak crypto, CA5394 insecure random | MD5/SHA1/DES, `new Random()` for tokens | SHA-256, `AesGcm`, `RandomNumberGenerator` |
| CA5359 cert validation, CA5397 old TLS | `ServerCertificateCustomValidationCallback = (...) => true` | Default validation; OS-chosen TLS |
| CA3147 / ASP.NET CSRF | POST actions without antiforgery | `[ValidateAntiForgeryToken]` / `AutoValidateAntiforgeryToken` |

## References
- [../vendor/owasp-asvs-5.0/5.0/en/0x20-V11-Cryptography.md](../vendor/owasp-asvs-5.0/5.0/en/0x20-V11-Cryptography.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md](../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- Semgrep rules: https://semgrep.dev/r · Opengrep: https://github.com/opengrep/opengrep
- CodeQL queries: https://codeql.github.com/codeql-query-help/
- Bandit plugins: https://bandit.readthedocs.io/en/latest/plugins/index.html
- gosec rules: https://github.com/securego/gosec/blob/master/RULES.md
- Brakeman warning types: https://brakemanscanner.org/docs/warning_types/
- eslint-plugin-security: https://github.com/eslint-community/eslint-plugin-security
- FindSecBugs bug patterns: https://find-sec-bugs.github.io/bugs.htm
- Psalm security analysis: https://psalm.dev/docs/security_analysis/
- .NET security rules: https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/security-warnings
