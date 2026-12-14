# Taint model: sources, sinks, sanitizers

Scope: the source → sink → sanitizer model used by Semgrep taint mode, CodeQL, gosec G7xx, Brakeman, Psalm and FindSecBugs, per vulnerability class and language, plus the procedure to apply it to your own diff.

## TL;DR rules
- **DET-TAINT-01** Treat as tainted: anything from HTTP (params, body, headers, cookies, path, uploaded file name/content), env, CLI args, files, DB rows written by users, message queues, webhooks, third-party API responses and **LLM output**.
- **DET-TAINT-02** For each tainted value in your diff, find every sink it reaches. Each path needs a sanitizer from the table below **at the sink**, or must use the safe API form.
- **DET-TAINT-03** Prefer APIs that keep data and code separate (bind parameters, argv arrays, autoescaping templates). Tools model these as safe; escaping helpers often aren't.
- **DET-TAINT-04** Validation that **replaces** the value with a constant (allowlist map lookup, enum parse, `int()` cast) breaks taint in every engine. Prefer it over regex checks.
- **DET-TAINT-05** Never build SQL, shell, HTML, paths, URLs, LDAP, XPath, template source or regexes with string concat/format/f-strings from tainted data.
- **DET-TAINT-06** Sanitizers are context-specific: HTML-escaping does not make a value safe for SQL, shell, URL, JS or a file path.
- **DET-TAINT-07** Do not hide a sink behind a wrapper (`db.raw(q)`, `run(cmd)`) and assume it's fine; the wrapper is now the sink and must use the safe form inside.
- **DET-TAINT-08** Canonicalise once, then validate (paths: resolve then check prefix; URLs: parse then check scheme/host).
- **DET-TAINT-09** Second-order taint counts: data you stored from a user and read back is still tainted.
- **DET-TAINT-10** LLM output is tainted. Never pass it to a sink without the same sanitizer as user input.

## Generic sources
| Language/framework | Typical sources the engines model |
|---|---|
| Python (Flask/Django/FastAPI) | `request.args/form/json/files/headers/cookies`, `request.GET/POST/body/META`, path/query params, `sys.argv`, `os.environ`, `input()` |
| JS/TS (Express/Next/Node) | `req.query/body/params/headers/cookies`, `location.*`, `document.URL/referrer`, `window.name`, `postMessage` data, `process.argv/env` |
| Java/Kotlin (Spring/Servlet) | `getParameter`, `getHeader`, `getCookies`, `@RequestParam/@PathVariable/@RequestBody`, `getInputStream` |
| Go | `r.URL.Query()`, `r.FormValue`, `r.Header.Get`, `r.Body`, `mux.Vars`, `os.Args`, `os.Getenv` |
| Ruby/Rails | `params`, `request.*`, `cookies`, `request.headers` |
| PHP | `$_GET/$_POST/$_REQUEST/$_COOKIE/$_SERVER/$_FILES`, `php://input` |
| C#/.NET | `Request.Query/Form/Headers/Cookies`, model-bound action params |

## Sinks and sanitizers per class
| Class | Sinks (don't pass tainted data) | Sanitizer / safe form (do) | Map |
|---|---|---|---|
| SQL injection | `cursor.execute(f"...")`, `db.query("..."+x)`, `Statement.executeQuery`, `fmt.Sprintf` into `db.Query`, `where("id=#{x}")`, `$pdo->query("...$x")`, `SqlCommand` with concat | Bind params: `execute(sql, (x,))`, `PreparedStatement`, `db.Query(sql, x)`, `where(id: x)`, PDO `prepare`+`execute`, `SqlParameter`; identifiers via allowlist map | CWE-89 · ASVS 5.0 V1.2.4 · A05:2025 |
| NoSQL injection | Mongo `find(req.body)`, `$where`, string-built queries | Cast to expected scalar type; reject objects/operators (`$`-keys); use typed query builders | CWE-943 · ASVS 5.0 V1.2.4 |
| OS command injection | `os.system`, `subprocess(..., shell=True)`, `child_process.exec`, `Runtime.exec(String)`, `exec.Command("sh","-c",x)`, backticks/`system` in Ruby, `shell_exec` | argv list with no shell: `subprocess.run([bin, arg])`, `execFile(bin, [arg])`, `exec.Command(bin, arg)`, `ProcessBuilder(list)`; allowlist args; put `--` before user args | CWE-78 · ASVS 5.0 V1.2.5 |
| Code injection | `eval`, `exec`, `new Function`, `setTimeout(string)`, `vm.runIn*`, `instance_eval`, SpEL/OGNL/MVEL eval | Don't evaluate; use a parser/lookup table for the intended grammar | CWE-94 · ASVS 5.0 V1.3.2 |
| SSTI | `render_template_string(x)`, `Template(x).render`, `ERB.new(x)`, `Velocity.evaluate`, Go `text/template` with untrusted template | Fixed template files; user data only as context variables; sandboxed engine if users must author templates | CWE-1336 · ASVS 5.0 V1.3.7 |
| XSS | `innerHTML`, `outerHTML`, `document.write`, `dangerouslySetInnerHTML`, `v-html`, `\|safe`, `mark_safe`, `html_safe`/`raw`, `Html.Raw`, `template.HTML(x)` | Autoescaping templates and `textContent`; for rich HTML use DOMPurify / nh3 / OWASP Java HTML Sanitizer; context encoders for attributes/URLs/JS | CWE-79 · ASVS 5.0 V1.2.1, V1.3.1 |
| Path traversal | `open(base+x)`, `fs.readFile(x)`, `new File(x)`, `os.Open(x)`, `send_file(x)`, `res.sendFile(x)`, archive extraction | Generated IDs not names; or resolve (`realpath`/`filepath.Clean`+`Rel`/`Path.normalize`) then check it's within base; `os.Root`/`openat`-style APIs | CWE-22 · ASVS 5.0 V5.3.2 |
| Zip slip | `extractall`, per-entry `join(dest, entry.name)` | Check each resolved entry path stays under dest; reject symlinks; cap size/count | CWE-22 · ASVS 5.0 V5.3.3, V5.2.3 |
| SSRF | `requests.get(x)`, `fetch(x)`, `http.Get(x)`, `RestTemplate`, `URL.openStream`, `open-uri`, `curl_exec`, webhooks, image/PDF fetchers | Allowlist scheme+host; resolve DNS and block private/link-local/metadata ranges at connect time; disable redirects or re-check each hop | CWE-918 · ASVS 5.0 V1.3.6, V13.2.4 |
| Open redirect | `redirect(x)`, `res.redirect(x)`, `Location:` header | Relative paths only, or allowlist of destinations / IDs mapped to URLs | CWE-601 |
| Unsafe deserialization | `pickle.loads`, `yaml.load` (unsafe loader), `marshal`, Java `ObjectInputStream`, `BinaryFormatter`, `Marshal.load`, `unserialize`, `node-serialize` | JSON/protobuf into typed DTOs; `yaml.safe_load`; Java `ObjectInputFilter` allowlist if unavoidable | CWE-502 · ASVS 5.0 V1.5.2 |
| XXE | Default XML parsers in Java, .NET legacy, `lxml` with `resolve_entities`, PHP `libxml` | Disable DTDs/external entities (`disallow-doctype-decl`), use `defusedxml` | CWE-611 · ASVS 5.0 V1.5.1 |
| LDAP / XPath | String-built filters/expressions | LDAP filter escaping (`Filter.encodeValue`), parameterised XPath (`XPathVariableResolver`) | CWE-90, CWE-643 · ASVS 5.0 V1.2.6, V1.2.7 |
| Header / log injection | `res.setHeader(k, x)`, `logger.info("..."+x)` | Reject CR/LF; structured logging with fields; encode on output | CWE-113, CWE-117 · ASVS 5.0 V16.4.1 |
| ReDoS / regex injection | `new RegExp(x)`, `re.compile(x)`, nested quantifiers on tainted text | `re.escape`/escape helper for literals; linear-time engine (RE2); input length cap | CWE-1333 · ASVS 5.0 V1.2.9, V1.3.12 |
| Prototype pollution | `obj[key] = v` / deep-merge with tainted keys, `_.merge` of request body | `Map`, `Object.create(null)`, reject `__proto__`/`constructor`/`prototype` | CWE-1321 · ASVS 5.0 V15.3.6 |
| Mass assignment | `Model.create(req.body)`, `update(params)`, `permit!`, binding entities directly | Explicit DTO / `permit(:a, :b)` allowlist | CWE-915 · ASVS 5.0 V15.3.3 |
| CSV/formula injection | Cells starting `=` `+` `-` `@` tab or NUL written to CSV/XLSX | Prefix with `'` per ASVS rule and quote fields | CWE-1236 · ASVS 5.0 V1.2.10 |
| LLM prompt → tool/sink | LLM output into shell, SQL, HTML, URLs, file paths, tool args | Same sanitizers as above + schema validation of tool args + authz on each tool call | CWE-1427 · LLM01:2025, LLM05:2025 |

## Sanitizers the engines recognise (and ones they don't)
| Counts as a barrier | Usually does **not** count |
|---|---|
| Parameter binding, prepared statements, ORM query builders with values | Hand-written `escape()` / `replace("'", "''")` |
| `int()`, `parseInt` + `Number.isInteger`, `UUID.fromString`, enum parse | Regex `match` whose result is ignored, or that isn't anchored (`^...$`) |
| Allowlist dict/map lookup returning a constant | `if x in allowed:` then using `x` (some engines accept, some don't; lookup is safer) |
| Framework encoders (`html.escape`, `escapeHtml`, `template` autoescape, `ERB::Util.h`, `HtmlEncoder`) | Blocklists of "bad characters" |
| `shlex.quote` (only for genuinely shell-required cases), argv arrays | Base64/URL-encoding as "sanitising" |
| `os.path.realpath` + `commonpath` check, `filepath.Rel` check | `startswith(base)` on an unresolved path |

## Self-review: trace every untrusted source to every sink in the diff
1. List new/changed sources (handlers, params, file reads, env, queue consumers, LLM calls).
2. For each source, follow assignments, function calls, returns, object fields and storage until it hits a sink in the table, or dies.
3. On each path, identify the sanitizer. If none, or the wrong context, fix by switching to the safe API at the sink.
4. Check the reverse direction: for each new sink in the diff, ask "where can this argument come from?" including stored data (DET-TAINT-09).
5. Check authorization on the path too: a tainted ID reaching a DB lookup without an ownership check is IDOR (CWE-639) even when the query is parameterised.
6. Add a unit test feeding a hostile value (quote, `../`, `;`, `<script>`-like markup, private IP URL) and assert it is rejected or inert.

```python
# Don't: tainted -> SQL and shell sinks via formatting
cur.execute(f"SELECT * FROM t WHERE name = '{name}'")
subprocess.run(f"convert {fname} out.png", shell=True)
# Do: data never becomes code
cur.execute("SELECT * FROM t WHERE name = %s", (name,))
subprocess.run(["convert", "--", safe_path(fname), "out.png"], check=True)
```

```go
// Don't: G201/G701 SQL via format; G304/G703 path from request
db.Query(fmt.Sprintf("SELECT * FROM t WHERE id=%s", r.FormValue("id")))
// Do
id, err := strconv.ParseInt(r.FormValue("id"), 10, 64)
if err != nil { http.Error(w, "bad id", 400); return }
db.QueryContext(ctx, "SELECT * FROM t WHERE id=$1", id)
```

## References
- [../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md](../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x14-V5-File-Handling.md](../vendor/owasp-asvs-5.0/5.0/en/0x14-V5-File-Handling.md)
- [../vendor/owasp-top10/2025/docs/en/A05_2025-Injection.md](../vendor/owasp-top10/2025/docs/en/A05_2025-Injection.md)
- [../vendor/owasp-llm-top10-2025/2_0_vulns/LLM05_ImproperOutputHandling.md](../vendor/owasp-llm-top10-2025/2_0_vulns/LLM05_ImproperOutputHandling.md)
- Semgrep taint mode: https://semgrep.dev/docs/writing-rules/data-flow/taint-mode
- CodeQL data flow: https://codeql.github.com/docs/writing-codeql-queries/about-data-flow-analysis/
- gosec taint rules (G7xx): https://github.com/securego/gosec/blob/master/RULES.md
- Psalm taint analysis: https://psalm.dev/docs/security_analysis/
