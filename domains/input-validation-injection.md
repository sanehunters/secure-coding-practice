# Input validation and injection

Scope: validating untrusted input, and keeping data from being interpreted as code by downstream interpreters: SQL, NoSQL, LDAP, XPath, OS shell, template engines, expression languages, HTTP headers, logs, regex, mail, CSV. Browser-side output: [output-encoding-xss-browser.md](output-encoding-xss-browser.md). Parsers and deserialization: [deserialization-parsers.md](deserialization-parsers.md).

## TL;DR rules
- **INJ-01** Treat every external value as untrusted: request parts, headers, cookies, files, DB rows written by users, queues, webhooks, third-party APIs and LLM output.
- **INJ-02** Validate on the **server** at the trust boundary with an **allow-list** schema: type, length, range, format, enum. Reject; do not "clean". Client-side validation is UX only.
- **INJ-03** **Canonicalise first, then validate**: decode once, normalise Unicode (NFC/NFKC as fits the field), and reject over-long, mixed or double encodings.
- **INJ-04** Injection is prevented by **separating code from data**: parameterised queries, argument arrays, safe APIs. Validation and escaping are secondary layers.
- **INJ-05** SQL: use bound parameters for values. Use allow-list maps for identifiers (column, table, sort order). Never concatenate or interpolate.
- **INJ-06** NoSQL: reject operator objects (`$where`, `$ne`, `$regex`) from input; cast to the expected primitive types; disable server-side JS.
- **INJ-07** OS commands: avoid the shell. Call the program with an **argv array**, a fixed binary path and `--` before user arguments. Better still, use a library API.
- **INJ-08** Templates: never build a template from user input (SSTI). Pass user data as **context variables** to a fixed template; sandbox user-authored templates.
- **INJ-09** Never `eval`, `Function()`, `exec`, `pickle`, SpEL/OGNL/MVEL/JEXL/EL evaluation or dynamic `import`/reflection on untrusted strings.
- **INJ-10** LDAP and XPath: use parameterised or precompiled APIs, or escape per RFC 4515 (filter) and RFC 4514 (DN).
- **INJ-11** Headers and logs: reject CR/LF in header values; let structured logging encode fields (→ LOG-05).
- **INJ-12** Regex: no user-supplied patterns without escaping; use linear-time engines (RE2, Rust `regex`, .NET `NonBacktracking`) or timeouts; cap input length.
- **INJ-13** Run interpreters with least privilege: a DB user without DDL or superuser rights, read-only where possible.
- **INJ-14** Bound everything: maximum body size, string lengths, array counts, nesting depth, numeric ranges.
- **INJ-15** Use the framework's validator (Pydantic, Zod, Bean Validation, FluentValidation, JSON Schema) and fail closed on unknown fields.

## Validation
| ID | Don't (insecure) | Do (secure) | Why / mapping |
|---|---|---|---|
| INJ-02 | Deny-list `<script>`, `'`, `../` | Allow-list schema: `^[A-Za-z0-9_-]{3,32}$`, enum, typed numeric ranges | CWE-20, CWE-184 · ASVS 5.0 V2.2.1 · A05:2025 |
| INJ-02 | Validate only in JS in the browser | Validate in the service or domain layer (and again in each service that trusts nothing) | CWE-602 · ASVS 5.0 V2.2.2 |
| INJ-02 | Validate each field alone | Also check cross-field consistency (start < end, currency matches country) | ASVS 5.0 V2.2.3 |
| INJ-03 | Validate, then URL-decode or normalise | Decode or normalise exactly once, then validate | CWE-180, CWE-174 · ASVS 5.0 V1.1.1 |
| INJ-14 | Unbounded strings and arrays | Max length, items and depth on every field; body-size limit at the proxy *and* the app | CWE-770, CWE-1284 |
| INJ-15 | `strict=False`; unknown fields silently kept | Reject unknown fields (`additionalProperties:false`, `extra="forbid"`, `.strict()`) | CWE-915 |
| INJ-16 | Loose type coercion (`"1" == 1`, `"0e1" == "0e2"`, arrays where strings are expected) | Strict typing and strict equality; reject arrays or objects where scalars are expected | CWE-1287 · ASVS 5.0 V15.3.5 |
| INJ-16 | Duplicate parameters resolved differently by proxy and app | Reject duplicate keys and parameters | CWE-235 · ASVS 5.0 V15.3.7 |

### Unicode and canonicalisation
- Normalise identifiers to **NFKC** before uniqueness checks (usernames, slugs), and compare with Unicode case folding (`casefold()`), not `lower()`. Passwords use NFC (see AUTHN-04). CWE-176.
- Reject or restrict confusables and mixed scripts in identifiers shown to others (UTS #39). Strip or reject bidi overrides (U+202A–U+202E, U+2066–U+2069) and zero-width characters where they are not meaningful.
- Reject invalid UTF-8 and overlong encodings at the edge. Do not "fix" them.
- Case-mapping and normalisation can **change length** and **create** `<`, `'`, `/`, `.` (for example full-width `＜` U+FF1C becomes `<` under NFKC). Validate *after* the final transformation.

## SQL injection
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| INJ-05 | `f"SELECT * FROM u WHERE name='{n}'"`, `"..." + n`, `String.format` | `cur.execute("SELECT * FROM u WHERE name = %s", (n,))` | CWE-89 · ASVS 5.0 V1.2.4 · A05:2025 |
| INJ-05 | ORM raw escape hatches with interpolation: `raw(f"...")`, `whereRaw(\`...${x}\`)`, `$queryRawUnsafe`, `FromSqlRaw($"...")` | Parameterised raw APIs: `raw("... %s", [x])`, tagged `sql\`...${x}\`` / `$queryRaw`, `FromSqlInterpolated` | CWE-89, CWE-564 |
| INJ-05 | `ORDER BY ${req.query.sort}` | `const col = {name:"name", date:"created_at"}[sort] ?? "created_at"` | CWE-89 |
| INJ-05 | `IN (${ids.join(",")})` | Expand placeholders (`IN (?, ?, ?)`) or use an array parameter (`= ANY($1)`) | CWE-89 |
| INJ-05 | Stored procedures that build dynamic SQL with `EXEC(@sql)` | `sp_executesql` with parameters, or static SQL | CWE-89 |
| INJ-13 | The app connects as `sa`/`postgres` | Least-privilege role per service; no DDL; RLS where multi-tenant | CWE-250 |

## NoSQL, LDAP, XPath, GraphQL-to-backend
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| INJ-06 | `db.users.find({user: req.body.user, pass: req.body.pass})` with a JSON body (`{"$ne": null}`) | Validate with a schema to `string`; `mongo-sanitize`/`sanitizeFilter: true`; never `$where` or `mapReduce` with input | CWE-943 · ASVS 5.0 V1.2.4 |
| INJ-06 | Build Elasticsearch/OpenSearch query DSL or Cypher by string concatenation | Use client builders with typed params; Cypher `$param` | CWE-943 |
| INJ-10 | `(&(uid=${u})(pwd=${p}))` | Escape with RFC 4515 (`ldap3.utils.conv.escape_filter_chars`, Spring `LdapEncoder.filterEncode`); bind as the user | CWE-90 · ASVS 5.0 V1.2.6 |
| INJ-10 | `xpath("//user[name='" + n + "']")` | XPath variables (`XPathVariableResolver`, lxml `$var`) or precompiled expressions | CWE-643 · ASVS 5.0 V1.2.7 |

## OS command and argument injection
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| INJ-07 | `os.system("convert " + f)`, `subprocess.run(cmd, shell=True)`, `exec()` in Node, `Runtime.exec(String)` | `subprocess.run(["/usr/bin/convert", "--", f], shell=False, check=True)`, `execFile`/`spawn` with an array, `ProcessBuilder(List)` | CWE-78 · ASVS 5.0 V1.2.5 · A05:2025 |
| INJ-07 | User value that starts with `-` (`--output=/etc/x`, `-oProxyCommand=`) | Validate against an allow-list, put `--` before positional args, prefix `./` for paths | CWE-88 |
| INJ-07 | Shell out for things the stdlib can do (zip, mail, image resize) | Use a library (with its own parser hardening; see FILE rules) | CWE-78 |
| INJ-07 | `PATH`-relative binaries; inherited environment | Absolute path; minimal env; drop privileges; timeouts | CWE-426 |

## Template, expression-language and code injection
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| INJ-08 | `render_template_string("Hello " + name)`, `Template(user_input).render()`, `Velocity.evaluate(userTpl)` | `render_template("hello.html", name=name)`: a fixed template with data in the context | CWE-1336, CWE-94 · ASVS 5.0 V1.3.7 · A05:2025 |
| INJ-08 | Let users author Jinja, Freemarker or Twig templates | Logic-less templates (Mustache/Handlebars without helpers) or the engine's sandbox (`SandboxedEnvironment`) with resource limits | CWE-1336 · ASVS 5.0 V1.3.5 |
| INJ-09 | `parser.parseExpression(userInput).getValue()` (SpEL), OGNL, JEXL, MVEL, EL `ELProcessor.eval` | No evaluation of untrusted expressions; if needed, use `SimpleEvaluationContext`, an allow-listed grammar or a tiny custom DSL | CWE-917 · ASVS 5.0 V1.3.2 |
| INJ-09 | `eval`, `new Function`, `setTimeout(string)`, Python `eval`/`exec`, PHP `assert($s)`/`preg_replace /e`, Ruby `instance_eval` | Data-driven dispatch tables; `JSON.parse`; `ast.literal_eval` for literals | CWE-95 · ASVS 5.0 V1.3.2 |
| INJ-09 | `Class.forName(input)`, `require(input)`, `getattr(module, input)` | Map input to an allow-listed handler | CWE-470 |
| INJ-09 | JNDI lookup with user data (Log4Shell class) | No JNDI lookups on untrusted strings; patch logging libraries | CWE-917 · ASVS 5.0 V1.3.8 |
| INJ-09 | `printf(user)`, `String.format(user, …)`, Python `user.format(**obj)` | Constant format string; user data as an argument | CWE-134 · ASVS 5.0 V1.3.10 |

## Header, mail, log, CSV and other sinks
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| INJ-11 | `res.setHeader("Location", userUrl)` with CR/LF; `Content-Disposition: filename=${name}` | Reject `\r\n` and control characters; encode filenames with RFC 6266 `filename*=UTF-8''…` | CWE-113, CWE-93 · ASVS 5.0 V5.4.2 |
| INJ-11 | Write raw user data to text logs | JSON-structured logs; encode CR/LF (→ LOG-05) | CWE-117 · ASVS 5.0 V16.4.1 |
| INJ-17 | User data in `To:`/`Subject:` raw, or SMTP commands | Mail library APIs; reject CR/LF in header fields | CWE-93 · ASVS 5.0 V1.3.11 |
| INJ-17 | Export cells starting with `= + - @ \t \r` | Prefix with `'` and quote the field (OWASP CSV injection rules) | CWE-1236 · ASVS 5.0 V1.2.10 |
| INJ-17 | User strings in LaTeX/PDF/Markdown-to-HTML renderers with shell or JS enabled | `--no-shell-escape`; sanitize the rendered HTML; sandbox the renderer | ASVS 5.0 V1.2.8 |
| INJ-17 | Raw input sent to memcached or Redis text protocols | Client libraries with binary-safe commands; reject CR/LF | ASVS 5.0 V1.3.9 |
| INJ-17 | JS object merge or set by user-controlled key paths (`__proto__`, `constructor`) | `Map`, `Object.create(null)`, key allow-lists, `structuredClone` of validated input | CWE-1321 · ASVS 5.0 V15.3.6 |

## ReDoS (INJ-12)
| Don't | Do | Why / mapping |
|---|---|---|
| Nested quantifiers on untrusted input: `(a+)+$`, `(\w+\s?)*$`, `(.*a){20}` | Rewrite without ambiguity (atomic groups or possessive quantifiers), or use RE2/Rust `regex`/Go `regexp` (linear time) | CWE-1333 · ASVS 5.0 V1.3.12 |
| `new RegExp(userInput)` | Escape the input (`RegExp.escape` in modern JS, `re.escape`, `Pattern.quote`) or substring-match instead | CWE-1333 · ASVS 5.0 V1.2.9 |
| Unbounded input to any regex | Cap length first; set a regex timeout (`Regex(..., TimeSpan)`, `regex` module `timeout=`) | CWE-400 |

```python
import re2  # google-re2: linear time, no catastrophic backtracking
EMAIL_LOCAL = re2.compile(r"^[A-Za-z0-9._%+-]{1,64}$")
def valid_local(s: str) -> bool:
    return len(s) <= 64 and EMAIL_LOCAL.match(s) is not None
```

## LLM and agent tool inputs
- **INJ-18** Treat LLM output as untrusted input: validate tool arguments against a schema, and never pass model output to `eval`, a shell, SQL or a template without the same controls as user input. See the AI domain docs.

## References
- [../vendor/owasp-cheatsheets/cheatsheets/Input_Validation_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Input_Validation_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Injection_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Injection_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.md), [Query_Parameterization_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Query_Parameterization_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/NoSQL_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/NoSQL_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.md), [XPath_Injection_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/XPath_Injection_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Server_Side_Template_Injection_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Server_Side_Template_Injection_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md](../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md), [0x11-V2-Validation-and-Business-Logic.md](../vendor/owasp-asvs-5.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)
- [../vendor/owasp-top10/2025/docs/en/A05_2025-Injection.md](../vendor/owasp-top10/2025/docs/en/A05_2025-Injection.md)
- Unicode TR #15 (normalization): https://unicode.org/reports/tr15/ · UTS #39 (security mechanisms): https://unicode.org/reports/tr39/
