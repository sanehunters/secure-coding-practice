# JavaScript / TypeScript secure coding

Scope: Node.js (Express, Fastify, NestJS), browser DOM, React, Next.js App Router, Vue, Angular, and npm supply chain.
Mappings use `CWE · ASVS 5.0 requirement · OWASP Top 10:2025`.

## TL;DR rules

- **JS-01** Validate every request body, query, param, header, cookie, `FormData` and `postMessage` payload with a runtime schema (zod, valibot, ajv, class-validator) at the trust boundary. A TypeScript type or `as` cast does not validate anything.
- **JS-02** Build SQL with placeholders (`$1`/`?`) or the ORM query builder only. Coerce Mongo filter values to primitives, so a value such as `{ "$ne": null }` cannot become an operator.
- **JS-03** Never pass data to `eval`, `new Function`, string `setTimeout`/`setInterval`, `vm.*` or a non-literal `require()`/`import()`. `vm` is not a sandbox.
- **JS-04** Run processes with `execFile`/`spawn(cmd, [args])` and `shell: false`. Never use `exec()` or `shell: true` with interpolated input.
- **JS-05** Let the framework escape output: React `{}`, Vue `{{ }}`, Angular `{{ }}`, `textContent`. Untrusted HTML may reach `innerHTML`, `dangerouslySetInnerHTML`, `v-html` or `bypassSecurityTrust*` only after DOMPurify, and URLs only after an `http(s):` scheme check.
- **JS-06** Merge untrusted objects without prototype pollution: reject `__proto__`, `constructor` and `prototype` keys, use `Map` or `Object.create(null)` for dictionaries, and never deep-merge raw JSON into a config object.
- **JS-07** Never build a `RegExp` from user input without escaping it. Avoid nested quantifiers, cap input length, and use RE2 for untrusted patterns.
- **JS-08** Turn user input into paths with `path.resolve(base, x)` and then check that the result is inside `base`. Prefer server-generated IDs to user-supplied filenames.
- **JS-09** Make server-side `fetch` calls only to allowlisted hosts. Reject private, loopback and link-local IPs after DNS resolution, and set `redirect: "manual"` and a timeout.
- **JS-10** Verify JWTs with `jose.jwtVerify` (or `jsonwebtoken.verify`) and pin `algorithms`, `issuer` and `audience`. Never authorize from `jwt.decode`.
- **JS-11** Use `crypto.randomBytes`, `randomUUID` or `getRandomValues` for tokens, never `Math.random`. Hash passwords with argon2id, scrypt or bcrypt, and compare secrets with `crypto.timingSafeEqual`.
- **JS-12** Set security headers with `helmet()` (a strict nonce-based CSP, `frame-ancestors`, `nosniff`). Make session cookies `HttpOnly; Secure; SameSite=Lax|Strict`, and apply CSRF defenses to cookie-authenticated state changes.
- **JS-13** Next.js: treat every Server Action and Route Handler as a public POST endpoint, so authenticate, authorize and validate inside each one. Use `import "server-only"` for data and secret modules, and never put secrets in `NEXT_PUBLIC_*`.
- **JS-14** `postMessage`: always pass an exact `targetOrigin`, never `"*"`. Receivers must check `event.origin` against an allowlist and validate `event.data`.
- **JS-15** Supply chain: commit the lockfile, install with `npm ci --ignore-scripts`, run `npm audit` and `npm audit signatures` in CI, and keep React/Next/Express patched.

## Dangerous APIs → safe alternatives

| ID | Don't (insecure) | Do (secure) | Why / mapping |
|---|---|---|---|
| JS-02 | `` db.query(`SELECT * FROM u WHERE id=${id}`) `` | `db.query("SELECT * FROM u WHERE id=$1", [id])` | CWE-89 · V1.2.4 · A05:2025 |
| JS-02 | `knex.raw("... " + x)`, `sequelize.query(str)` with interpolation | `knex.raw("... ?", [x])`, `sequelize.query(sql, { replacements })` | CWE-89 · V1.2.4 · A05:2025 |
| JS-02 | `User.find({ name: req.body.name })` (an object can pass through) | `User.find({ name: String(req.body.name) })` after schema validation; Mongoose `sanitizeFilter: true` | V1.2.4 · A05:2025 (NoSQL injection) |
| JS-03 | `eval(s)`, `new Function(s)`, `setTimeout("..."+s)` | `JSON.parse`, a lookup table of functions, `setTimeout(fn, ms)` | CWE-95 · V1.3.2 · A05:2025 |
| JS-03 | `vm.runInNewContext(userCode)`, `vm2` | Do not run untrusted code in-process. Use an isolated worker/container with no credentials. | CWE-94 · V1.3.2 · A05:2025 |
| JS-03 | `require(userPath)`, `import(userPath)` | A static map: `const handlers = { a: aMod, b: bMod }` | CWE-470 · A05:2025 |
| JS-04 | `` exec(`convert ${file} out.png`) ``, `spawn(cmd, { shell: true })` | `execFile("convert", ["--", file, "out.png"])` | CWE-78/88 · V1.2.5 · A05:2025 |
| JS-05 | `el.innerHTML = s`, `outerHTML`, `insertAdjacentHTML`, `document.write` | `el.textContent = s`, or `DOMPurify.sanitize(s)` before `innerHTML` | CWE-79 · V3.2.2 · V1.3.1 · A05:2025 |
| JS-05 | `<div dangerouslySetInnerHTML={{__html: s}}/>`, `v-html="s"`, `[innerHTML]` with `bypassSecurityTrustHtml(s)` | Render as text; if HTML is a requirement, `DOMPurify.sanitize(s)` | CWE-79 · V1.3.1 · A05:2025 |
| JS-05 | `<a href={userUrl}>`, `location.href = userUrl` | `new URL(u)` then require `protocol` to be `https:` or `http:` | CWE-79/601 · V3.7.2 · A01:2025 |
| JS-05 | `$(userHtml)`, `$el.html(s)` | `$el.text(s)`, or build elements with `document.createElement` | CWE-79 · V3.2.2 |
| JS-06 | `_.merge({}, req.body)`, `obj[key1][key2] = v` with user-supplied keys | Schema-validate first, use `Map`/`Object.create(null)`, block `__proto__`/`constructor`/`prototype` | CWE-1321 · V15.3.6 |
| JS-07 | `new RegExp(req.query.q)`, `/(a+)+$/` | Escape: `q.replace(/[.*+?^${}()\|[\]\\]/g, "\\$&")`; RE2; bounded input length | CWE-1333 · V1.2.9 · V1.3.12 |
| JS-08 | `fs.readFile(path.join(dir, req.params.f))`, `res.sendFile(userPath)` | `resolve` plus a containment check, or `res.sendFile(name, { root: dir })` with a validated `name` | CWE-22 · V5.3.2 · A01:2025 |
| JS-09 | `fetch(req.query.url)`, `axios.get(userUrl)` | An allowlisted host, a DNS/IP check, `redirect: "manual"`, `AbortSignal.timeout()` | CWE-918 · V1.3.6 · V15.3.2 · A01:2025 |
| JS-10 | `jwt.decode(t)` for authz, `jwt.verify(t, k)` without `algorithms` | `jwtVerify(t, key, { algorithms: ["ES256"], issuer, audience })` | CWE-347 · V9.1.1 · V9.1.2 · V9.2.3 · A04:2025 |
| JS-11 | `Math.random()` for tokens or IDs | `crypto.randomBytes(32).toString("base64url")`, `crypto.randomUUID()` | CWE-338 · V11.5.1 · A04:2025 |
| JS-11 | `createHash("md5"/"sha1")` for passwords, `createCipher()`, `aes-*-ecb` | argon2id (`argon2`), `crypto.scrypt`; `createCipheriv("aes-256-gcm", key, iv12)` + auth tag | CWE-916/327 · V11.4.2 · V11.3.2 · A04:2025 |
| JS-11 | `a === b` on HMACs or tokens | `crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b))` after a length check | V11.2.4 |
| JS-11 | `new Buffer(n)` | `Buffer.alloc(n)` | uninitialised memory |
| JS-14 | `win.postMessage(data, "*")`; a listener without an origin check | `postMessage(data, "https://app.example")`; `if (!ALLOWED.has(e.origin)) return;` | CWE-346 · V3.5.5 · A07:2025 |
| JS-16 | `res.render(req.query.view)`, `ejs.render(userTemplate)`, `Handlebars.compile(userStr)` | Fixed template names; user data only as template *variables* | CWE-1336 · V1.3.7 · A05:2025 |
| JS-16 | EJS `<%- x %>`, Handlebars `{{{x}}}`, Pug `!{x}` | `<%= x %>`, `{{x}}`, `#{x}` | CWE-79 · V1.2.1 · A05:2025 |
| JS-17 | `node-serialize.unserialize`, `funcster`, `serialize-javascript` output passed to `eval` | `JSON.parse` + schema; js-yaml v4 `load` (the default schema creates no functions) | CWE-502 · V1.5.2 · A08:2025 |
| JS-18 | `libxmljs.parseXml(x, { noent: true })` | `{ noent: false, nonet: true }`, or a parser without DTD support | CWE-611 · V1.5.1 · A02:2025 |
| JS-19 | `res.status(500).send(err.stack)` | Log the error server-side with a correlation ID and return a generic message | CWE-209 · V16.5.1 · A10:2025 |
| JS-20 | `res.redirect(req.query.next)` | Relative paths only, or an allowlist of hosts | CWE-601 · V3.7.2 · A01:2025 |
| JS-21 | `User.create(req.body)`, `Object.assign(user, req.body)` | Pick the allowed fields from a validated DTO | CWE-915 · V15.3.3 · A08:2025 |
| JS-22 | `cors({ origin: true, credentials: true })`, reflecting the `Origin` header | `cors({ origin: ["https://app.example"], credentials: true })` | CWE-942 · V3.4.2 · A02:2025 |

## Framework specifics

**Express**
- Use `app.disable("x-powered-by")` and `app.use(helmet())`. Set `express.json({ limit: "100kb" })`.
- Set `app.set("trust proxy", <hop count or subnet>)` only behind a known proxy (V4.1.3).
- Use `express-rate-limit` on authentication and other expensive routes (V2.4.1).
- `csurf` is deprecated. For cookie sessions, use `SameSite=Lax|Strict`, check `Origin`/`Sec-Fetch-Site` on state-changing requests, or use a maintained token library such as `csrf-csrf` (CWE-352 · V3.5.1).
- Register the error handler last. In production it returns no stack traces.
- Express 5 rejects some ambiguous route syntax and forwards rejected promises to the error handler. Upgrade from Express 4.

**Fastify**
- Declare a JSON `schema` for `body`, `querystring`, `params` and `headers` on every route. Ajv then validates and `removeAdditional` strips unknown fields.
- Set `bodyLimit`, and use `@fastify/helmet`, `@fastify/rate-limit` and `@fastify/cookie` with `secure`/`httpOnly`.

**NestJS**
- Use `app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true }))` with class-validator DTOs.
- Apply a global `AuthGuard` plus role/ownership guards. A route stays protected unless it is explicitly marked public (V8.2.1).
- For CORS, set `app.enableCors({ origin: [...] })` and never `origin: "*"` with credentials.

**React**
- JSX escapes text. The XSS sinks are `dangerouslySetInnerHTML`, `href`/`src`/`formAction` holding `javascript:` URLs, `ref.current.innerHTML`, and props spread from untrusted objects.
- Never store access tokens in `localStorage` (Semgrep `react-jwt-in-localstorage`). Prefer `HttpOnly` cookies.
- Render Markdown with `react-markdown` without `rehype-raw`, or sanitize with `rehype-sanitize`.

**Next.js (App Router)**
- `"use server"` functions are callable by anyone with a crafted POST. In each Server Action and Route Handler, re-check the session, authorize the specific resource (prevent IDOR), and validate arguments with zod (CWE-639 · V8.2.2 · A01:2025).
- Proxy (`proxy.ts`, formerly `middleware.ts`) is for redirects only and never the only authorization layer. CVE-2025-29927 bypassed middleware-only authorization. Put authorization in a server-only Data Access Layer.
- Return minimal DTOs from Server Components and Actions. The return values are serialized to the client (V15.3.1 · V14.2.6).
- Anything prefixed `NEXT_PUBLIC_` is shipped in the client bundle (CWE-540 · A01:2025).
- Restrict `images.remotePatterns` to exact hosts. Keep `serverActions.allowedOrigins` narrow.
- Set CSP with per-request nonces from Proxy, plus security headers in `next.config` `headers()`.
- Keep `react-server-dom-*` and `next` patched. CVE-2025-55182 ("React2Shell") was a pre-authentication RCE in the RSC decoding of Server Function requests.

**Vue**
- Avoid `v-html` (Semgrep `avoid-v-html`). Never compile templates from user input (`new Vue({ template: userStr })` or runtime `compile`). Validate bound `:href` values.

**Angular**
- Angular sanitizes `[innerHTML]`. Bypassing the sanitizer requires `DomSanitizer.bypassSecurityTrust{Html,Script,Style,Url,ResourceUrl}`, so use it only on constants.
- Enable Trusted Types (`trusted-types angular; require-trusted-types-for 'script'`). Do not use `ElementRef.nativeElement.innerHTML`.

**Browser DOM**
- Enforce Trusted Types (`require-trusted-types-for 'script'`) in CSP. Avoid DOM clobbering by never trusting `window.x` or `document.x` globals for config (V3.2.3).
- Add SRI `integrity` to third-party `<script>` tags (V3.6.1). Never use JSONP (V3.5.6).
- Store no secrets or tokens in `localStorage` or `sessionStorage`.

**CSP baseline (V3.4.3 · V3.4.6):**
`default-src 'self'; script-src 'nonce-{rand}' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'`.
Do not use `'unsafe-inline'` or `'unsafe-eval'` in `script-src`.

## What scanners flag (write code that passes)

Do not write any of the code below. Each item names the rule that flags it.

- **Semgrep `p/javascript`, `p/typescript`, `p/react`, `p/nodejsscan`, `p/expressjs`:**
  - Don't call `eval` or `Function` on non-literals: `javascript.browser.security.eval-detected`, `javascript.lang.security.audit.code-string-concat`.
  - Don't call `child_process` with dynamic strings: `javascript.lang.security.detect-child-process`, `javascript.lang.security.audit.spawn-shell-true`, `dangerous-spawn-shell`.
  - Don't write to HTML sinks: `javascript.browser.security.insecure-document-method`, `insecure-innerhtml`, `typescript.react.security.audit.react-dangerouslysetinnerhtml`, `react-href-var`, `react-unsanitized-property`, `javascript.vue.security.audit.xss.templates.avoid-v-html`, `typescript.angular.security.audit.angular-domsanitizer`.
  - Don't interpolate into SQL: `javascript.express.security.injection.tainted-sql-string`, `javascript.lang.security.audit.sqli.node-{postgres,mysql,knex,mssql}-sqli`, `javascript.sequelize.security.audit.sequelize-raw-query`.
  - Don't join paths or fetch URLs taken from requests: `javascript.express.security.audit.express-path-join-resolve-traversal`, `javascript.lang.security.audit.path-traversal.path-join-resolve-traversal`, `express-res-sendfile`, `express-ssrf`, `express-open-redirect`.
  - Don't write prototype-polluting code: `javascript.lang.security.audit.prototype-pollution.prototype-pollution-{assignment,loop}`.
  - Don't build regexes from input: `detect-non-literal-regexp`, `detect-redos`.
  - Don't misuse JWTs: `javascript.jsonwebtoken.security.jwt-none-alg`, `jwt-hardcode`, `audit.jwt-decode-without-verify`, `javascript.jose.security.jwt-none-alg`.
  - Don't use weak cookies or headers: `express-cookie-settings`, `express-session-hardcoded-secret`, `cors-misconfiguration`.
  - Don't post to any origin: `javascript.browser.security.wildcard-postmessage-configuration`, `insufficient-postmessage-origin-validation`.
  - Don't render unsafely in templates: `res-render-injection`, `xss.ejs.explicit-unescape`, `xss.pug.explicit-unescape`, `xss.mustache.explicit-unescape`.
  - Don't let XML parsers expand entities: `express-libxml-noent`, `sax-xxe`.
- **CodeQL (`javascript-typescript`):**
  - Injection: `js/sql-injection`, `js/code-injection`, `js/command-line-injection`, `js/shell-command-constructed-from-input`, `js/unsafe-dynamic-method-access`.
  - XSS: `js/xss`, `js/reflected-xss`, `js/stored-xss`, `js/xss-through-dom`, `js/html-constructed-from-input`.
  - Files and requests: `js/path-injection`, `js/zipslip`, `js/request-forgery`, `js/client-side-request-forgery`.
  - Prototype pollution: `js/prototype-pollution`, `js/prototype-polluting-assignment`, `js/prototype-pollution-utility`, `js/remote-property-injection`.
  - Regex: `js/redos`, `js/polynomial-redos`, `js/regex-injection`.
  - Parsers and templates: `js/unsafe-deserialization`, `js/xxe`, `js/template-object-injection`.
  - Redirects: `js/server-side-unvalidated-url-redirection`, `js/client-side-unvalidated-url-redirection`.
  - Crypto and tokens: `js/insecure-randomness`, `js/weak-cryptographic-algorithm`, `js/insufficient-password-hash`, `js/jwt-missing-verification`.
  - Sessions, CSRF and CORS: `js/missing-token-validation`, `js/cors-misconfiguration-for-credentials`, `js/clear-text-cookie`, `js/session-fixation`.
  - Browser and origin checks: `js/missing-origin-check`, `js/functionality-from-untrusted-source`.
  - Leaks and limits: `js/clear-text-logging`, `js/stack-trace-exposure`, `js/missing-rate-limiting`, `js/resource-exhaustion`.
  - TLS, logging and type checks: `js/disabling-certificate-validation`, `js/log-injection`, `js/type-confusion-through-parameter-tampering`.
- **eslint-plugin-security** (enable `recommended`):
  - Code and dynamic paths: `detect-eval-with-expression`, `detect-non-literal-require`, `detect-non-literal-fs-filename`.
  - Regex: `detect-non-literal-regexp`, `detect-unsafe-regex`.
  - Processes and objects: `detect-child-process`, `detect-object-injection`.
  - Crypto and timing: `detect-possible-timing-attacks`, `detect-pseudoRandomBytes`.
  - Buffers: `detect-new-buffer`, `detect-buffer-noassert`.
  - Express and templates: `detect-no-csrf-before-method-override`, `detect-disable-mustache-escape`.
  - Hidden characters: `detect-bidi-characters`.
- **Other ESLint plugins:** `eslint-plugin-no-unsanitized` (`no-unsanitized/method`, `no-unsanitized/property`) and `react/no-danger`.
- `detect-object-injection` is noisy. Keep `obj[userKey]` reads off plain objects by using a `Map` or an allowlisted key union type, rather than suppressing the rule.

## Dependency & config hygiene

- Commit `package-lock.json` (or the pnpm/yarn lockfile). In CI, use `npm ci`, never `npm install` (CWE-1104 · V15.2.4 · A03:2025).
- Put `ignore-scripts=true` in `.npmrc`. Allowlist packages that need install scripts with `@lavamoat/allow-scripts`. Treat git and URL dependencies as code that will run.
- In CI, run `npm audit --omit=dev --audit-level=high` and `npm audit signatures`, generate an SBOM, and use Dependabot or Renovate. Prefer packages published with provenance (V15.1.2 · V15.2.1).
- Pin exact versions for build tooling. Consider a release-age cooldown before taking brand-new versions, such as pnpm `minimumReleaseAge`.
- Scope private packages (`@org/*`) and map the scope to the private registry in `.npmrc` to prevent dependency confusion.
- Never commit `.env*`. Load secrets from the environment or a vault. Don't log `process.env`. Run with `NODE_ENV=production`.
- In `tsconfig`, set `"strict": true` and `noUncheckedIndexedAccess`. Treat `any` from `JSON.parse` as `unknown` until it is validated.
- Run Node as non-root. Consider `--disallow-code-generation-from-strings` and `--disable-proto=throw` for services.

## Secure snippets

Validated Express handler with parameterized SQL and ownership check (JS-01, JS-02):
```ts
import { z } from "zod";
const Params = z.object({ id: z.string().uuid() });
app.get("/api/orders/:id", requireAuth, async (req, res) => {
  const p = Params.safeParse(req.params);
  if (!p.success) return res.status(400).json({ error: "invalid id" });
  const { rows } = await pool.query(
    "SELECT id, total, status FROM orders WHERE id = $1 AND owner_id = $2",
    [p.data.id, req.user.id]);
  if (rows.length === 0) return res.status(404).end();
  res.json(rows[0]);
});
```

Next.js Server Action with authentication, authorization and validation (JS-13):
```ts
"use server";
import "server-only";
import { z } from "zod";
const Input = z.object({ postId: z.string().uuid(), title: z.string().min(1).max(200) });
export async function renamePost(raw: unknown) {
  const session = await auth();                      // re-check; page auth doesn't apply
  if (!session) throw new Error("unauthenticated");
  const { postId, title } = Input.parse(raw);
  const post = await db.post.findUnique({ where: { id: postId }, select: { authorId: true } });
  if (!post || post.authorId !== session.user.id) throw new Error("forbidden");
  await db.post.update({ where: { id: postId }, data: { title } });
  return { ok: true };                               // minimal return value
}
```

Safe process execution and path containment (JS-04, JS-08):
```ts
import { execFile } from "node:child_process";
import path from "node:path";
const BASE = path.resolve("/srv/uploads");
function safePath(name: string): string {
  const p = path.resolve(BASE, name);
  if (p !== BASE && !p.startsWith(BASE + path.sep)) throw new Error("bad path");
  return p;
}
execFile("pdftotext", ["--", safePath(name), "-"], { timeout: 10_000 }, cb);
```

SSRF-resistant fetch (JS-09). This handles redirects only by refusing them. Pin the resolved IP with a custom `undici` Agent `connect.lookup` to close the DNS-rebinding gap:
```ts
import { lookup } from "node:dns/promises";
import ipaddr from "ipaddr.js";
const ALLOWED_HOSTS = new Set(["api.partner.example"]);
export async function fetchPartner(raw: string) {
  const u = new URL(raw);
  if (u.protocol !== "https:" || !ALLOWED_HOSTS.has(u.hostname)) throw new Error("blocked");
  for (const { address } of await lookup(u.hostname, { all: true }))
    if (ipaddr.parse(address).range() !== "unicast") throw new Error("blocked");
  return fetch(u, { redirect: "manual", signal: AbortSignal.timeout(5000) });
}
```

JWT verification, prototype-safe merge and postMessage (JS-10, JS-06, JS-14):
```ts
import { jwtVerify, createRemoteJWKSet } from "jose";
const JWKS = createRemoteJWKSet(new URL("https://idp.example/.well-known/jwks.json"));
const { payload } = await jwtVerify(token, JWKS,
  { algorithms: ["RS256"], issuer: "https://idp.example", audience: "my-api" });

const BAD = new Set(["__proto__", "constructor", "prototype"]);
function safeAssign(target: Record<string, unknown>, src: Record<string, unknown>) {
  for (const [k, v] of Object.entries(src)) if (!BAD.has(k)) target[k] = v;
}

window.addEventListener("message", (e) => {
  if (e.origin !== "https://app.example") return;
  const msg = MsgSchema.safeParse(e.data); if (!msg.success) return;
  handle(msg.data);
});
```

## References

- [../vendor/owasp-cheatsheets/cheatsheets/Nodejs_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Nodejs_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/JavaScript_and_TypeScript_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/JavaScript_and_TypeScript_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Nextjs_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Nextjs_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/React_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/React_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/NPM_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/NPM_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Content_Security_Policy_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Content_Security_Policy_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/JSON_Web_Token_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/JSON_Web_Token_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/](../vendor/owasp-asvs-5.0/5.0/en/) (V1, V3, V5, V9, V15)
- [../vendor/owasp-top10/2025/docs/en/](../vendor/owasp-top10/2025/docs/en/)
- https://semgrep.dev/r?lang=javascript · https://codeql.github.com/codeql-query-help/javascript/ · https://github.com/eslint-community/eslint-plugin-security
- https://nextjs.org/docs/app/guides/data-security · https://cheatsheetseries.owasp.org/
