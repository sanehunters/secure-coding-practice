# Output encoding, XSS and browser security

Scope: rendering untrusted data safely in HTML, JS, CSS and URLs, and the browser-side controls: CSP, Trusted Types, security headers, CORS, framing, `postMessage`, redirects, SRI. CSRF and cookies: [sessions-tokens.md](sessions-tokens.md).

## TL;DR rules
- **WEB-01** Use a framework with **auto-escaping templates** (React/JSX, Angular, Vue templates, Jinja2 autoescape, Razor, Thymeleaf, Go `html/template`). Never build HTML by string concatenation.
- **WEB-02** Encode for the **exact output context** (HTML body, attribute, JS string, URL component, CSS). Escaping for one context does not protect another.
- **WEB-03** Treat escape hatches as dangerous sinks: `dangerouslySetInnerHTML`, `v-html`, `[innerHTML]`/`bypassSecurityTrust*`, `|safe`, `{% autoescape false %}`, `Html.Raw`, `th:utext`, `template.HTML`. Feed them only sanitizer output.
- **WEB-04** Sanitize user HTML with **DOMPurify** (browser/Node), the OWASP Java HTML Sanitizer, `nh3`/`ammonia` (Python/Rust) or HtmlSanitizer (.NET) using a strict allow-list, after any Markdown rendering.
- **WEB-05** DOM: use `textContent`, `setAttribute` on safe attributes, and `createElement`. Avoid `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, and string `setTimeout`/`setInterval`.
- **WEB-06** Allow only `http:`/`https:` (and `mailto:` if needed) in user-supplied URLs used in `href`/`src`. Block `javascript:`, `data:` and `vbscript:` after parsing with `new URL()`.
- **WEB-07** Deploy a **strict CSP**: `script-src 'nonce-{random}' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`, with violation reporting.
- **WEB-08** Enforce **Trusted Types** (`require-trusted-types-for 'script'`) in apps with significant client-side JS.
- **WEB-09** Send the baseline security headers on every response (table below).
- **WEB-10** CORS: allow-list exact origins; never reflect `Origin` with `Access-Control-Allow-Credentials: true`; never allow `null`.
- **WEB-11** Anti-clickjacking: `frame-ancestors 'none'` (or a list) plus `X-Frame-Options: DENY` for legacy browsers.
- **WEB-12** `postMessage`: check `event.origin` against an exact allow-list and validate `event.data`. Always send with an explicit `targetOrigin`.
- **WEB-13** Redirects: accept only relative paths or allow-listed destinations. Never redirect to a raw `?next=` URL.
- **WEB-14** Load third-party scripts and styles with **SRI** (`integrity` + `crossorigin`), or self-host them.
- **WEB-15** Serve every response with the correct `Content-Type` and charset, plus `X-Content-Type-Options: nosniff`. JSON is never served as `text/html`.

## Contextual encoding (WEB-02)
| Context | Don't (insecure) | Do (secure) | Why / mapping |
|---|---|---|---|
| HTML body | `"<p>" + name + "</p>"` | Auto-escaped template `<p>{{ name }}</p>` (escape `& < > " '`) | CWE-79 · ASVS 5.0 V1.2.1 · A05:2025 |
| HTML attribute | `<div title=` + v + `>` (unquoted) | Always quote attributes; attribute-encode; never put data in event handlers (`onclick`), `style` or `srcdoc` | CWE-83 |
| JavaScript | `<script>var u = "{{ user }}";</script>` | `<script id="d" type="application/json">{{ data | tojson }}</script>`, then `JSON.parse(d.textContent)`; or `data-*` attributes | CWE-79 · ASVS 5.0 V1.2.3 |
| URL component | `"/search?q=" + q` | `encodeURIComponent(q)` / `URLSearchParams` / `urllib.parse.quote` | CWE-79 · ASVS 5.0 V1.2.2 |
| URL (whole, in `href`) | `<a href="{{ userUrl }}">` | Parse, allow-list the scheme (WEB-06), then attribute-encode | CWE-79 |
| CSS | `style="color: {{ c }}"` | Allow-list values (`^#[0-9a-f]{6}$`) or CSS classes | CWE-79 |
| JSON response | `text/html` JSON with user strings; JSONP | `application/json`, `nosniff`; no JSONP | CWE-79 · ASVS 5.0 V3.5.6 |
| SVG / Markdown | Serve user SVG inline; render raw HTML in Markdown | Sanitize SVG (or rasterise it); Markdown with HTML disabled, then sanitize | ASVS 5.0 V1.3.4, V1.3.1 |

## Framework escape hatches (WEB-03)
| Framework | Dangerous | Safe alternative |
|---|---|---|
| React | `dangerouslySetInnerHTML`, `href={userUrl}` (`javascript:`), `ref.current.innerHTML` | JSX text; `DOMPurify.sanitize()` if HTML is required; URL scheme check |
| Angular | `bypassSecurityTrustHtml/Url/ResourceUrl`, `[innerHTML]` with bypass | Built-in sanitizer; do not bypass |
| Vue | `v-html`, `:href` with user URL, compiling user templates | `{{ }}` interpolation; sanitize first |
| Jinja2 / Django | `|safe`, `mark_safe`, `Markup(user)`, `autoescape=False` | Default autoescape; `select_autoescape()` |
| Razor / Blazor | `@Html.Raw`, `MarkupString` | `@value` |
| Go | `template.HTML(user)`, `text/template` for HTML | `html/template` |
| Thymeleaf / JSP | `th:utext`, `<%= %>`, `${}` without `<c:out>` | `th:text`, `<c:out>`, `fn:escapeXml` |
| Rails / ERB | `raw`, `html_safe`, `<%==` | `<%= %>`, `sanitize` |

## DOM XSS (WEB-05)
| Sinks to avoid with untrusted data | Safe replacement |
|---|---|
| `el.innerHTML = x`, `outerHTML`, `insertAdjacentHTML`, `document.write(ln)` | `el.textContent = x`; `el.append(document.createTextNode(x))` |
| `eval`, `new Function`, `setTimeout("...")`, `setInterval("...")` | Function references |
| `location = x`, `location.href = x`, `window.open(x)`, `a.href = x`, `iframe.src = x` | Validate the URL scheme and origin first |
| jQuery `$(x)`, `.html(x)`, `.append(htmlString)` | `.text(x)`; `$("<div>").text(x)` |
| `script.src = x`, `import(x)` | Constant URLs or an allow-list |

Sources to treat as untrusted: `location.*` (hash, search), `document.referrer`, `window.name`, `postMessage` data, `localStorage`, API responses, and DOM-clobberable globals (`window.someId`). Use `const`/`let` and do not read config from named DOM elements (ASVS 5.0 V3.2.3). Mapping: CWE-79 · ASVS 5.0 V3.2.2.

```js
// Trusted Types: one audited policy that sanitizes HTML
const policy = trustedTypes.createPolicy("app-html", {
  createHTML: (s) => DOMPurify.sanitize(s, { USE_PROFILES: { html: true } }),
});
el.innerHTML = policy.createHTML(userHtml);   // raw strings are now rejected by the browser
// Header: Content-Security-Policy: require-trusted-types-for 'script'; trusted-types app-html dompurify
```

## Content Security Policy (WEB-07)
```
Content-Security-Policy:
  script-src 'nonce-R4nd0mPerResp0nse' 'strict-dynamic' https: 'unsafe-inline';
  object-src 'none'; base-uri 'none'; frame-ancestors 'none';
  form-action 'self'; require-trusted-types-for 'script';
  report-to csp-endpoint
```
- The nonce is ≥ 128 bits from a CSPRNG and **unique per response**. Never cache HTML that contains a nonce across users.
- `'strict-dynamic'` makes browsers ignore host allow-lists and `'unsafe-inline'`; those remain only as fallbacks for old browsers.
- Do not use `'unsafe-eval'`, wildcard `script-src *`, or allow-lists of large CDNs (JSONP and script gadgets bypass them). Use hashes (`'sha256-…'`) for static inline scripts.
- Roll out with `Content-Security-Policy-Report-Only` first, then enforce. CWE-1021 (framing), CWE-79 · ASVS 5.0 V3.4.3, V3.4.6, V3.4.7.

## Security headers baseline (WEB-09)
| Header | Value | Mapping |
|---|---|---|
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains; preload` (once all subdomains use HTTPS) | CWE-319 · ASVS 5.0 V3.4.1, V3.7.4 |
| `Content-Security-Policy` | See above | ASVS 5.0 V3.4.3 |
| `X-Content-Type-Options` | `nosniff` | CWE-693 · ASVS 5.0 V3.4.4 |
| `Referrer-Policy` | `strict-origin-when-cross-origin` (or `no-referrer`) | CWE-200 · ASVS 5.0 V3.4.5 |
| `Cross-Origin-Opener-Policy` | `same-origin` (or `same-origin-allow-popups`) | ASVS 5.0 V3.4.8 |
| `Cross-Origin-Resource-Policy` | `same-origin` for private resources | ASVS 5.0 V3.5.8 |
| `X-Frame-Options` | `DENY` (legacy companion to `frame-ancestors`) | CWE-1021 |
| `Permissions-Policy` | Disable unused features: `camera=(), microphone=(), geolocation=()` | — |
| `Cache-Control` | `no-store` on authenticated or sensitive responses | CWE-525 · ASVS 5.0 V14.3.2 |
| Remove | `Server` version, `X-Powered-By`, `X-AspNet-Version` | ASVS 5.0 V13.4.6 |
| Do not use | `X-XSS-Protection` (set `0` if you must set it) | Legacy auditor caused leaks |

## CORS (WEB-10)
| Don't | Do | Why / mapping |
|---|---|---|
| `Access-Control-Allow-Origin: <reflected Origin>` + `Allow-Credentials: true` | Compare `Origin` with an exact allow-list set, echo only on a match, and add `Vary: Origin` | CWE-942, CWE-346 · ASVS 5.0 V3.4.2 · A02:2025 |
| Regex like `/example\.com/` (matches `example.com.evil.net`) | Exact string match of scheme+host+port | CWE-942 |
| Allow `Origin: null` | Never allow `null` (sandboxed iframes, `file:`) | CWE-942 |
| CORS used as access control | CORS only relaxes browser reads; the server still authenticates and authorizes | CWE-284 |
| `Access-Control-Allow-Origin: *` on authenticated APIs | `*` only for truly public, cookie-less resources | CWE-942 |

## Framing, opener, postMessage, redirects
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| WEB-11 | No framing policy on sensitive pages | `frame-ancestors 'none'` or `'self'` + `X-Frame-Options: DENY`; SameSite cookies | CWE-1021 · ASVS 5.0 V3.4.6 |
| WEB-12 | `window.addEventListener("message", e => eval(e.data))`; `e.origin.includes("example.com")` | `if (!ALLOWED.has(e.origin)) return;` then schema-validate `e.data`; `postMessage(msg, "https://exact.origin")` | CWE-346 · ASVS 5.0 V3.5.5 |
| WEB-16 | `<a target="_blank" href=user>` with an old-browser opener | `rel="noopener noreferrer"`; COOP `same-origin` | CWE-1022 |
| WEB-13 | `res.redirect(req.query.next)` | Accept only paths that start with a single `/` and not `//` or `/\`, or map an ID to an allow-listed URL; show an interstitial for external URLs | CWE-601 · ASVS 5.0 V3.7.2, V3.7.3 · A01:2025 |

```js
function safeNext(next) {
  try {
    const u = new URL(next, "https://app.example.com");
    return u.origin === "https://app.example.com" ? u.pathname + u.search : "/";
  } catch { return "/"; }
}
```

## Third-party code and SRI (WEB-14)
| Don't | Do | Why / mapping |
|---|---|---|
| `<script src="https://cdn.x.com/lib@latest.js">` | Pinned version + `integrity="sha384-…" crossorigin="anonymous"`, or self-host | CWE-829, CWE-353 · ASVS 5.0 V3.6.1 · A08:2025 |
| Inject tag managers with full DOM access on payment and login pages | Isolate third parties in a sandboxed iframe on another origin; minimise them on sensitive pages | CWE-830 |
| Old, unsupported client libraries or plugins (Flash, old jQuery) | Keep client libs patched and monitored | ASVS 5.0 V3.7.1 |

## Other browser rules
- **WEB-17** Host separate apps and user content on **different origins** (for example `usercontent.example-cdn.net`) so that user HTML cannot reach app cookies. ASVS 5.0 V3.5.4.
- **WEB-18** Download untrusted files with `Content-Disposition: attachment` and a safe filename (→ FILE rules). ASVS 5.0 V3.2.1.
- **WEB-19** Keep authorized data out of JavaScript files (XSSI). Serve authenticated data only from JSON endpoints. ASVS 5.0 V3.5.7.
- **WEB-20** Clear sensitive client state on logout (`Clear-Site-Data`) and keep secrets out of `localStorage`. ASVS 5.0 V14.3.1, V14.3.3.

## References
- [../vendor/owasp-cheatsheets/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.md), [DOM_Clobbering_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/DOM_Clobbering_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Content_Security_Policy_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Content_Security_Policy_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/HTTP_Headers_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/HTTP_Headers_Cheat_Sheet.md), [HTTP_Strict_Transport_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/CORS_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/CORS_Security_Cheat_Sheet.md), [Clickjacking_Defense_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Clickjacking_Defense_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/HTML5_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/HTML5_Security_Cheat_Sheet.md), [Unvalidated_Redirects_and_Forwards_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Third_Party_Javascript_Management_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Third_Party_Javascript_Management_Cheat_Sheet.md), [XS_Leaks_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/XS_Leaks_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x12-V3-Web-Frontend-Security.md](../vendor/owasp-asvs-5.0/5.0/en/0x12-V3-Web-Frontend-Security.md), [0x10-V1-Encoding-and-Sanitization.md](../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- [../vendor/owasp-top10/2025/docs/en/A05_2025-Injection.md](../vendor/owasp-top10/2025/docs/en/A05_2025-Injection.md)
- CSP Level 3: https://www.w3.org/TR/CSP3/ · Trusted Types: https://www.w3.org/TR/trusted-types/ · web.dev strict CSP: https://web.dev/articles/strict-csp
