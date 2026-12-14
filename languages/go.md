# Go secure coding

Scope: Go 1.22+ services and CLIs (`net/http`, `database/sql`, templates, `os/exec`, files, crypto/TLS), with gosec rule IDs.
Mappings use `CWE · ASVS 5.0 requirement · OWASP Top 10:2025`.

## TL;DR rules

- **GO-01** Never use bare `http.ListenAndServe`. Build an `http.Server` with `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout` and `MaxHeaderBytes`, and wrap bodies in `http.MaxBytesReader` (G112, G114, G120).
- **GO-02** SQL: use placeholders (`$1`/`?`) with `db.QueryContext(ctx, q, args...)`. Never build a query with `fmt.Sprintf` or `+` (G201, G202). Allowlist identifiers such as sort columns.
- **GO-03** Render HTML with `html/template` only, never `text/template`, for anything a browser sees. Never convert user data to `template.HTML`, `template.JS` or `template.URL` (G203).
- **GO-04** Run processes with `exec.CommandContext(ctx, "/abs/bin", args...)`. Never use `sh -c` with input, and put `--` before user arguments (G204).
- **GO-05** Open user-named files through `os.Root`/`os.OpenInRoot` (Go 1.24+), or check `filepath.IsLocal` after `filepath.Clean`. `filepath.Clean` alone is not a traversal defence (G304, G305).
- **GO-06** Use `crypto/rand` for tokens, keys and nonces (`rand.Text()` in Go 1.24+). `math/rand` is for simulations only (G404).
- **GO-07** TLS: never set `InsecureSkipVerify: true`. Set `MinVersion: tls.VersionTLS12` or higher and leave cipher suites at the Go defaults (G402).
- **GO-08** Use only modern crypto: AES-GCM or ChaCha20-Poly1305 with random nonces, SHA-256+, RSA ≥ 2048 or Ed25519/ECDSA, and argon2id/bcrypt/scrypt for passwords. Never use MD5, SHA-1, DES or RC4 for security (G401, G405, G501–G507).
- **GO-09** Outbound HTTP: use a dedicated `http.Client` with `Timeout`. For user-influenced URLs, allowlist hosts, block private IPs in `net.Dialer.Control`, and restrict redirects (G107, G704).
- **GO-10** Check every `error`. Don't ignore `Close()` on writers, and fail closed on authentication, crypto and parse errors (G104).
- **GO-11** Decompress with limits (`io.LimitReader` / `io.CopyN`). Validate archive entry names, and convert integers with range checks (G110, G115).
- **GO-12** Write files with `0o600` and dirs with `0o750` or tighter. Create temp files with `os.CreateTemp` (G301, G302, G306, G303).
- **GO-13** Never import `net/http/pprof` into a public mux. Don't bind admin listeners to `0.0.0.0`, and don't hardcode credentials (G108, G102, G101).
- **GO-14** JWT: parse with `golang-jwt/jwt/v5` and pass `jwt.WithValidMethods([]string{"EdDSA"})`, `WithIssuer` and `WithAudience`. Never use `ParseUnverified` for authorization. For SSH, never use `InsecureIgnoreHostKey` (G106).
- **GO-15** Run `govulncheck ./...`, `gosec ./...` and `go vet`, and build with `-trimpath` and `-mod=readonly`. Keep the toolchain on a supported release, because many CVEs are in the stdlib.

## Dangerous APIs → safe alternatives

| ID | Don't (insecure) | Do (secure) | Why / mapping |
|---|---|---|---|
| GO-01 | `http.ListenAndServe(":8080", mux)` | `&http.Server{ReadHeaderTimeout: 5*time.Second, ...}` | CWE-400 · V15.2.2 · gosec G112/G114 |
| GO-01 | `io.ReadAll(r.Body)`; `r.ParseMultipartForm(1<<40)` | `r.Body = http.MaxBytesReader(w, r.Body, 1<<20)`; a bounded multipart size | CWE-400 · V5.2.1 · G120 |
| GO-02 | `db.Query(fmt.Sprintf("... id=%s", id))`, `"... '" + n + "'"` | `db.QueryContext(ctx, "... WHERE id = $1", id)` | CWE-89 · V1.2.4 · A05:2025 · G201/G202/G701 |
| GO-02 | `gorm.Where(fmt.Sprintf(...))`, `Order(userInput)`, `Raw(str)` | `Where("name = ?", n)`; `Order(clause.OrderByColumn{Column: clause.Column{Name: allow[k]}})` | CWE-89 · V1.2.4 |
| GO-03 | `text/template` for HTML; `fmt.Fprintf(w, "<p>%s", s)` | `html/template`; `json.NewEncoder(w)` for APIs | CWE-79 · V1.2.1 · A05:2025 · G705 |
| GO-03 | `template.HTML(userStr)`, `template.JS(...)`, `template.URL(...)` | Pass the plain `string`, which `html/template` escapes by context; bluemonday for rich text | CWE-79 · V1.3.1 · G203 |
| GO-03 | `template.New("").Parse(userInput)` | Templates are compile-time assets (`embed.FS` + `ParseFS`) | CWE-1336 · V1.3.7 · G708 |
| GO-04 | `exec.Command("sh", "-c", "convert "+f)` | `exec.CommandContext(ctx, "/usr/bin/convert", "--", f, out)` | CWE-78/88 · V1.2.5 · A05:2025 · G204/G702 |
| GO-05 | `os.Open(filepath.Join(base, r.URL.Query().Get("f")))` | `root, _ := os.OpenRoot(base); root.Open(name)`, or `os.OpenInRoot(base, name)` | CWE-22 · V5.3.2 · A01:2025 · G304/G703 |
| GO-05 | `http.FileServer(http.Dir("/"))`; serving `.` | `http.FileServerFS(os.DirFS("static"))` on a dedicated asset dir | CWE-22/548 · V13.4.3 · G111 |
| GO-05 | `filepath.Join(dest, zipEntry.Name)` then write | Reject unless `filepath.IsLocal(entry.Name)`; write via `os.Root`; skip symlinks | CWE-22 · V5.3.3 · V5.2.5 · G305 |
| GO-06 | `math/rand`, `math/rand/v2` for tokens or IDs | `crypto/rand.Text()`, `rand.Read(b)` | CWE-338 · V11.5.1 · A04:2025 · G404 |
| GO-07 | `tls.Config{InsecureSkipVerify: true}`, `MinVersion: tls.VersionTLS10` | Default verification; `MinVersion: tls.VersionTLS12` (or 1.3); a custom `RootCAs` pool for private CAs | CWE-295 · V12.3.2 · V12.1.1 · A07:2025 · G402 |
| GO-08 | `md5.Sum`, `sha1.Sum`, `des.NewCipher`, `rc4` | `sha256.Sum256`; `cipher.NewGCM(aes)` | CWE-327/328 · V11.4.1 · V11.3.2 · A04:2025 · G401/G405/G501-G507 |
| GO-08 | A fixed or zero nonce/IV with GCM | `nonce := make([]byte, gcm.NonceSize()); rand.Read(nonce)` | CWE-329 · V11.3.4 · G407 |
| GO-08 | `rsa.GenerateKey(rand.Reader, 1024)` | 3072-bit RSA or `ed25519.GenerateKey` | CWE-326 · V11.2.3 · G403 |
| GO-08 | `sha256(password)` | `argon2.IDKey` (x/crypto) with a per-user salt, or `bcrypt.GenerateFromPassword` | CWE-916 · V11.4.2 · A04:2025 |
| GO-08 | `subtle` not used: `token == expected` | `subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1`, `hmac.Equal` | V11.2.4 |
| GO-09 | `http.Get(userURL)`; `http.DefaultClient` (no timeout) | A custom client with `Timeout`, a dialer `Control` IP filter, a host allowlist and `CheckRedirect` | CWE-918 · V1.3.6 · V15.3.2 · A01:2025 · G107/G704 |
| GO-09 | `http.Redirect(w, r, r.FormValue("next"), 302)` | Only relative paths beginning with a single `/`, or an allowlisted host | CWE-601 · V3.7.2 · A01:2025 · G710 |
| GO-10 | `_ = f.Close()` on a written file; `x, _ := strconv.Atoi(s)` | Check errors; `defer` plus a named-return close check for writers | CWE-252/703 · V16.5.3 · A10:2025 · G104 |
| GO-11 | `io.Copy(dst, gzip.NewReader(r))` | `io.CopyN(dst, zr, maxBytes)`, then check for overflow | CWE-409 · V5.2.3 · G110 |
| GO-11 | `int32(strconv.Atoi(s))`, `uint16(n)` on input | `strconv.ParseInt(s, 10, 32)`; check ranges before conversion | CWE-190 · V1.4.2 · G109/G115 |
| GO-12 | `os.WriteFile(p, b, 0o644)` for secrets; `os.MkdirAll(d, 0o777)` | `0o600` / `0o750`; `os.CreateTemp("", "app-*")` | CWE-732/377 · A01:2025 · G301/G302/G306/G303 |
| GO-13 | `import _ "net/http/pprof"` on the public mux | pprof on a separate `127.0.0.1` listener behind authentication | CWE-489/215 · V13.4.5 · G108 |
| GO-13 | `const apiKey = "sk_live_..."` | `os.Getenv` or a secrets manager | CWE-798 · V13.3.1 · A07:2025 · G101 |
| GO-14 | `jwt.Parse(t, keyFunc)` without method check; `ParseUnverified` | `jwt.Parse(t, kf, jwt.WithValidMethods(...), jwt.WithAudience(a), jwt.WithIssuer(i))` | CWE-347 · V9.1.2 · V9.2.3 · A04:2025 |
| GO-14 | `ssh.InsecureIgnoreHostKey()` | `knownhosts.New(path)` | CWE-322 · V12.3.2 · A04:2025 · G106 |
| GO-16 | `unsafe.Pointer` casts, `reflect` method calls by user-supplied name | Typed code; a static map for dispatch | CWE-470 · G103 |
| GO-17 | `log.Printf("user=%s", r.FormValue("u"))` (CR/LF injection), logging tokens | `slog` with structured attrs (JSON handler escapes); redact secrets | CWE-117/532 · V16.4.1 · V16.2.5 · A09:2025 · G706 |
| GO-18 | `encoding/gob` or `xml` decoding into `interface{}` from untrusted peers | Decode into concrete structs with size limits; `json.Decoder.DisallowUnknownFields()` | CWE-502 · V1.5.2 · A08:2025 · G709 |

## Framework specifics

**net/http**
- Go 1.22+ `ServeMux` patterns (`"GET /items/{id}"`) give method routing. Read path values with `r.PathValue("id")` and validate them.
- Wrap handlers in authentication middleware that runs before the handler, and do object-level authorization inside the handler (CWE-639 · V8.2.2).
- CSRF: Go 1.25 adds `http.CrossOriginProtection`, a `Sec-Fetch-Site`/`Origin` check. Wrap the mux with it, or use `gorilla/csrf` or `filippo.io/csrf`. Don't add broad bypass patterns (G121).
- Cookies: `&http.Cookie{Name: "__Host-sid", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, Path: "/"}` (G124 · V3.3.1 · V3.3.4).
- Headers: set `Content-Security-Policy`, `X-Content-Type-Options: nosniff` and `Strict-Transport-Security` in middleware. Set `Content-Type` explicitly (V4.1.1).
- Errors: `http.Error(w, "internal error", 500)` with details only in logs. Install `recover` middleware that logs and returns 500 (V16.5.4).

**Gin / Echo / Fiber / chi**
- Bind into structs with `binding:"required,max=..."` or `validate:` tags plus `go-playground/validator`.
- Never bind into DB models that have privileged fields (CWE-915 · V15.3.3).
- Gin: call `gin.SetMode(gin.ReleaseMode)` and `r.SetTrustedProxies([]string{...})`. Without that, `c.ClientIP()` trusts `X-Forwarded-For` from anyone (V15.3.4).
- `c.File(userPath)` and `c.FileAttachment` are traversal sinks; route them through `os.Root`.
- CORS (`rs/cors`, `gin-contrib/cors`): list `AllowedOrigins` explicitly. Never set `AllowOriginFunc` to return `true` together with `AllowCredentials`.

**database/sql, pgx, sqlx, GORM**
- Use contexts with deadlines (`QueryContext`) and a bounded pool (`SetMaxOpenConns`, `SetConnMaxLifetime`).
- Use `pgx` named args `@name` or positional `$n`. `sqlx.In` + `Rebind` handles `IN (...)` lists safely.
- Never pass user strings to GORM's `Raw`, `Exec`, `Where(string)` or `Order(string)`.

**html/template**
- Context-aware escaping is defeated by the typed-string wrappers (`template.HTML`/`JS`/`CSS`/`URL`/`HTMLAttr`) and by building templates at runtime from data. Use `template.Must(template.ParseFS(fs, "tmpl/*.html"))` at init.

**Files (Go 1.24+ `os.Root`)**
- `os.OpenRoot(dir)` returns a handle whose `Open`, `Create`, `OpenFile`, `Mkdir`, `Remove` and `Stat` refuse `..` and symlinks that escape.
- It does not stop bind-mount traversal. Keep the toolchain patched (os.Root symlink CVEs were fixed in 1.25.x/1.26.x).
- On Go < 1.24, use `filepath.IsLocal(name)` (1.20+) after rejecting absolute paths, and resolve symlinks with `filepath.EvalSymlinks`.
- `filepath.Clean("/" + name)` is acceptable only for URL-path-style joining; `os.Root` is better.

**WebSockets** (`coder/websocket`, `gorilla/websocket`)
- Check `Origin` against an allowlist in `CheckOrigin`, and never `return true` (CWE-1385 · V4.4.2). Set read limits (`conn.SetReadLimit`).

## What scanners flag (write code that passes)

- **gosec** (`gosec -exclude-generated ./...`). Don't write code that triggers any of the following:
  - G101 hardcoded credentials, G102 bind to all interfaces, G103 `unsafe`, G104 unchecked errors.
  - G106 `ssh.InsecureIgnoreHostKey`, G107 URL from a variable in an HTTP request, G108 pprof exposed.
  - G109/G115 integer overflow conversions, G110 decompression bomb, G111 `http.Dir("/")`.
  - G112 missing `ReadHeaderTimeout`, G114 `ListenAndServe` without timeouts.
  - G117 secrets in marshaled structs (`json:"-"` for secret fields), G119 redirect policy leaking headers, G120 unbounded `ParseMultipartForm`.
  - G121 CrossOriginProtection bypass, G122 Walk TOCTOU, G123 TLS resumption bypassing `VerifyPeerCertificate`, G124 insecure cookie, G125 `url.JoinPath` with unescaped input.
  - Injection: G201/G202 SQL via format or concat, G203 unescaped template data, G204 command execution with variables.
  - Files: G301/G302/G306/G307 permissive perms, G303 predictable temp files, G304 tainted file path, G305 zip traversal.
  - Crypto: G401 MD5/SHA1, G402 bad TLS, G403 RSA < 2048, G404 `math/rand`, G405 DES/RC4, G406 MD4/RIPEMD160, G407 hardcoded IV/nonce, G408 `PublicKeyCallback` misuse.
  - Blocklisted imports: G501–G507 (`crypto/md5`, `crypto/des`, `crypto/rc4`, `net/http/cgi`, `crypto/sha1`, `x/crypto/md4`, `x/crypto/ripemd160`).
  - G601 range aliasing (Go ≤ 1.21), G602 slice out of range.
  - Taint rules: G701 SQLi, G702 command injection, G703 path traversal, G704 SSRF, G705 XSS, G706 log injection, G707 SMTP injection, G708 SSTI via `text/template`, G709 unsafe deserialization, G710 open redirect.
- **Semgrep `p/golang`, `p/gosec`:**
  - SQL: `go.lang.security.audit.database.string-formatted-query`, `go.lang.security.injection.tainted-sql-string`, `go.lang.security.audit.sqli.*`, `go.gorm.security.audit.gorm-dangerous-methods-usage`.
  - Commands: `go.lang.security.audit.dangerous-exec-command`, `dangerous-exec-cmd`, `dangerous-syscall-exec`.
  - XSS and templates: `go.lang.security.audit.xss.import-text-template`, `no-fprintf-to-responsewriter`, `no-direct-write-to-responsewriter`, `template-html-does-not-escape`, `go.template.security.insecure-types`, `go.template.security.ssti`.
  - Crypto and TLS: `go.lang.security.audit.crypto.math_random`, `missing-ssl-minversion`, `insecure_ssh`, `use_of_weak_crypto`, `use_of_weak_rsa_key`, `bad_imports`.
  - Network and cookies: `go.lang.security.audit.net.pprof`, `bind_all`, `cookie-missing-secure`, `cookie-missing-httponly`, `fs-directory-listing`.
  - Files and archives: `go.lang.security.filepath-clean-misuse`, `go.lang.security.zip`, `go.lang.security.decompression_bomb`, `go.lang.security.bad_tmp`.
  - Requests and redirects: `go.lang.security.injection.tainted-url-host`, `go.lang.security.injection.open-redirect`, `go.lang.security.reverseproxy-director`.
  - JWT and WebSockets: `go.jwt-go.security.jwt-none-alg`, `go.jwt-go.security.audit.jwt-parse-unverified`, `go.gorilla.security.audit.websocket-missing-origin-check`.
- **CodeQL (`go`):**
  - Injection: `go/sql-injection`, `go/command-injection`, `go/xml-xpath-injection`, `go/email-injection`, `go/unsafe-quoting`.
  - Files and archives: `go/path-injection`, `go/zipslip`, `go/unsafe-unzip-symlink`.
  - XSS: `go/reflected-xss`, `go/html-template-escaping-bypass-xss`.
  - Requests and redirects: `go/request-forgery`, `go/unvalidated-url-redirection`, `go/bad-redirect-check`, `go/incomplete-hostname-regexp`.
  - TLS and SSH: `go/disabled-certificate-check`, `go/insecure-tls`, `go/insecure-hostkeycallback`.
  - Crypto and randomness: `go/insecure-randomness`, `go/weak-crypto-key`, `go/weak-cryptographic-algorithm`, `go/weak-sensitive-data-hashing`.
  - Tokens and cookies: `go/missing-jwt-signature-check`, `go/constant-oauth2-state`, `go/cookie-httponly-not-set`, `go/cookie-secure-not-set`.
  - Leaks: `go/clear-text-logging`, `go/log-injection`, `go/stack-trace-exposure`.
  - Integers and allocation: `go/incorrect-integer-conversion`, `go/allocation-size-overflow`, `go/uncontrolled-allocation-size`.
  - Error handling: `go/missing-error-check`, `go/unhandled-writable-file-close`.
- To suppress a false positive, add `// #nosec G204 -- args are constant` on the line, with a justification. Never pass a blanket `-exclude`.

## Dependency & config hygiene

- Commit `go.mod` and `go.sum`. Build with `-mod=readonly` (the default in module mode) and leave `GOFLAGS=-mod=mod` unset in CI (CWE-1104 · V15.2.4 · A03:2025).
- Keep `GOPROXY=https://proxy.golang.org,direct` and `GOSUMDB` on. Mark private modules with `GOPRIVATE=corp.example/*`; don't set `GONOSUMDB`/`GOFLAGS=-insecure` broadly.
- Run `govulncheck ./...` in CI. It reports only reachable vulnerable symbols, so treat its findings as must-fix (V15.2.1).
- Pin the toolchain with the `toolchain` directive and upgrade patch releases promptly: `net/http`, `crypto/tls`, `os` and `html/template` regularly get CVE fixes.
- Build with `-trimpath`, use `-buildvcs` metadata for provenance, and produce an SBOM (`cyclonedx-gomod`).
- Avoid `replace` directives that point at forks without a pinned version.
- Read secrets from the environment or a secret manager. Tag secret struct fields `json:"-"` (G117), and never `%v`-print config structs.

## Secure snippets

Hardened server (GO-01, GO-15):
```go
mux := http.NewServeMux()
mux.HandleFunc("GET /items/{id}", getItem)
srv := &http.Server{
	Addr:              ":8443",
	Handler:           http.NewCrossOriginProtection().Handler(secureHeaders(mux)), // Go 1.25+
	ReadHeaderTimeout: 5 * time.Second,
	ReadTimeout:       15 * time.Second,
	WriteTimeout:      30 * time.Second,
	IdleTimeout:       120 * time.Second,
	MaxHeaderBytes:    1 << 20,
	TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
}
log.Fatal(srv.ListenAndServeTLS(certFile, keyFile))
```

Handler with a body limit, strict JSON, a parameterized query and an ownership check (GO-02, GO-10):
```go
func updateNote(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var in struct{ Title string `json:"title"` }
	if err := dec.Decode(&in); err != nil || len(in.Title) == 0 || len(in.Title) > 200 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	uid := userID(r.Context())
	res, err := db.ExecContext(r.Context(),
		`UPDATE notes SET title = $1 WHERE id = $2 AND owner_id = $3`, in.Title, r.PathValue("id"), uid)
	if err != nil { slog.Error("update note", "err", err); http.Error(w, "internal error", 500); return }
	if n, _ := res.RowsAffected(); n == 0 { http.NotFound(w, r); return }
	w.WriteHeader(http.StatusNoContent)
}
```

Traversal-safe file access, command execution and tokens (GO-04, GO-05, GO-06):
```go
root, err := os.OpenRoot("/srv/uploads") // Go 1.24+
if err != nil { return err }
defer root.Close()
f, err := root.Open(name) // errors on "../x", absolute paths, escaping symlinks
if err != nil { return err }
defer f.Close()

ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
defer cancel()
out, err := exec.CommandContext(ctx, "/usr/bin/pdftotext", "--", path, "-").Output()

token := rand.Text() // crypto/rand, 26 base32 chars (~130 bits), Go 1.24+
```

SSRF-safe client: the dialer re-checks the resolved IP on every connection, including redirects (GO-09):
```go
func ssrfSafeClient() *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, addr string, _ syscall.RawConn) error {
		host, _, _ := net.SplitHostPort(addr)
		ip, err := netip.ParseAddr(host)
		ip = ip.Unmap() // treat ::ffff:10.0.0.1 as IPv4
		if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			return errors.New("blocked destination")
		}
		return nil
	}}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{DialContext: d.DialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
```

AES-GCM with a random nonce (GO-08):
```go
block, _ := aes.NewCipher(key) // 32-byte key from a KMS/secret store
gcm, err := cipher.NewGCM(block)
if err != nil { return nil, err }
nonce := make([]byte, gcm.NonceSize())
if _, err := rand.Read(nonce); err != nil { return nil, err }
return gcm.Seal(nonce, nonce, plaintext, aad), nil
```

## References

- [../vendor/owasp-go-scp/src/](../vendor/owasp-go-scp/src/README.md): [input-validation](../vendor/owasp-go-scp/src/input-validation/README.md), [output-encoding](../vendor/owasp-go-scp/src/output-encoding/README.md), [database-security/parameterized-queries](../vendor/owasp-go-scp/src/database-security/parameterized-queries.md), [cryptographic-practices](../vendor/owasp-go-scp/src/cryptographic-practices/README.md), [communication-security/http-tls](../vendor/owasp-go-scp/src/communication-security/http-tls.md), [file-management](../vendor/owasp-go-scp/src/file-management/README.md), [error-handling-logging](../vendor/owasp-go-scp/src/error-handling-logging/README.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Path_Traversal_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Path_Traversal_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Transport_Layer_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Transport_Layer_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Denial_of_Service_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Denial_of_Service_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/](../vendor/owasp-asvs-5.0/5.0/en/) · [../vendor/owasp-top10/2025/docs/en/](../vendor/owasp-top10/2025/docs/en/)
- https://github.com/securego/gosec/blob/master/RULES.md · https://codeql.github.com/codeql-query-help/go/ · https://semgrep.dev/p/golang
- https://go.dev/blog/osroot · https://pkg.go.dev/net/http#CrossOriginProtection · https://go.dev/doc/security/best-practices
