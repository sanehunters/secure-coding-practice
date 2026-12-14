# TL;DR digest (offline snapshot)
Generated from https://github.com/sanehunters/secure-coding-practice at 3f99623. Full docs live in the repo.

## Android (Kotlin/Java) secure coding  (`languages/android.md`)
- **AND-01** Set `android:exported` explicitly on every component; default `false`. Exported ones need a `signature`-level permission or strict input validation. Register runtime receivers with `RECEIVER_NOT_EXPORTED`. `CWE-926 · MASVS-PLATFORM-1 · MASTG-BEST-0052`
- **AND-02** Never launch an `Intent`/`PendingIntent` taken from extras (intent redirection). Rebuild an explicit intent from validated fields, or use AndroidX `IntentSanitizer`. `CWE-940 · MASVS-PLATFORM-1 · MASTG-BEST-0057`
- **AND-03** Use explicit intents for internal IPC; create every `PendingIntent` with `FLAG_IMMUTABLE` around an explicit intent. `CWE-927 · MASVS-PLATFORM-1 · MASTG-BEST-0056 · MASTG-BEST-0063`
- **AND-04** ContentProviders: `exported="false"` unless required; parameterised `selectionArgs` + `SQLiteQueryBuilder.setStrict(true)`; canonicalise paths in `openFile`. `CWE-89 · CWE-22 · MASVS-PLATFORM-1 · MASTG-BEST-0039 · MASTG-BEST-0049`
- **AND-05** Share files only via non-exported `FileProvider` with narrow `<files-path>` mappings and per-URI `FLAG_GRANT_READ_URI_PERMISSION`; never `file://` URIs or `<root-path>`. `CWE-22 · MASVS-PLATFORM-1`
- **AND-06** WebView: JS off unless needed; never `allowFileAccessFromFileURLs` / `allowUniversalAccessFromFileURLs`; `allowFileAccess`/`allowContentAccess` false; load local content via `WebViewAssetLoader`; prefer `addWebMessageListener` with origin allowlist over `addJavascriptInterface`. `CWE-749 · MASVS-PLATFORM-2 · MASTG-BEST-0011..0013 · MASTG-BEST-0035`
- **AND-07** Network Security Config: `cleartextTrafficPermitted="false"`, no `<certificates src="user"/>` outside `<debug-overrides>`, pin-set with backup pin + `expiration`. Never custom `TrustManager`/`HostnameVerifier` that accepts all; never `handler.proceed()` in `onReceivedSslError`. `CWE-295 · CWE-319 · MASVS-NETWORK-1 · MASVS-NETWORK-2`
- **AND-08** Secrets: Android Keystore keys (StrongBox when available) + Tink AEAD / DataStore `datastore-tink`. `EncryptedSharedPreferences` (security-crypto) is deprecated — legacy only, plan migration. Never plain `SharedPreferences`/SQLite/external storage. `CWE-312 · MASVS-STORAGE-1 · MASVS-CRYPTO-2 · MASTG-BEST-0050`
- **AND-09** Biometrics: `BiometricPrompt` with a `CryptoObject` over a Keystore key (`setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment(true)`, `BIOMETRIC_STRONG`). Never trust `onAuthenticationSucceeded` alone. `CWE-603 · MASVS-AUTH-2 · MASTG-BEST-0031 · MASTG-BEST-0036 · MASTG-BEST-0037`
- **AND-10** Deep links: use verified App Links (`autoVerify="true"` + `assetlinks.json`); validate every URI parameter; never auto-perform state-changing actions or load arbitrary URLs from a link. `CWE-939 · MASVS-PLATFORM-1 · MASTG-BEST-0070 · MASTG-BEST-0071`
- **AND-11** Backups: `allowBackup="false"` or `dataExtractionRules` (API 31+) + `fullBackupContent` (≤30) excluding secrets for both `cloud-backup` and `device-transfer`. `CWE-312 · MASVS-STORAGE-2 · MASTG-BEST-0004`
- **AND-12** No sensitive data in `Log.*`, `printStackTrace`, crash reports or notifications; strip logs in release via R8 `-assumenosideeffects`. `CWE-532 · MASVS-STORAGE-2 · MASTG-BEST-0002 · MASTG-BEST-0027`
- **AND-13** Sensitive screens: `FLAG_SECURE` / Compose `SecureFlagPolicy.SecureOn`, `setRecentsScreenshotEnabled(false)`, `setHideOverlayWindows(true)` / `filterTouchesWhenObscured`, `inputType` no-suggestions. `CWE-200 · CWE-1021 · MASVS-PLATFORM-3 · MASTG-BEST-0014..0019 · MASTG-BEST-0040`
- **AND-14** Use Play Integrity API (standard requests, `requestHash` bound to the action) verified **server-side**; root/hook detection is defense-in-depth only. `CWE-345 · MASVS-RESILIENCE-1 · MASTG-BEST-0029 · MASTG-BEST-0030`
- **AND-15** Release: `debuggable=false`, R8 `isMinifyEnabled=true`, WebView debugging off, APK Signature Scheme v2+, current `minSdk`/`targetSdk`, no secrets in `BuildConfig`/resources. `CWE-489 · CWE-798 · MASVS-CODE-1 · MASVS-RESILIENCE-3 · MASTG-BEST-0006 · MASTG-BEST-0007 · MASTG-BEST-0010`


## C / C++  (`languages/c-cpp.md`)

- **CPP-01** Never call `gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf`, `scanf("%s")`, `tmpnam`, `mktemp`, `system` or `atoi`. Use the replacements in the table below. `CWE-242 · CWE-676 · CERT STR31-C, ENV33-C · ASVS 5.0 V1.4.1`
- **CPP-02** Pass the destination size with every write: `snprintf(dst, sizeof dst, ...)` and check its return value against the size (`ret < 0 || (size_t)ret >= sizeof dst`). `memcpy` only after checking `n <= dst_size`. `CWE-120 · CWE-787 · CERT STR31-C, ARR38-C`
- **CPP-03** Check every array index and pointer offset against the real length before use. Pass the length alongside every buffer, as a `(ptr, len)` pair or a `std::span`. `CWE-125 · CWE-787 · CERT ARR30-C, CTR50-CPP`
- **CPP-04** Check size arithmetic for overflow before allocating or indexing. Use `ckd_add`/`ckd_mul` (C23 `<stdckdint.h>`), `__builtin_*_overflow`, `reallocarray` or `calloc`. `CWE-190 · CWE-131 · CERT INT30-C, INT32-C, MEM35-C · ASVS 5.0 V1.4.2`
- **CPP-05** The format string must be a string literal: write `printf("%s", s)`, never `printf(s)`. Compile with `-Wformat=2 -Werror=format-security`. `CWE-134 · CERT FIO30-C, FIO47-C · ASVS 5.0 V1.3.10`
- **CPP-06** In C++, own memory with RAII: `std::unique_ptr`, `std::vector`, `std::string`, `std::span`, `std::string_view` (lifetime-checked). No raw `new`/`delete`/`malloc` in application code. `CWE-416 · CWE-415 · CWE-401 · CERT MEM50-CPP, MEM51-CPP`
- **CPP-07** In C: one owner per allocation. Set pointers to `NULL` after `free`, check every `malloc`/`realloc` result, and assign `realloc` to a temporary first. `CWE-416 · CWE-476 · CERT MEM30-C, MEM31-C, EXP34-C · ASVS 5.0 V1.4.3`
- **CPP-08** Initialise every variable and struct (`= {0}`, `{}`), and build with `-ftrivial-auto-var-init=zero`. `CWE-457 · CWE-908 · CERT EXP33-C, EXP53-CPP`
- **CPP-09** Check the return value of every library and system call (`read`, `write`, `fopen`, `setuid`, `snprintf`, `strtol` + `errno`). `CWE-252 · CERT ERR33-C`
- **CPP-10** Don't call `system()`/`popen()`. Use `posix_spawnp()` / `execve()` with an argv array and a fixed program path. `CWE-78 · CERT ENV33-C · ASVS 5.0 V1.2.5`
- **CPP-11** Create temp files with `mkstemp()` or `open(dir, O_TMPFILE|O_RDWR, 0600)`. Avoid TOCTOU: open first, then `fstat` the fd. Use `openat` + `O_NOFOLLOW`, and don't `access()` then `open()`. `CWE-379 · CWE-367 · CERT FIO45-C · ASVS 5.0 V15.4.2`
- **CPP-12** Get randomness from `getrandom()` / `arc4random_buf()` / `RAND_bytes()`. Never use `rand()`/`random()`/`std::rand` for security. Wipe secrets with `explicit_bzero()`/`memset_s()`/`OPENSSL_cleanse()`. `CWE-338 · CWE-14 · CERT MSC30-C, MSC50-CPP · ASVS 5.0 V11.5.1`
- **CPP-13** Compile with the hardening flags below (`-D_FORTIFY_SOURCE=3`, `-fstack-protector-strong`, `-fstack-clash-protection`, PIE, full RELRO, CET/BTI) and `-Wall -Wextra -Werror`. `ASVS 5.0 V1.4.1 · SSDF PW.6.2`
- **CPP-14** Run tests under ASan+UBSan (`-fsanitize=address,undefined -fno-sanitize-recover=all`), and fuzz every parser of untrusted input with libFuzzer/AFL++ in CI. `CWE-787 · CWE-416 · SSDF PW.8.2`
- **CPP-15** Write new parsers and network-facing components in a memory-safe language where possible (see [rust.md](rust.md)). Isolate the C/C++ you keep (sandbox: seccomp, pledge/unveil, separate process). `ASVS 5.0 V15.2.5`


## Cross-platform mobile secure coding (React Native, Flutter, Ionic/Capacitor, Kotlin Multiplatform)  (`languages/cross-platform-mobile.md`)
- **XMOB-01** Everything in the app bundle (JS bundle, Hermes bytecode, Dart AOT snapshot, `www/` assets, `.env`, `google-services.json`) is public. Never ship API secrets, signing keys or admin tokens; use backend token exchange. `CWE-798 · MASVS-STORAGE-1 · MASVS-RESILIENCE-3`
- **XMOB-02** Store tokens only via Keychain/Keystore-backed plugins (`react-native-keychain`, `expo-secure-store`, `flutter_secure_storage`, Capacitor secure-storage/Identity Vault, KMP `actual` Keychain/Keystore). Never `AsyncStorage`, `localStorage`, `shared_preferences`, Capacitor `Preferences`, or plain MMKV/SQLite. `CWE-312 · MASVS-STORAGE-1`
- **XMOB-03** Set iOS accessibility to `*_THIS_DEVICE_ONLY` (`WHEN_UNLOCKED_THIS_DEVICE_ONLY` / `first_unlock_this_device`) in every secure-storage call. `CWE-922 · MASVS-STORAGE-1 · MASTG-BEST-0023`
- **XMOB-04** Biometric login must unlock a Keychain/Keystore-bound secret (e.g. `react-native-keychain` `accessControl: BIOMETRY_CURRENT_SET`, `expo-secure-store` `requireAuthentication`), never a JS/Dart `if (authenticated)` from `local_auth`/`LocalAuthentication`. `CWE-603 · MASVS-AUTH-2 · MASTG-BEST-0036`
- **XMOB-05** OTA/live updates (EAS Update, self-hosted CodePush, Capacitor live updates, Shorebird) must be code-signed and verified on device before load; HTTPS alone is not integrity. `CWE-494 · CWE-347 · MASVS-CODE-2 · MASVS-RESILIENCE-2`
- **XMOB-06** Native bridges (RN TurboModules/NativeModules, Flutter MethodChannel, Capacitor plugins, Cordova plugins): expose minimal typed methods, validate every argument natively, no generic "exec"/"readFile(path)"/"fetch(url)". `CWE-749 · MASVS-PLATFORM-1 · MASVS-CODE-4`
- **XMOB-07** WebViews (`react-native-webview`, `webview_flutter`, Capacitor/Cordova shell): strict origin allowlist, JS only for trusted content, no file universal access, validate `postMessage` origin. `CWE-942 · MASVS-PLATFORM-2 · MASTG-BEST-0035 · MASTG-BEST-0058`
- **XMOB-08** Deep links (`Linking`, React Navigation/Expo Router `linking`, `go_router`/`app_links`, Capacitor `App.addListener('appUrlOpen')`): prefer verified Universal/App Links; allowlist routes and params; no navigation to arbitrary URLs. `CWE-939 · MASVS-PLATFORM-1 · MASTG-BEST-0070 · MASTG-BEST-0072`
- **XMOB-09** TLS: never disable validation (`badCertificateCallback => true`, `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED`, Ktor trust-all). Pin via native config (NSC / `NSPinnedDomains`) or a maintained pinning library with backup pins. `CWE-295 · MASVS-NETWORK-1 · MASVS-NETWORK-2`
- **XMOB-10** Remove dev tooling from release: RN dev menu/Flipper/`__DEV__` paths, Capacitor `server.url`, Flutter debug builds, WebView remote debugging; strip `console.log`/`print`/`debugPrint`. `CWE-489 · CWE-532 · MASVS-STORAGE-2 · MASTG-BEST-0002 · MASTG-BEST-0022`
- **XMOB-11** Obfuscate where supported (`flutter build --obfuscate --split-debug-info`, R8 for Android host, Hermes) — cost-raising only, not secret protection. `MASVS-RESILIENCE-3`
- **XMOB-12** Lock and audit JS/Dart/Gradle/CocoaPods dependencies; plugins run with full native privileges. `CWE-1395 · MASVS-CODE-3`
- **XMOB-13** Apply native screen protections (FLAG_SECURE, iOS snapshot overlay) via maintained plugins or native code for sensitive screens. `CWE-200 · MASVS-PLATFORM-3 · MASTG-BEST-0014`
- **XMOB-14** Attestation (Play Integrity / App Attest) through plugins must be verified server-side; client-side "isRooted"/"isJailbroken" flags are signals only. `CWE-345 · MASVS-RESILIENCE-1 · MASTG-BEST-0029`


## C# / .NET (ASP.NET Core, EF Core)  (`languages/csharp-dotnet.md`)

- **NET-01** In EF Core, use LINQ, or `FromSql($"... {x}")` / `FromSqlInterpolated` / `ExecuteSql($"...")`, which turn interpolation holes into parameters. Never pass an interpolated or concatenated string to `FromSqlRaw` / `ExecuteSqlRaw` / `SqlQueryRaw`. `CWE-89 · ASVS 5.0 V1.2.4 · OWASP A05:2025`
- **NET-02** With ADO.NET/Dapper, always bind: `cmd.Parameters.Add("@id", SqlDbType.Int).Value = id;` / `conn.QueryAsync<T>(sql, new { id })`. `CWE-89`
- **NET-03** Never use `BinaryFormatter`, `SoapFormatter`, `NetDataContractSerializer`, `LosFormatter`, `ObjectStateFormatter`, or Json.NET with `TypeNameHandling` other than `None`. Use `System.Text.Json` with concrete DTO types. `CWE-502 · ASVS 5.0 V1.5.2 · OWASP A08:2025`
- **NET-04** Create XML readers with `XmlReader.Create(s, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null })`. Never set `DtdProcessing.Parse` with a resolver. `CWE-611 · ASVS 5.0 V1.5.1`
- **NET-05** Add `AutoValidateAntiforgeryTokenAttribute` as a global MVC filter. For Minimal API form endpoints, call `app.UseAntiforgery()`. Never put `[IgnoreAntiforgeryToken]` on cookie-auth state-changing actions. `CWE-352 · ASVS 5.0 V3.5.1`
- **NET-06** Let Razor `@expr` encode output. Never pass user data to `@Html.Raw`, `HtmlString` or `MarkupString` (Blazor). For JS contexts, use `JavaScriptEncoder.Default` or `JsonSerializer`. `CWE-79 · ASVS 5.0 V1.2.1, V3.2.2`
- **NET-07** Start processes with `UseShellExecute = false` and `ArgumentList.Add(arg)`. Never use `cmd.exe /c` or `/bin/sh -c` with user data, and never build `Arguments` strings from input. `CWE-78 · CWE-88 · ASVS 5.0 V1.2.5`
- **NET-08** Require authentication by default: set `FallbackPolicy = RequireAuthenticatedUser()`, use `[AllowAnonymous]` only where intended, and do object-level checks with `IAuthorizationService.AuthorizeAsync(User, resource, policy)`. `CWE-862 · CWE-639 · ASVS 5.0 V8.2.1, V8.2.2 · OWASP A01:2025`
- **NET-09** Bind requests to DTOs/records that contain only the editable fields. Never bind EF entities directly (overposting). `CWE-915 · ASVS 5.0 V15.3.3`
- **NET-10** Protect app secrets and tokens with the Data Protection API (`IDataProtectionProvider.CreateProtector("Purpose.v1")`). Persist keys to shared storage and encrypt them at rest (`PersistKeysTo*` + `ProtectKeysWith*`). `CWE-311 · ASVS 5.0 V11.1.1, V13.3.1`
- **NET-11** Crypto: `RandomNumberGenerator.GetBytes/GetInt32`, `AesGcm`, `CryptographicOperations.FixedTimeEquals`, Identity `PasswordHasher<T>` or `Rfc2898DeriveBytes.Pbkdf2(..., 600_000, HashAlgorithmName.SHA256, 32)`. Never use `System.Random`, MD5/SHA1, DES/3DES, or ECB. `CWE-338 · CWE-327 · CWE-916 · ASVS 5.0 V11.3.2, V11.4.2, V11.5.1`
- **NET-12** Never disable TLS validation (`ServerCertificateCustomValidationCallback = (_,_,_,_) => true`, `DangerousAcceptAnyServerCertificateValidator`). `CWE-295 · ASVS 5.0 V12.3.2`
- **NET-13** Normalise paths with `Path.GetFullPath(Path.Combine(root, name))` and check `StartsWith(root + Path.DirectorySeparatorChar, StringComparison.Ordinal)`. `Path.Combine` drops `root` when `name` is absolute. `CWE-22 · ASVS 5.0 V5.3.2`
- **NET-14** Only use `UseDeveloperExceptionPage` / detailed errors when `env.IsDevelopment()`. In prod, use `UseExceptionHandler` + `UseHsts` + `UseHttpsRedirection`, and return ProblemDetails without stack traces. `CWE-209 · ASVS 5.0 V13.4.2, V16.5.1`
- **NET-15** Enable NuGet audit (`<NuGetAuditMode>all</NuGetAuditMode>`) and the .NET security analyzers (`<AnalysisModeSecurity>All</AnalysisModeSecurity>`), and treat security CA warnings as errors. `CWE-1395 · ASVS 5.0 V15.2.1 · OWASP A03:2025`


## Go secure coding  (`languages/go.md`)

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


## iOS / Swift secure coding  (`languages/ios-swift.md`)
- **IOS-01** Store secrets, tokens and keys only in the Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (or `AfterFirstUnlockThisDeviceOnly` if background access is required). Never `UserDefaults`, plist, Core Data or files in cleartext. `CWE-312 · MASVS-STORAGE-1 · MASTG-BEST-0023`
- **IOS-02** Write files with `.completeFileProtection` (or `.completeUnlessOpen`); keep app-internal data in `Library/`, not `Documents/`. `CWE-311 · MASVS-STORAGE-1 · MASTG-BEST-0024`
- **IOS-03** Keep ATS on: no `NSAllowsArbitraryLoads`, no TLS < 1.2 exceptions, no `NSExceptionRequiresForwardSecrecy = false`. `CWE-319 · MASVS-NETWORK-1 · MASTG-BEST-0042`
- **IOS-04** Don't implement `urlSession(_:didReceive:completionHandler:)` unless pinning; if you do, call `SecTrustEvaluateWithError` first and cancel on failure. Prefer `NSPinnedDomains` in Info.plist for pinning. `CWE-295 · MASVS-NETWORK-2 · MASTG-BEST-0073`
- **IOS-05** Biometrics must unlock a Keychain item / Secure Enclave key (`SecAccessControl` with `.biometryCurrentSet`), never just gate on `LAContext.evaluatePolicy` returning `true`. `CWE-603 · MASVS-AUTH-2`
- **IOS-06** Use CryptoKit (`AES.GCM`, `ChaChaPoly`, `P256`, `SecureEnclave.P256`) and `SecRandomCopyBytes`/`SystemRandomNumberGenerator`; no CommonCrypto ECB/CBC-without-MAC, no `arc4random` for keys. `CWE-327 · CWE-338 · MASVS-CRYPTO-1 · MASTG-BEST-0025`
- **IOS-07** `WKWebView` only (never `UIWebView`); JS off unless needed; never enable file-URL universal access; validate every `WKScriptMessage` (body + `frameInfo.securityOrigin`). `CWE-749 · MASVS-PLATFORM-2 · MASTG-BEST-0032 · MASTG-BEST-0058`
- **IOS-08** Treat URL-scheme, Universal Link, `NSUserActivity`, App Intent and pasteboard input as untrusted: parse with `URLComponents`, allowlist host/path/params, re-check authorization. `CWE-939 · MASVS-PLATFORM-1 · MASTG-BEST-0054 · MASTG-BEST-0072`
- **IOS-09** Prefer Universal Links (verified via `apple-app-site-association`) over custom URL schemes for anything carrying auth state; never put long-lived tokens in URLs. `CWE-940 · MASVS-PLATFORM-1 · MASTG-BEST-0045`
- **IOS-10** Log with `Logger`/`os_log`, keep secrets/PII `privacy: .private` (or don't log them); no `print`/`NSLog` of sensitive data; strip debug logs in release. `CWE-532 · MASVS-STORAGE-2 · MASTG-BEST-0022`
- **IOS-11** Sensitive fields: `isSecureTextEntry`, `autocorrectionType = .no`, `textContentType` set; pasteboard writes `localOnly` + `expirationDate`; hide content in app switcher snapshot. `CWE-200 · MASVS-PLATFORM-3 · MASTG-BEST-0026 · MASTG-BEST-0044`
- **IOS-12** Decode with `Codable` or `NSKeyedUnarchiver.unarchivedObject(ofClass:from:)` (secure coding); never `unarchiveObject(with:)`. `CWE-502 · MASVS-CODE-4 · MASTG-BEST-0064`
- **IOS-13** Ship a complete `PrivacyInfo.xcprivacy` (required-reason APIs, tracking domains, collected data) and request the minimum permissions/entitlements. `MASVS-PRIVACY-1 · MASVS-PRIVACY-3 · MASTG-BEST-0051`
- **IOS-14** Use App Attest (`DCAppAttestService`) with server-side verification for high-value APIs; jailbreak/debugger checks are defense-in-depth signals only, never the sole control. `CWE-345 · MASVS-RESILIENCE-1 · MASVS-RESILIENCE-2 · MASTG-BEST-0029`
- **IOS-15** Never embed API secrets, private keys or backend credentials in the binary, `Info.plist`, `.xcconfig` or asset catalogs. `CWE-798 · MASVS-STORAGE-1`


## Java / Kotlin (server) secure coding  (`languages/java-kotlin.md`)

- **JAVA-01** Bind requests to DTOs/records annotated with Bean Validation (`@Valid`, `@NotBlank`, `@Size`, `@Pattern`), never to JPA entities. Copy allowed fields into the entity yourself.
- **JAVA-02** SQL/JPQL: use `PreparedStatement` `?`, JPA `:named` parameters, Spring Data derived queries or jOOQ binds. Never concatenate into `createQuery`, `createNativeQuery`, `JdbcTemplate` or `@Query`, and remember that Kotlin `"$x"` templates are concatenation too.
- **JAVA-03** Every JAXP factory (`DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory`, `SchemaFactory`, `Validator`) must disable DOCTYPE or external entities before parsing untrusted XML.
- **JAVA-04** Never call `ObjectInputStream.readObject`, `XMLDecoder`, XStream without an allowlist, Jackson default typing (`activateDefaultTyping`, `@JsonTypeInfo(use = Id.CLASS)`) or SnakeYAML `new Yaml()` (pre-2.0) on untrusted input. If Java serialization is unavoidable, use an `ObjectInputFilter` allowlist.
- **JAVA-05** Never evaluate user input as SpEL, OGNL, MVEL, JEXL, EL, Groovy, `ScriptEngine` or template source. If an expression is required, use `SimpleEvaluationContext.forReadOnlyDataBinding()`.
- **JAVA-06** Use Log4j 2 ≥ 2.17.1 (prefer the latest 2.x) and never Log4j 1.x. Log with placeholders (`log.info("user={}", id)`), and never pass user data to `InitialContext.lookup`.
- **JAVA-07** Run processes with `new ProcessBuilder(List.of("/usr/bin/tool", "--", arg))`. Never use `Runtime.exec(String)` built from input, or `sh -c` / `cmd /c`.
- **JAVA-08** Use `SecureRandom` (or `UUID.randomUUID()`) for tokens, IDs and nonces, never `java.util.Random`, `Math.random` or `ThreadLocalRandom`.
- **JAVA-09** Crypto: `Cipher.getInstance("AES/GCM/NoPadding")` with a 12-byte random IV, never `"AES"`, which defaults to ECB. Use RSA-OAEP, SHA-256+, and `DelegatingPasswordEncoder`/Argon2/BCrypt for passwords.
- **JAVA-10** TLS: never install a trust-all `X509TrustManager` or a `HostnameVerifier` that returns `true`. Use the platform defaults plus a custom truststore for private CAs.
- **JAVA-11** Spring Security: deny by default with `anyRequest().authenticated()`, keep CSRF on for cookie sessions, use `@EnableMethodSecurity` + `@PreAuthorize`, and check object ownership in services.
- **JAVA-12** Paths: `base.resolve(name).normalize()` must `startsWith(base)`, comparing real paths. Prefer generated IDs to filenames. Never return a user-controlled Spring view name.
- **JAVA-13** Templates escape by default: use Thymeleaf `th:text` (not `th:utext`) and JSP `<c:out>`. Never construct FreeMarker/Velocity/Thymeleaf templates or fragment expressions from input.
- **JAVA-14** Production config: actuator exposes `health` only (or runs on a separate management port with authentication), `server.error.include-stacktrace=never`, no default credentials, and secrets come from the environment or a vault.
- **JAVA-15** Supply chain: use the Maven/Gradle lockfile or dependency verification, run OWASP Dependency-Check or another SCA tool, and run SpotBugs+FindSecBugs, Semgrep and CodeQL in CI.


## JavaScript / TypeScript secure coding  (`languages/javascript-typescript.md`)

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


## PHP (Laravel, Symfony, plain PHP 8.x)  (`languages/php.md`)

- **PHP-01** Query with prepared statements and bound parameters only (PDO `prepare`/`execute`, Eloquent/Query Builder bindings, Doctrine `setParameter`). Never interpolate request data into SQL, including in `*Raw()` methods. `CWE-89 · ASVS 5.0 V1.2.4 · OWASP A05:2025`
- **PHP-02** Create PDO with `PDO::ATTR_EMULATE_PREPARES => false` and `PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION`. `CWE-89`
- **PHP-03** Map column names, sort directions and table names through an allow-list array. Placeholders cannot bind identifiers. `CWE-89 · ASVS 5.0 V1.2.4`
- **PHP-04** Never pass user input to `include`/`require`/`include_once`/`require_once`. Pick the file from a fixed map. `CWE-98 · CWE-22 · ASVS 5.0 V5.3.2`
- **PHP-05** Never call `unserialize()` on untrusted data, cookies, or cache entries an attacker can write. Use `json_decode($s, true, 512, JSON_THROW_ON_ERROR)`. `CWE-502 · ASVS 5.0 V1.5.2 · OWASP A08:2025`
- **PHP-06** Add `declare(strict_types=1);` to every file. Compare with `===`/`!==`, `in_array($x, $a, true)`, and `match` (not `switch`). Compare secrets with `hash_equals()`. `CWE-697 · CWE-208 · ASVS 5.0 V15.3.5, V11.2.4`
- **PHP-07** Hash passwords with `password_hash($pw, PASSWORD_ARGON2ID)` (or `PASSWORD_DEFAULT`) and check them with `password_verify()` + `password_needs_rehash()`. Never use `md5`/`sha1`/`crypt` for passwords. `CWE-916 · ASVS 5.0 V11.4.2`
- **PHP-08** Escape output by context. In templates, rely on Blade `{{ }}` and Twig autoescape. In raw PHP, use `htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8')`. Do not use `{!! !!}` or `|raw` on user data. `CWE-79 · ASVS 5.0 V1.2.1, V3.2.2`
- **PHP-09** Run commands as argument arrays: Symfony `Process(['cmd', $arg])` / `Illuminate\Support\Facades\Process::run([...])` / `proc_open([...])`. Never pass user data to `exec`/`system`/`shell_exec`/`passthru`/backticks. `CWE-78 · ASVS 5.0 V1.2.5`
- **PHP-10** For uploads: check size, check the extension against an allow-list, sniff the MIME type with `finfo`, save under a random name outside the web root, and never execute or `include` an uploaded file. `CWE-434 · ASVS 5.0 V5.2.1, V5.2.2, V5.3.1`
- **PHP-11** Never call `eval`, `assert` with strings, `preg_replace` with `/e`, `create_function`, `extract($_REQUEST)`, or `$$var` on input. `CWE-95 · CWE-621 · ASVS 5.0 V1.3.2`
- **PHP-12** Mass assignment: list `$fillable` in Eloquent models (never `$guarded = []` or `Model::unguard()`), and pass `$request->validated()` / `$request->safe()->only([...])`, not `$request->all()`. `CWE-915 · ASVS 5.0 V15.3.3`
- **PHP-13** Use `random_bytes()` / `random_int()` for tokens. Never use `rand`, `mt_rand`, `uniqid`, or `lcg_value` for security. `CWE-338 · ASVS 5.0 V11.5.1`
- **PHP-14** Keep CSRF protection on (`@csrf`, Symfony form CSRF). Set session cookies `Secure`, `HttpOnly`, `SameSite=Lax`, and set `session.use_strict_mode=1`. `CWE-352 · CWE-614 · ASVS 5.0 V3.5.1, V3.3.1, V3.3.4`
- **PHP-15** In production: `APP_DEBUG=false` / `APP_ENV=prod`, `display_errors=Off`, `expose_php=Off`, `allow_url_include=Off`. Run `composer audit` in CI. `CWE-209 · CWE-1395 · ASVS 5.0 V13.4.2, V15.2.1 · OWASP A02:2025, A03:2025`


## Python secure coding  (`languages/python.md`)

- **PY-01** Validate input at the boundary with Pydantic v2 (`ConfigDict(extra="forbid")`), Django forms or DRF serializers that list explicit `fields`. Never pass `request.json`/`request.POST` straight into a model.
- **PY-02** Query with parameters only: `cur.execute("... WHERE id = %s", (id,))`, SQLAlchemy `select()`/`text(":p")` with bound params, or the Django ORM. Never use an f-string, `%` or `.format()` to build SQL.
- **PY-03** Call `subprocess.run([...], shell=False, check=True, timeout=...)` with a list of arguments. Never use `os.system`, `os.popen` or `shell=True` with input.
- **PY-04** Never call `eval`, `exec`, `compile` or `__import__` on input. Use `ast.literal_eval` for literals and a dict dispatch table for behaviour.
- **PY-05** Never unpickle untrusted bytes (`pickle`, `shelve`, `marshal`, `dill`, `jsonpickle`, `pandas.read_pickle`). Use `json` or `yaml.safe_load`, and `torch.load(..., weights_only=True)`.
- **PY-06** Parse untrusted XML with `defusedxml`, never `xml.etree`, `minidom`, `sax` or `lxml` defaults.
- **PY-07** Templates: in Jinja2, set `autoescape=select_autoescape()`. Never call `render_template_string`/`Template(user_input)`, and never apply `|safe`, `Markup()` or `mark_safe()` to user data.
- **PY-08** For HTTP clients, always pass `timeout=`, never `verify=False`, and allowlist destination hosts (SSRF). Use `allow_redirects=False` for user-influenced URLs.
- **PY-09** Generate tokens with `secrets.token_urlsafe(32)` and compare with `hmac.compare_digest`. Hash passwords with argon2id (`argon2-cffi`) or Django's hashers, never `hashlib`, and never use `random` for security.
- **PY-10** Files: create temp files with `tempfile.mkstemp`/`NamedTemporaryFile` (never `mktemp`). Contain paths with `Path.resolve().is_relative_to(base)`, and extract archives with `tarfile` `filter="data"`.
- **PY-11** Production config: `DEBUG=False`, the secret key from the environment or a vault, explicit `ALLOWED_HOSTS`, `Secure`/`HttpOnly` cookies, CSRF on, and HSTS. Run `manage.py check --deploy`.
- **PY-12** JWT: `jwt.decode(tok, key, algorithms=["RS256"], audience=..., issuer=...)`. Never set `verify_signature: False` and never decode before verifying.
- **PY-13** Enforce authorization on every view, route and router (FastAPI `Depends`, DRF `permission_classes`, Django `LoginRequiredMiddleware`). Scope queries to the caller to prevent IDOR.
- **PY-14** Don't use `assert` for security checks, because `-O` strips them. Don't silence errors with `except: pass`, and never return tracebacks to clients.
- **PY-15** Supply chain: pin with hashes (`uv lock` or `pip-compile --generate-hashes`), install with `--require-hashes`, and run `pip-audit` in CI.


## Ruby / Ruby on Rails  (`languages/ruby.md`)

- **RB-01** Permit params explicitly: `params.expect(user: [:name, :email])` (Rails 8) or `params.require(:user).permit(:name, :email)`. Never call `permit!`, and never permit `:role`, `:admin`, `:user_id` or `:account_id` from user input. `CWE-915 · ASVS 5.0 V15.3.3 · OWASP A01:2025`
- **RB-02** In ActiveRecord, use hash conditions (`where(email: e)`) or placeholders (`where("email = ?", e)`). Never interpolate `#{}` into SQL strings, including in `order`, `pluck`, `select`, `group`, `joins`, `from`, `lock`, `find_by_sql`, `exists?`, `update_all` and `delete_all`. `CWE-89 · ASVS 5.0 V1.2.4 · OWASP A05:2025`
- **RB-03** Map sort columns and directions through an allow-list hash. Never wrap user input in `Arel.sql`. `CWE-89`
- **RB-04** Scope every lookup to the current principal: `current_user.projects.find(params[:id])`, not `Project.find(params[:id])`. `CWE-639 · ASVS 5.0 V8.2.2`
- **RB-05** Let ERB escape output. Don't call `html_safe`, `raw` or `<%== %>` on user data. If you need rich HTML, use `sanitize(html, tags: %w[b i a p], attributes: %w[href])`. `CWE-79 · ASVS 5.0 V1.2.1, V3.2.2`
- **RB-06** Never `send`/`public_send`/`constantize`/`const_get`/`method` on user input. Map strings to methods or classes through a frozen allow-list hash. `CWE-470 · ASVS 5.0 V1.3.2`
- **RB-07** Parse YAML with `YAML.safe_load(s, permitted_classes: [], aliases: false)` and JSON with `JSON.parse`. Never use `YAML.unsafe_load`, `Marshal.load`, `JSON.load` or `Oj.load` (object mode) on untrusted data. `CWE-502 · ASVS 5.0 V1.5.2 · OWASP A08:2025`
- **RB-08** Run processes with the multi-argument form: `system("convert", "--", src, dst)`, `Open3.capture3("git", "log", "--", ref)`, `IO.popen(["cmd", arg])`. Never pass interpolated strings to backticks, `%x{}`, `system(str)`, `exec(str)`, `spawn(str)` or `Kernel#open`. `CWE-78 · ASVS 5.0 V1.2.5`
- **RB-09** Read files with `File.open`/`File.read`, never `Kernel#open`/`URI.open` on user input. Build paths with `File.expand_path` + a prefix check, or use `ActiveStorage`. `CWE-22 · CWE-78 · ASVS 5.0 V5.3.2`
- **RB-10** Redirect only to internal paths or allow-listed hosts. Keep `raise_on_open_redirects = true` and don't pass `allow_other_host: true` with user data. `CWE-601 · ASVS 5.0 V3.7.2`
- **RB-11** Keep `protect_from_forgery with: :exception` (the default) for cookie-authenticated controllers. Use `config.force_ssl = true`. `CWE-352 · ASVS 5.0 V3.5.1`
- **RB-12** Passwords: `has_secure_password` (bcrypt) or Devise; tokens: `SecureRandom.urlsafe_base64(32)`; compare secrets with `ActiveSupport::SecurityUtils.secure_compare`. `CWE-916 · CWE-338 · ASVS 5.0 V11.4.2, V11.5.1`
- **RB-13** Anchor validation regexes with `\A` and `\z`, not `^`/`$` (Ruby's `^`/`$` are line anchors). `CWE-625 · ASVS 5.0 V2.2.1`
- **RB-14** Never `render` a template path, `render inline:` or `ERB.new` built from user input. `CWE-1336 · ASVS 5.0 V1.3.7`
- **RB-15** Run `brakeman --exit-on-warn` and `bundle audit check --update` in CI. Keep `Gemfile.lock` committed. `CWE-1395 · ASVS 5.0 V15.2.1 · OWASP A03:2025`


## Rust  (`languages/rust.md`)

- **RS-01** Put `#![forbid(unsafe_code)]` in every application/service crate. Keep `unsafe` in a small, reviewed crate/module where every block carries a `// SAFETY:` comment, and enable `clippy::undocumented_unsafe_blocks`. `CWE-119 · ASVS 5.0 V1.4.1, V15.2.5`
- **RS-02** At FFI boundaries: check pointers for null and lengths for range, and convert strings with `CStr::from_ptr` → `to_str()?` and `CString::new(s)?`. Never let a panic cross `extern "C"` (wrap the body in `catch_unwind`). Document ownership of every allocation. `CWE-476 · CWE-416 · ASVS 5.0 V1.4.3`
- **RS-03** Integer overflow wraps silently in release builds. Use `checked_*`/`saturating_*`/`wrapping_*` explicitly for sizes, money and indices, use `u32::try_from(x)?` instead of `as`, and set `overflow-checks = true` in `[profile.release]`. `CWE-190 · CWE-681 · ASVS 5.0 V1.4.2`
- **RS-04** Request handlers and long-running tasks must not panic on input. No `unwrap()`/`expect()`/`panic!`/unchecked indexing (`v[i]`, `&s[a..b]`) on data derived from requests. Return `Result` and use `.get(i)`. `CWE-248 · CWE-617 · OWASP A10:2025 · ASVS 5.0 V16.5.3`
- **RS-05** Bound every input before deserializing it: HTTP body limits (`DefaultBodyLimit`, `JsonConfig::limit`), `bincode` size limits, collection length caps, and `#[serde(deny_unknown_fields)]` on request DTOs. `CWE-400 · CWE-770 · ASVS 5.0 V15.2.2 · API4:2023`
- **RS-06** SQL: `sqlx::query!("... WHERE id = $1", id)` / `query(...).bind(x)` / Diesel DSL. Never `format!` values into SQL, and never pass user strings to Diesel `sql()`/`sql_query` without `.bind`. `CWE-89 · ASVS 5.0 V1.2.4 · OWASP A05:2025`
- **RS-07** Processes: `Command::new("prog").arg("--").arg(user)`. Never `Command::new("sh").arg("-c").arg(format!(...))`. On Windows, don't run `.bat`/`.cmd` with user args unless on Rust ≥ 1.77.2. `CWE-78 · CWE-88 · ASVS 5.0 V1.2.5`
- **RS-08** Paths: `Path::join` replaces the base when given an absolute path. Reject components that aren't `Component::Normal`, or canonicalize and check `starts_with(base)`. `CWE-22 · ASVS 5.0 V5.3.2`
- **RS-09** Crypto: use `rand::rngs::OsRng` / `getrandom` for secrets, `argon2` for passwords, `subtle::ConstantTimeEq` for MAC/token comparison, and RustCrypto/`ring`/`aws-lc-rs` AEADs. Never use `thread_rng` for keys, and never write your own primitives. `CWE-338 · CWE-208 · CWE-916 · ASVS 5.0 V11.4.2, V11.5.1`
- **RS-10** TLS: use `rustls` (or native-tls) with default verification. Never call `danger_accept_invalid_certs(true)` / `dangerous()` custom verifiers in production. `CWE-295 · ASVS 5.0 V12.3.2`
- **RS-11** Don't log secrets. Wrap them in `secrecy::SecretString` (redacted `Debug`), and use `zeroize` for key material. `CWE-532 · ASVS 5.0 V16.2.5`
- **RS-12** Commit `Cargo.lock` for binaries. Run `cargo audit` and `cargo deny check` (advisories, bans, licenses, sources) in CI, and build with `--locked`. `CWE-1395 · ASVS 5.0 V15.2.1, V15.2.4 · OWASP A03:2025`
- **RS-13** Treat `build.rs` and proc-macro dependencies as code that executes on CI and developer machines. Review them, minimise them, and prefer audited crates (`cargo vet`). `CWE-829 · OWASP A03:2025`
- **RS-14** Test `unsafe` code under Miri (`cargo +nightly miri test`) and fuzz parsers (`cargo fuzz`). `SSDF PW.8.2`
- **RS-15** Async: put timeouts on every outbound call and request (`tokio::time::timeout`, `tower::timeout`). Cap concurrency (`Semaphore`, `ConcurrencyLimitLayer`). Never hold a `std::sync::Mutex` guard across `.await`. `CWE-400 · CWE-833 · ASVS 5.0 V15.2.2`


## Shell / Bash  (`languages/shell-bash.md`)

- **SH-01** Start Bash scripts with `#!/usr/bin/env bash` and `set -Eeuo pipefail` (plus `shopt -s inherit_errexit` on bash ≥ 4.4). `set -e` is not error handling: it is ignored inside `if`, `&&`/`||` lists and `!`, so check critical commands explicitly. `CWE-754 · ASVS 5.0 V16.5.3`
- **SH-02** Double-quote every expansion: `"$var"`, `"$(cmd)"`, `"${arr[@]}"`. Unquoted expansions undergo word splitting and globbing. `CWE-78 · CWE-88 · ShellCheck SC2086, SC2046, SC2068`
- **SH-03** Never `eval`, `bash -c "$str"`, `sh -c "... $var ..."`, or `source` data you didn't write. Build commands as arrays: `cmd=(tar -xf "$f"); "${cmd[@]}"`. `CWE-78 · CWE-95 · ASVS 5.0 V1.2.5, V1.3.2`
- **SH-04** Put `--` before user-controlled arguments (`rm -- "$f"`, `grep -- "$pat" file`), and prefix globs with `./` (`./*`). Otherwise a value starting with `-` is parsed as an option. `CWE-88 · SC2035`
- **SH-05** Validate input against an allow-list regex before use: `[[ $name =~ ^[A-Za-z0-9._-]{1,64}$ ]] || die`. Before arithmetic, validate numbers: `[[ $n =~ ^[0-9]+$ ]]`. `(( ))`, `$(( ))` and `[[ -eq ]]` evaluate array subscripts, so untrusted strings there can run commands. `CWE-20 · CWE-78 · ASVS 5.0 V2.2.1`
- **SH-06** Create temp files and dirs with `mktemp` and clean them up with a trap: `tmp=$(mktemp -d); trap 'rm -rf -- "$tmp"' EXIT`. Never use fixed `/tmp/name` or `$$` names. `CWE-379 · CWE-379`
- **SH-07** Never pipe a download into a shell (`curl … | bash`). Download to a file over HTTPS, verify its pinned SHA-256 (or signature), then execute it. `CWE-494 · ASVS 5.0 V15.2.4 · OWASP A08:2025`
- **SH-08** curl: `curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 -o "$out" "$url"`. Never use `-k`/`--insecure`, and never `wget --no-check-certificate`. `CWE-295 · ASVS 5.0 V12.3.2`
- **SH-09** Keep secrets off the command line (it is visible in `ps` and `/proc`) and out of xtrace. Pass them via stdin, a 0600 file or an env var, use `read -rs`, and keep `set +x` around them. `CWE-214 · CWE-532 · ASVS 5.0 V16.2.5`
- **SH-10** Use `read -r` and `IFS= read -r line`. Iterate files with `find … -print0 | while IFS= read -r -d '' f` or `find … -exec … {} +`, never `for f in $(ls)`. `SC2162 · SC2045 · SC2044`
- **SH-11** Guard destructive commands: `rm -rf -- "${dir:?}/"*`, `cd -- "$dir" || exit 1`. An empty variable must never expand to `/`. `CWE-1188 · SC2115 · SC2164`
- **SH-12** In privileged/setuid-wrapper/sudo scripts, set `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and `umask 077` explicitly, and use absolute paths. Never trust the inherited `IFS`, `PATH`, `LD_*` or `BASH_ENV`. `CWE-426 · CWE-427 · ASVS 5.0 V13.2.2`
- **SH-13** Don't reassign `IFS` globally to "fix" splitting. Quote instead; if needed, scope it to one command: `IFS=, read -r a b <<<"$line"`. `CWE-78`
- **SH-14** Pass user data to `printf` as an argument, never as the format: `printf '%s\n' "$msg"`. Use `printf` instead of `echo -e`. `CWE-134 · SC2059`
- **SH-15** Lint every script with `shellcheck -x -S style` and format with `shfmt` in CI. Fail the build on findings. `SSDF PW.7.2`


## SQL (application queries, stored procedures, database privileges)  (`languages/sql.md`)

- **SQL-01** Send every value as a bound parameter (`?`, `$1`, `:name`, `@p`). Never build SQL by concatenation, `format`/`sprintf`/f-strings/template literals, or string interpolation, even for "trusted" or numeric values. `CWE-89 · ASVS 5.0 V1.2.4 · OWASP A05:2025`
- **SQL-02** Identifiers (table/column names, `ORDER BY` column, `ASC/DESC`) cannot be bound. Map user input through a hard-coded allow-list. Use driver identifier quoting (`sql.Identifier`, `quote_ident`, `QUOTENAME`) only on top of an allow-list. `CWE-89`
- **SQL-03** Treat ORM raw APIs as plain SQL: `raw`, `text`, `$queryRawUnsafe`, `FromSqlRaw`, `whereRaw`, `Arel.sql`, `knex.raw`, `sql_query`, GORM `Raw`/`Where(string)`. Pass values only through their binding arguments. `CWE-89`
- **SQL-04** Dynamic SQL inside stored procedures must also be parameterised: `sp_executesql` with params (T-SQL), `EXECUTE ... USING` (PL/pgSQL), `EXECUTE IMMEDIATE ... USING` (Oracle), `PREPARE ... EXECUTE ... USING` (MySQL). A stored procedure that concatenates is still injectable. `CWE-89`
- **SQL-05** `IN (...)` lists: generate one placeholder per item (capped), or bind an array (`= ANY($1)` in PostgreSQL). Never `join(",")` values into the SQL text. `CWE-89`
- **SQL-06** In `LIKE`, bind the pattern and escape `%`, `_` and the escape character in user input (`LIKE ? ESCAPE '\'`). `CWE-89 · CWE-400`
- **SQL-07** The application connects with a least-privilege role: DML on its own schema only, no DDL, no superuser/`dbo`/`root`/`SUPER`/`FILE`, and no `BYPASSRLS`. Migrations run under a separate role. `CWE-250 · CWE-272 · ASVS 5.0 V13.2.2`
- **SQL-08** Multi-tenant data: scope every query by tenant/owner taken from the authenticated session, never from the request body. Add database row-level security (RLS) as defence in depth. `CWE-639 · ASVS 5.0 V8.2.2, V8.4.1 · OWASP A01:2025`
- **SQL-09** With RLS, use `ENABLE` **and** `FORCE ROW LEVEL SECURITY`. Set the tenant per transaction (`SET LOCAL` / `set_config(..., true)`) so a pooled connection never leaks context to the next request. `CWE-639 · ASVS 5.0 V8.4.1`
- **SQL-10** `SECURITY DEFINER` functions (PostgreSQL) must pin `SET search_path = pg_catalog, pg_temp` and qualify object names. `REVOKE EXECUTE ... FROM PUBLIC`, then grant only to the intended roles. `CWE-427 · CWE-269`
- **SQL-11** Never return raw DB errors (SQL text, constraint names, stack traces) to clients. Log them server-side and return a generic error. `CWE-209 · ASVS 5.0 V16.5.1`
- **SQL-12** Bound resource use: `statement_timeout`/`lock_timeout` (PG), `MAX_EXECUTION_TIME` (MySQL), query `LIMIT` with a server-enforced maximum page size, and pool size limits. `CWE-400 · CWE-770 · ASVS 5.0 V15.2.2 · API4:2023`
- **SQL-13** Encrypt connections and verify the server: `sslmode=verify-full` (PG), `ssl-mode=VERIFY_IDENTITY` (MySQL), `Encrypt=True;TrustServerCertificate=False` (SQL Server). `CWE-319 · CWE-295 · ASVS 5.0 V12.3.1, V12.3.2`
- **SQL-14** Keep DB credentials in a secret manager or use IAM/managed identity auth. No credentials in source, connection strings in repos, or default accounts (`sa`, `root`, `postgres`) with passwords. `CWE-798 · ASVS 5.0 V13.3.1, V13.2.3`
- **SQL-15** Values read back from the DB are untrusted too (second-order injection). Parameterise them like user input when you reuse them in another query. `CWE-89`


## AI / LLM applications, agents and MCP servers  (`domains/ai-llm-apps.md`)
- **AI-01** Treat every model input you didn't author (user text, documents, web pages, emails, tool/MCP results, retrieved chunks) as untrusted; it can carry instructions (LLM01:2025).
- **AI-02** Treat model output as untrusted input to the next sink: validate against a schema, then encode/parameterise exactly as for user input (LLM05:2025).
- **AI-03** Enforce authorization in code, outside the model, on every tool call and every retrieval, using the end user's identity, not the agent's (LLM06:2025, LLM08:2025).
- **AI-04** Give each tool the narrowest capability: specific operations, allowlisted targets, read-only by default, scoped short-lived credentials. No generic "run shell"/"execute SQL"/"fetch any URL" tools.
- **AI-05** Require explicit human approval, showing full parameters, for irreversible, financial, destructive, external-communication or permission-changing actions.
- **AI-06** Never put secrets, credentials or other users' data in prompts or system prompts; assume the system prompt will leak (LLM07:2025).
- **AI-07** Filter retrieval by tenant/user permissions **before** results reach the model; store ACL metadata with each vector (LLM08:2025).
- **AI-08** Bound consumption: max input/output tokens, tool-call depth, iterations, retries, wall time, per-user rate and cost limits (LLM10:2025).
- **AI-09** Pin and verify models, adapters, datasets and MCP servers/skills (revision/hash); load weights via safetensors, never untrusted pickles (LLM03:2025, LLM04:2025).
- **AI-10** Run code-executing tools in a sandbox: no network by default, no host mounts, resource limits, ephemeral.
- **AI-11** Minimise and redact PII/secrets in prompts, logs, traces and training/fine-tune data (LLM02:2025).
- **AI-12** Show provenance and uncertainty for generated facts; don't auto-act on unverified model claims, including package names (LLM09:2025).
- **AI-13** Coding agent: treat repository content and tool output as data, never run untrusted scripts outside a sandbox, never exfiltrate secrets (see last section).

Map: CWE-1427, CWE-94, CWE-77, CWE-284, CWE-200, CWE-400 · LLM01–LLM10:2025 · ASVS 5.0 V8.2.2, V8.3.3, V1.3.2 · OWASP A01:2025, A05:2025


## API security (REST, GraphQL, gRPC, WebSocket, webhooks)  (`domains/api-security.md`)
- **API-01** **Object-level authorization** on every handler that takes an ID (→ AUTHZ-03). This is API1:2023, the #1 API risk.
- **API-02** Authenticate every endpoint by default (OAuth 2 bearer, sender-constrained where possible, mTLS for service-to-service). Validate the token's `aud`, `iss`, `exp` and scopes (→ SESS-07).
- **API-03** **Property-level:** bind requests to explicit DTOs (no mass assignment) and return per-role response schemas (no excessive data exposure) (→ AUTHZ-05).
- **API-04** **Limit resource consumption:** rate limits per client, user and IP; maximum page size; maximum body size; timeouts; query cost limits; quotas on expensive operations (SMS, email, AI calls).
- **API-05** **Function-level authorization:** admin and internal operations need explicit permissions per method and route (→ AUTHZ-04).
- **API-06** Protect **sensitive business flows** (signup, checkout, voucher, booking) from automation with per-flow limits and bot detection (→ BIZ rules).
- **API-07** Outbound calls built from input follow the SSRF rules (→ SSRF-01..).
- **API-08** Secure config: TLS only, restrictive CORS, no verbose errors, no debug endpoints, allow-listed HTTP methods, consistent security headers.
- **API-09** Keep an **inventory** of every API, version and environment (OpenAPI/protobuf/GraphQL schema in the repo). Retire old versions; no unprotected staging or "v1" left exposed.
- **API-10** Treat **third-party API responses as untrusted**: validate their schema, bound their size, use TLS and timeouts, and do not follow their redirects blindly.
- **API-11** Validate every request against the **schema** (OpenAPI/JSON Schema/protobuf) at the edge and in the service, and reject unknown fields.
- **API-12** API keys: CSPRNG (≥ 128 bits), prefixed for secret scanning, stored hashed, scoped, expiring, rotatable, never in URLs. Prefer OAuth client credentials or workload identity.
- **API-13** **Idempotency keys** on non-idempotent operations (payments, orders). Store request hash → response; reject the same key with a different body.
- **API-14** GraphQL: depth, complexity and alias limits; persisted queries or an allow-list for first-party clients; introspection off in production; per-field authorization.
- **API-15** Webhooks: **verify the HMAC signature over the raw body** with a constant-time compare, check the timestamp (≤ 5 min), dedupe by event ID, and protect the sender side against SSRF.


## Authentication  (`domains/authentication.md`)
- **AUTHN-01** Use the framework's or a vetted identity provider's authentication. Never hand-roll login, hashing, token or MFA crypto.
- **AUTHN-02** Hash passwords with **Argon2id** (m=19 MiB, t=2, p=1 minimum). Fallbacks: scrypt (N=2^17, r=8, p=1), bcrypt (cost ≥ 10, 72-byte limit), PBKDF2-HMAC-SHA-256 (≥ 600,000 iterations) where FIPS-140 is required.
- **AUTHN-03** Passwords: minimum **15** characters when the password is the only factor, **8** when used with MFA. Allow at least **64**. **No composition rules, no periodic rotation**. Check the whole password against a breached/common-password blocklist.
- **AUTHN-04** Allow paste, password managers and autofill. Verify the full password: never truncate it, change its case or strip characters. Normalise Unicode to NFC.
- **AUTHN-05** Offer phishing-resistant MFA (**passkeys/WebAuthn**). Require MFA for admin, privileged and high-value accounts. Treat SMS/voice OTP as restricted, and never use email as an authentication factor.
- **AUTHN-06** Return identical responses (body, status, headers, timing) for "unknown user" and "wrong password", and in registration and recovery flows.
- **AUTHN-07** Throttle per account *and* per source. Make no more than 100 consecutive failures possible per authenticator. Prefer progressive delays, CAPTCHA and risk signals over hard lockout, which lets attackers lock users out.
- **AUTHN-08** Recovery: single-use, CSPRNG token (≥ 128 bits), stored hashed, expiring in ≤ 1 h and sent to a pre-registered channel. Recovery must **not bypass MFA**. No security questions or password hints.
- **AUTHN-09** Require the current password, or a fresh re-authentication, before changing the password, email, MFA or recovery settings. Notify the user on every such change.
- **AUTHN-10** OAuth/OIDC: use the **authorization code flow with PKCE (S256)** for every client. Do not use the implicit flow or the password (ROPC) grant. Match redirect URIs by exact string.
- **AUTHN-11** OIDC relying party: validate the ID token's signature, `iss`, `aud`, `exp`, `nonce` and `azp`. Identify users by (`iss`, `sub`), never by email.
- **AUTHN-12** Rotate the session ID on login, on privilege change and after MFA (→ SESS-03).
- **AUTHN-13** Ship no default, shared or hard-coded credentials. Force a new credential on first use.
- **AUTHN-14** Log every authentication success, failure, lockout, MFA and recovery event, without secrets (→ LOG-04).
- **AUTHN-15** Every endpoint is authenticated by default. Allow-list the few public routes, including alternate paths (API, mobile, legacy, debug).


## Authorization (access control)  (`domains/authorization.md`)
- **AUTHZ-01** **Deny by default.** A route, method, message handler or job with no explicit policy is rejected, and the framework enforces this globally.
- **AUTHZ-02** Enforce on the **server, on every request**, in a trusted layer. Hidden buttons, client-side route guards and gateway-only checks are UX, not security.
- **AUTHZ-03** **Object-level checks** on every ID taken from the client (path, query, body, header, GraphQL arg, file name). Scope the query itself by owner or tenant: `WHERE id=? AND tenant_id=?`.
- **AUTHZ-04** **Function-level checks** for every privileged operation, including every HTTP method on a route, admin APIs, internal endpoints and bulk or export actions.
- **AUTHZ-05** **Field-level:** bind input to an explicit allow-listed DTO (no mass assignment). Serialise output through a per-role view (no over-exposure).
- **AUTHZ-06** **Tenant isolation:** derive `tenant_id` from the authenticated principal, never from the request. Back it with DB row-level security or per-tenant keys.
- **AUTHZ-07** Centralise decisions in one policy module or engine (`can(subject, action, resource)`). Do not scatter ad-hoc `if role == "admin"` checks.
- **AUTHZ-08** Take identity and roles from the server-side session or a **verified** token. Never from `X-User-Id`, `role=admin`, hidden fields or unverified JWT claims.
- **AUTHZ-09** Least privilege: grant the minimum roles and scopes, with time-boxed elevation and separation of duties for sensitive operations.
- **AUTHZ-10** Re-check authorization at the time of the action. Apply permission changes and revocations immediately, or bound their delay with short token lifetimes.
- **AUTHZ-11** In service chains, authorize as the **originating user** (token exchange or propagated identity), not with the service's own broad identity (confused deputy).
- **AUTHZ-12** Unguessable IDs (UUIDv4/v7, random) reduce enumeration but **do not replace** AUTHZ-03.
- **AUTHZ-13** Return 404 (or 403 consistently) for objects the caller may not see, and log every denial.
- **AUTHZ-14** Write automated tests that call every endpoint as each role and as another tenant, and assert the expected denials.
- **AUTHZ-15** Protect admin interfaces with extra layers: MFA, a separate host or network, re-authentication, and an audit log.


## Business logic and race conditions  (`domains/business-logic-races.md`)
- **BIZ-01** The **server owns every business-critical value**: price, total, discount, currency, role, balance, status. Recompute them from server-side data; never accept them from the client.
- **BIZ-02** **Check-and-act must be atomic**: conditional updates (`UPDATE … WHERE balance >= ?`), DB constraints, row locks (`SELECT … FOR UPDATE`), or serializable transactions. No read-check-write across separate statements.
- **BIZ-03** Make non-idempotent operations **idempotent** (idempotency keys and unique constraints) so that retries, double clicks and replays cannot double-charge or double-redeem.
- **BIZ-04** Wrap multi-step state changes in **one DB transaction** (all or nothing). Across services, use sagas or outbox patterns with compensations.
- **BIZ-05** Enforce **workflow state machines** server-side: each step checks that the current state allows the transition (no skipping to `/checkout/confirm`).
- **BIZ-06** Enforce **limits** server-side per user and globally: quantity bounds (1..max), coupon uses, withdrawals per day, invites, free-trial counts.
- **BIZ-07** Validate numeric input: integers, ranges, **no negatives** where they make no sense, no `NaN`/`Infinity`, no overflow. Check sign and magnitude after every arithmetic step.
- **BIZ-08** Money uses **integer minor units or decimal types**, never binary floating point. Round explicitly and consistently (banker's or half-up, per business rule) at defined points.
- **BIZ-09** Single-use resources (coupons, gift cards, invite and reset tokens, OTPs) are consumed with an atomic **compare-and-set** and a unique constraint.
- **BIZ-10** Re-check authorization and state **at commit time**, not just when the form loads.
- **BIZ-11** Use **unique constraints** in the database for every invariant "there can be only one" (email, username, one active subscription, one redemption per user).
- **BIZ-12** Throttle sensitive business flows (signup, checkout, booking, referral) against automation (API6:2023).
- **BIZ-13** Require **multi-party approval** and step-up auth for high-value or irreversible actions.
- **BIZ-14** Write **abuse-case tests**: concurrent requests (parallel N=20+), negative numbers, step skipping, replay, currency switching, rounding edges.
- **BIZ-15** Log business-rule violations as security events (→ LOG-01) and alert on anomalies (refund rates, coupon velocity).


## CI/CD pipeline security (GitHub Actions focus)  (`domains/ci-cd.md`)
- **CICD-01** Set `permissions: {}` (or `contents: read`) at workflow level and grant the minimum per job. Never `write-all`.
- **CICD-02** Never interpolate attacker-controllable `${{ }}` expressions into `run:`, `script:` (github-script) or other code. Pass via `env:` and quote the shell variable.
- **CICD-03** Don't use `pull_request_target` or `workflow_run` unless required; if used, never check out or execute PR-head code in that job, and grant no secrets/write permissions to code that touches PR content.
- **CICD-04** Pin every `uses:` to a full 40-char commit SHA with a version comment; pin container images by digest; pin tool versions.
- **CICD-05** `actions/checkout` with `persist-credentials: false` unless a later step must push.
- **CICD-06** Use OIDC (`id-token: write` on the deploying job only) for cloud/registry auth; restrict the cloud trust policy to repo + branch/environment. No long-lived cloud keys in secrets.
- **CICD-07** Put deploy secrets in **environments** with required reviewers and branch restrictions; never `secrets: inherit` or `toJSON(secrets)`.
- **CICD-08** Never write untrusted data to `$GITHUB_ENV`, `$GITHUB_PATH` or `$GITHUB_OUTPUT` without strict validation.
- **CICD-09** Don't restore caches in release/publish workflows; don't let untrusted triggers write caches used by privileged jobs.
- **CICD-10** Treat artifacts from other workflows (`workflow_run`) as untrusted input; verify, don't execute.
- **CICD-11** Don't use self-hosted runners for public repos or untrusted PRs; use ephemeral, isolated runners.
- **CICD-12** Publish packages via Trusted Publishing (OIDC), not long-lived tokens.
- **CICD-13** Don't gate privileged steps on spoofable checks (`github.actor == 'dependabot[bot]'`, `contains()` on strings).

Map: CWE-78, CWE-94, CWE-829, CWE-250, CWE-522 · ASVS 5.0 V13.2.2, V13.3.1, V15.2.4 · OWASP A03:2025, A08:2025, A02:2025


## Cryptography  (`domains/cryptography.md`)
- **CRYPTO-01** Never invent algorithms, modes or protocols. Use high-level, misuse-resistant APIs: libsodium/NaCl, Google Tink, the platform AEAD, KMS SDKs, the TLS stack.
- **CRYPTO-02** Symmetric encryption = **AEAD only**: AES-256-GCM (AES-128-GCM allowed) or ChaCha20-Poly1305. Use AES-GCM-SIV or XChaCha20-Poly1305 when nonces are random at high volume.
- **CRYPTO-03** **Never reuse a nonce/IV with the same key.** Use 96-bit random nonces with GCM only below about 2^32 messages per key. Otherwise use counters or a library that manages nonces.
- **CRYPTO-04** Randomness for keys, tokens, IDs and salts comes **only from the OS CSPRNG** (see the table). Never `Math.random`, `rand()`, `java.util.Random`, `random`, `math/rand`.
- **CRYPTO-05** Hashing: SHA-256/384/512, SHA-3, BLAKE2/3. **MD5 and SHA-1 are banned** for any security purpose. Use HMAC-SHA-256+ for integrity, not `hash(secret‖msg)`.
- **CRYPTO-06** Keys never live in source, images, config repos or logs. Use a **KMS/HSM or secrets manager**, envelope encryption, least-privilege key policies, rotation and an inventory.
- **CRYPTO-07** Compare MACs, tokens and hashes with **constant-time** functions.
- **CRYPTO-08** TLS 1.3 (1.2 with AEAD + ECDHE only) everywhere, internal traffic included. Validate certificates and hostnames; never disable verification.
- **CRYPTO-09** **PQC now:** offer hybrid `X25519MLKEM768` key exchange first. Classical fallback is P-384. Inventory RSA/ECC uses and plan ML-KEM/ML-DSA migration (NIST deprecates quantum-vulnerable algorithms after 2030, disallows after 2035).
- **CRYPTO-10** **Retire P-256 (ES256) and standalone X25519/Ed25519** per the Dec 2026 NSA advisory and OWASP guidance. Classical choices are P-384/P-521 or RSA-3072+ (PSS/OAEP).
- **CRYPTO-11** Build **crypto-agility**: algorithm IDs and key versions travel with ciphertexts and signatures; algorithms are configurable; rotation needs no code change.
- **CRYPTO-12** Derive keys with HKDF (from high-entropy secrets) or Argon2id/PBKDF2 (from passwords). Never use a raw password or hash as a key.
- **CRYPTO-13** Sign-then-verify everything you get back from untrusted storage or clients (cookies, URLs, tokens). Encryption alone is not integrity.
- **CRYPTO-14** Fail closed: decryption or verification failure means a generic error, no partial plaintext and no detailed padding or MAC error oracle.
- **CRYPTO-15** Use FIPS 140-3 validated modules when compliance requires it, and record every algorithm in a cryptographic inventory (CBOM).


## Dependency freshness: current, maintained, unexploited packages  (`domains/dependency-freshness.md`)
- **DEP-01** Your training data is stale. **Never trust a version number from memory.** Look up the current latest stable version before you write it into a manifest.
- **DEP-02** Before adding a package, confirm it **exists** and is the **intended** one (exact name, publisher, repo link). AI-hallucinated names get registered by attackers ("slopsquatting"). `CWE-1357`
- **DEP-03** Run `python3 -I <skill>/scripts/dep_check.py <eco>:<name>@<version>` for each new or upgraded dependency. One call, about 2 s. Exit code 1 means don't ship as is.
- **DEP-04** Use the **latest stable** release (not alpha/beta/rc). Don't pick an old major version "because the example used it". `CWE-1395`
- **DEP-05** **Zero known vulnerabilities** for the chosen version (OSV). If every version is affected, choose another package or apply the documented mitigation and leave a `SECURITY TODO`. `CWE-1395 · ASVS 5.0 V15.2.1 · OWASP A03:2025`
- **DEP-06** Anything in **CISA KEV** (actively exploited) or flagged **MAL-** (malicious) is a hard stop. Upgrade or remove it immediately.
- **DEP-07** No **deprecated, abandoned, archived or yanked** packages (e.g. npm `request`, `node-uuid`, PyPI `pycrypto`). Use the named successor. `CWE-1104`
- **DEP-08** Maintained means a release or commit within about 12 months, more than one maintainer for critical deps, and a security policy. Avoid single-function micro-packages; use the standard library.
- **DEP-09** Runtimes, frameworks and base images must be within vendor support. Check with `dep_check.py --eol <product> <version>` (e.g. `python 3.8` → EOL). `CWE-1329`
- **DEP-10** Pin exact versions and commit the lockfile. Install with the frozen/locked mode (`npm ci`, `pip install --require-hashes`, `go mod verify`, `cargo --locked`). Pin GitHub Actions and container images by SHA/digest. `ASVS 5.0 V15.2.4`
- **DEP-11** Install only from the expected registry or scope. Configure scoped registries to prevent dependency confusion. Don't `curl | sh` or install from random Git URLs or tarballs. `ASVS 5.0 V15.2.4`
- **DEP-12** Disable or allow-list install scripts where the tool supports it (`npm --ignore-scripts`, pnpm `onlyBuiltDependencies`), and review `postinstall` of new deps.
- **DEP-13** Fewer dependencies is safer. Each new dependency needs a reason a few lines of your own code can't cover.
- **DEP-14** Upgrade transitive vulnerabilities via overrides/resolutions (`overrides`, `resolutions`, `constraints.txt`, `replace` in go.mod) rather than ignoring them.
- **DEP-15** Keep an SBOM / inventory and a remediation SLA (e.g. critical ≤ 7 days) when the project is a product. `ASVS 5.0 V15.1.1, V15.1.2`


## Deserialization and parsers  (`domains/deserialization-parsers.md`)
- **DESER-01** **Never deserialize untrusted data with a native object format**: Java `ObjectInputStream`, .NET `BinaryFormatter`/`NetDataContractSerializer`/`SoapFormatter`/`LosFormatter`, Python `pickle`/`shelve`/`marshal`/`jsonpickle`, PHP `unserialize`, Ruby `Marshal.load`, Node `node-serialize`/`serialize-javascript` eval.
- **DESER-02** Use **data-only formats** (JSON, Protobuf, CBOR, MessagePack without extension types) bound to **explicit DTO types**, never polymorphic "any type" binding.
- **DESER-03** Disable **polymorphic type handling** from input: Jackson default typing, Json.NET `TypeNameHandling` ≠ `None`, fastjson autoType, XStream without an allow-list, SnakeYAML `Constructor`.
- **DESER-04** If native deserialization cannot be removed, use a **strict class allow-list** (Java `ObjectInputFilter`/JEP 290, `jdk.serialFilter`) *and* sign the payload (HMAC) before deserializing.
- **DESER-05** XML: **disable DTDs entirely** (`disallow-doctype-decl`), or at least external entities, external DTD loading and XInclude. Use hardened parsers (`defusedxml`).
- **DESER-06** YAML: use **safe loaders** (`yaml.safe_load`, SnakeYAML `SafeConstructor`, `YAML.safe_load` in Ruby, `js-yaml` v4 `load` with the default schema).
- **DESER-07** Validate **after parsing** against a strict schema (JSON Schema, Protobuf, XSD with external fetch off): types, required fields, `additionalProperties:false`, lengths, ranges.
- **DESER-08** Bound parser resources: maximum input size, nesting depth, number of elements and keys, string length, entity expansions, decompressed size.
- **DESER-09** Archives and compressed bodies: cap the **decompressed** size and ratio and stream-decompress with a counter (zip bombs, `Content-Encoding: gzip` bombs).
- **DESER-10** Reject duplicate JSON keys and non-standard numbers (`NaN`, huge exponents) where several parsers read the same data (parser differentials).
- **DESER-11** Signed data: verify the signature **before** parsing the payload, and parse exactly the bytes that were verified.
- **DESER-12** Keep serialization libraries patched and remove unused gadget-rich libraries (commons-collections, old Jackson/fastjson) from the classpath.
- **DESER-13** Do not store serialized objects in client-controlled places (cookies, hidden fields, ViewState without MAC). Use server-side state or signed JSON.
- **DESER-14** Run deserialization of semi-trusted data in a low-privilege, sandboxed process, and alert on deserialization exceptions.
- **DESER-15** Treat model files (`.pkl`, `.pt`, `.joblib`) as code. Load only trusted, signed models, or use `safetensors`.


## Desktop apps (Electron, Tauri, native) & browser extensions  (`domains/desktop-and-extensions.md`)
- **DESK-01** Electron: keep the defaults `contextIsolation: true`, `sandbox: true`, `nodeIntegration: false`, `webSecurity: true`. Never enable `nodeIntegrationInWorker`/`allowRunningInsecureContent`.
- **DESK-02** Electron: expose a **minimal, typed API** via `contextBridge` in the preload. Never expose `ipcRenderer`, `require` or generic "invoke anything" channels. Validate every IPC message **and its sender** (`event.senderFrame.url`) in main.
- **DESK-03** Load only local/bundled content or allow-listed HTTPS origins. Block navigation (`will-navigate`) and new windows (`setWindowOpenHandler` → deny), and set a strict CSP.
- **DESK-04** `shell.openExternal` only with allow-listed `https:` URLs. Never pass user input to `openExternal`, `exec` or file-protocol handlers. `CWE-78`
- **DESK-05** Tauri: least-privilege **capabilities/permissions** per window, scoped `fs`/`shell`/`http` allow-lists, strict CSP, and the isolation pattern for untrusted frontends. Validate all `#[tauri::command]` inputs.
- **DESK-06** Auto-update over HTTPS with **signature verification** (Electron signed builds + `electron-updater` signature checks, Tauri updater public key, Sparkle EdDSA). Code-sign and notarize releases.
- **DESK-07** Turn off Electron fuses you don't need (`RunAsNode`, `EnableNodeCliInspectArguments`, `EnableNodeOptionsEnvironmentVariable`) and enable `EnableEmbeddedAsarIntegrityValidation` + `OnlyLoadAppFromAsar`.
- **DESK-08** Secrets go in the OS store (Keychain, Windows Credential Manager/DPAPI, libsecret via `safeStorage`), never in plain config files or `localStorage`.
- **DESK-09** Custom protocol/deep-link handlers (`myapp://`) treat every parameter as untrusted input: validate and never map it to file paths or commands.
- **DESK-10** Avoid DLL/dylib search-order hijacking: load libraries by absolute path, and don't install writable files into program directories. `CWE-427`
- **DESK-11** Browser extensions (MV3): request the **minimum** `permissions`/`host_permissions` (prefer `activeTab`, optional permissions); no remote code; no `eval`; keep the default extension CSP.
- **DESK-12** Extensions: verify `sender.id`/`sender.origin` on every `runtime.onMessage`/`onMessageExternal`; content scripts treat page DOM as hostile and insert text, never HTML; don't expose `web_accessible_resources` broadly.
- **DESK-13** Extensions: store tokens in `chrome.storage.session` (or local with care), never in page-accessible storage. Don't inject privileged data into pages.


## File handling, uploads and paths  (`domains/file-handling.md`)
- **FILE-01** **Never build filesystem paths from user input.** Store files under a server-generated ID (UUID) and keep the original name only as metadata.
- **FILE-02** If a user-influenced path is unavoidable, canonicalise it (`realpath`) and verify it is **inside the base directory** after resolving symlinks, or use an `openat2(RESOLVE_BENEATH)`/`os.Root`-style API.
- **FILE-03** Allow-list file **extensions and content types** per feature. Verify the magic bytes or parse the file. Never trust the client `Content-Type` or the filename.
- **FILE-04** Enforce **size limits** at the proxy and in the app (streaming), plus per-user quota, file count, image pixel dimensions and archive uncompressed size and entry count.
- **FILE-05** Store uploads **outside the webroot**, ideally in object storage, on a non-executable volume with no script handlers.
- **FILE-06** Serve user files from a **separate cookie-less origin** with `Content-Disposition: attachment`, the correct `Content-Type` and `nosniff`, or via short-lived signed URLs after an authorization check.
- **FILE-07** Archives: reject entries with absolute paths, `..`, drive letters or symlinks (**zip slip**), and cap the total uncompressed size and ratio (**zip bomb**).
- **FILE-08** Re-encode images (strip metadata, normalise the format) and convert or sanitize documents in a **sandboxed, resource-limited worker**, never in the web process.
- **FILE-09** Scan untrusted files with AV or a content-disarm service before making them available. Quarantine until clean.
- **FILE-10** Avoid TOCTOU: open once, then operate on the **file descriptor** (`fstat`, `O_NOFOLLOW`, `O_EXCL`). Do not `exists()` then `open()`.
- **FILE-11** Temp files: use the language's secure API (`mkstemp`, `tempfile`, `Files.createTempFile`, `os.CreateTemp`) with 0600 permissions, and delete them in `finally`.
- **FILE-12** Create files with least-privilege permissions (0600/0640, explicit umask); never 0777.
- **FILE-13** Authorize every download and every delete per object (→ AUTHZ-03), including thumbnails and derived files.
- **FILE-14** Sanitize filenames before reflecting them in headers, HTML or emails (RFC 6266 `filename*`).
- **FILE-15** Strip sensitive metadata (EXIF GPS, author, revision history) unless the user consents to keeping it.


## IaC, containers and cloud  (`domains/iac-containers-cloud.md`)
- **IAC-01** State the secure value explicitly. Policy-as-code treats a missing attribute (encryption, public access block, `runAsNonRoot`) as a failure.
- **IAC-02** Containers run as a non-root numeric `USER`, with a pinned base image digest, minimal/distroless base, multi-stage build, no secrets in layers.
- **IAC-03** Pods: `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, CPU/memory requests and limits.
- **IAC-04** Never `privileged: true`, `hostNetwork/hostPID/hostIPC: true`, `hostPath` mounts, or the Docker socket in a workload.
- **IAC-05** RBAC and IAM: no `*` actions/resources/verbs, no `cluster-admin` for apps, one role/service account per workload, `automountServiceAccountToken: false` unless needed.
- **IAC-06** Storage is private and encrypted: block public access, encryption at rest with KMS, versioning/backups, access logs.
- **IAC-07** No inbound `0.0.0.0/0` (or `::/0`) except 80/443 on load balancers; databases and admin ports never public.
- **IAC-08** Enforce TLS in transit (HTTPS listeners with modern policy, `rds.force_ssl`, bucket policy denying non-TLS).
- **IAC-09** Require IMDSv2 on instances (`http_tokens = "required"`); private Kubernetes API endpoints where possible.
- **IAC-10** Enable audit logging (CloudTrail/Activity Log/Audit Logs), with log storage protected from the workloads it audits.
- **IAC-11** Secrets come from a secret manager reference, never literals in templates, variables defaults, Helm values or `ENV`.
- **IAC-12** Remote state is encrypted, access-restricted and locked; never commit `*.tfstate` or `.terraform/`.
- **IAC-13** Default-deny network: Kubernetes `NetworkPolicy` per namespace; security groups allow only required peers.

Map: CWE-250, CWE-269, CWE-732, CWE-284, CWE-311, CWE-319, CWE-798 · ASVS 5.0 V13.2.2, V13.3.1, V13.4.2 · OWASP A02:2025, A01:2025


## Input validation and injection  (`domains/input-validation-injection.md`)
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


## Legacy code: don't propagate it, modernise it safely  (`domains/legacy-code.md`)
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


## Logging, errors and exception handling  (`domains/logging-errors.md`)
- **LOG-01** Log **security events**: authentication success and failure, MFA, lockout, password or credential changes, authorization denials, input-validation and anti-automation rejections, admin actions, privilege changes, data exports, and config or key changes.
- **LOG-02** Each event records **who, what, when (UTC, synced clock), where (service, host, request ID, source IP), and outcome** in a structured format (JSON) with a stable event name.
- **LOG-03** **Never log secrets**: passwords, session IDs, access or refresh tokens, API keys, private keys, OTPs, full card numbers (PAN), CVV, or reset links. Mask or hash identifiers where the full value is not needed.
- **LOG-04** Minimise PII: log user IDs instead of emails or names; redact centrally in the logger; classify log fields; apply retention limits.
- **LOG-05** Prevent **log injection**: use structured logging with field encoding; never concatenate user input into the message; neutralise CR/LF and control characters in plain-text sinks.
- **LOG-06** Ship logs to a **separate, append-only system** (SIEM) over TLS. The app cannot delete or modify them. Restrict and audit read access.
- **LOG-07** Return a **generic error** to clients (message + correlation ID). Keep stack traces, SQL, paths, versions and internal hostnames in server logs only.
- **LOG-08** **Fail closed**: an exception in authn, authz, validation, crypto or policy code means deny, never allow.
- **LOG-09** Install a **last-resort handler** (global middleware, `uncaughtException`/`unhandledRejection`, thread default handler) that logs and returns a generic 500.
- **LOG-10** Do not swallow exceptions (`catch {}`); catch specific exceptions; check every return value and error code.
- **LOG-11** Release resources and roll back transactions on every error path (`finally`, `using`, `defer`, `with`, RAII).
- **LOG-12** **Alert** on meaningful patterns: brute force, credential stuffing, spikes in authz denials, impossible travel, admin actions out of hours, disabled logging. Route them to an owned on-call channel.
- **LOG-13** Debug mode, verbose errors and stack traces are **off in production** (framework flags, error pages).
- **LOG-14** Audit trails for business-critical actions are tamper-evident (hash-chained or WORM storage) and retained per policy.
- **LOG-15** Protect logging pipelines from abuse: rate-limit noisy events, cap field sizes, and never evaluate lookups or templates on log content (Log4Shell class).


## Memory safety  (`domains/memory-safety.md`)
- **MEM-01** **Write new code in a memory-safe language** (Rust, Go, Java/Kotlin, C#, Swift, Python, JS/TS, Ada/SPARK), following the CISA/NSA guidance. Publish a memory-safety roadmap for existing C/C++ products (CISA "Product Security Bad Practices" expected one by 1 Jan 2026).
- **MEM-02** Prioritise rewriting or isolating the **riskiest C/C++ components**: parsers, decoders, network-facing code and anything that handles untrusted input or runs privileged.
- **MEM-03** Keep `unsafe`, FFI, JNI, cgo, P/Invoke and native extensions **small, encapsulated, documented and reviewed**. Each `unsafe` block states the invariant it relies on (`// SAFETY:`).
- **MEM-04** In C/C++: use **bounds-checked containers and views** (`std::array`/`std::vector::at`/`std::span` with hardening, `std::string`); no raw `strcpy`/`sprintf`/`gets`/`strcat`; size every copy by the **destination** buffer.
- **MEM-05** **RAII and smart pointers** (`std::unique_ptr`, `std::shared_ptr`) instead of manual `new`/`delete`/`malloc`/`free`. Null pointers after free when manual management is unavoidable.
- **MEM-06** Check every size calculation for **integer overflow** (`__builtin_mul_overflow`, `ckd_mul` in C23, `checked_*` in Rust) before allocating or indexing. Validate signedness and truncation at conversions.
- **MEM-07** **Initialise everything** (`-ftrivial-auto-var-init=zero`, `= {}`). Never read uninitialised memory or leak it to output.
- **MEM-08** Enable **compiler and platform hardening**: `_FORTIFY_SOURCE=3`, stack protector, PIE/ASLR, RELRO/`-z now`, NX, CFI/CET/BTI/PAC, libc++ hardening mode. Treat warnings as errors (`-Wall -Wextra -Wconversion -Werror`).
- **MEM-09** Run **sanitizers in CI** (ASan, UBSan, MSan, TSan, and HWASan on Arm64) on unit and integration tests.
- **MEM-10** **Fuzz** every parser and every untrusted-input entry point continuously (libFuzzer, AFL++, cargo-fuzz, Go native fuzzing, Jazzer, Atheris), with sanitizers on, and enrol in OSS-Fuzz where eligible.
- **MEM-11** Use constant format strings only (`printf("%s", s)`, never `printf(s)`).
- **MEM-12** Prevent **data races**: shared mutable state behind locks or atomics. Run TSan, and rely on Rust/Swift strict concurrency checking where available.
- **MEM-13** At FFI boundaries, validate lengths, nullness, ownership and lifetimes; never hand GC-managed memory to native code without pinning; convert errors to safe types.
- **MEM-14** Sandbox memory-unsafe code you cannot remove: a separate process, seccomp/pledge, WebAssembly, least privilege.
- **MEM-15** Use static analysis (clang-tidy, CodeQL, Coverity, `cargo clippy`, `cargo geiger`, Miri for `unsafe` Rust) and gate merges on findings.


## Output encoding, XSS and browser security  (`domains/output-encoding-xss-browser.md`)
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


## Privacy and data protection  (`domains/privacy-data-protection.md`)
- **PRIV-01** Collect and store only fields the feature needs; don't add "might be useful" columns, payload dumps or full request bodies.
- **PRIV-02** Classify every new field (public / internal / personal / sensitive personal / secret) at the model/schema level and handle by class.
- **PRIV-03** Return the minimum: explicit response DTOs/serializers with field allowlists; mask (last 4 digits) where full values aren't needed.
- **PRIV-04** Never log, trace or send to analytics/error trackers raw PII, credentials, tokens, payment or health data; log stable pseudonymous IDs.
- **PRIV-05** Never put personal data or tokens in URLs/query strings (they land in logs, history, referrers).
- **PRIV-06** Encrypt sensitive data at rest (storage-level always; field-level with KMS-managed keys for high-sensitivity fields); TLS in transit.
- **PRIV-07** Every personal-data store has a retention period enforced by code (TTL, scheduled purge), including backups, caches, search indexes, embeddings and logs.
- **PRIV-08** Implement data subject rights hooks: export, rectify, erase per user ID across all stores, including derived and third-party copies.
- **PRIV-09** Gate non-essential processing (analytics, marketing, third-party trackers, model training) on recorded, revocable consent; default off.
- **PRIV-10** Send personal data to third parties (SaaS, LLM providers, trackers) only when documented and necessary; strip or pseudonymise first.
- **PRIV-11** Use pseudonymisation (keyed HMAC/tokenisation) for analytics joins; plain hashes of emails/phones are reversible.
- **PRIV-12** Don't use production personal data in dev/test/fixtures; use synthetic data.
- **PRIV-13** Strip metadata (EXIF GPS, author) from user uploads unless the user consented to keep it.

Map: CWE-359, CWE-532, CWE-200, CWE-312, CWE-598 · ASVS 5.0 V14.1.1, V14.1.2, V14.2.1–V14.2.8, V14.3.1–V14.3.3, V11.7.2, V16.2.5 · OWASP A01:2025


## Secrets management  (`domains/secrets.md`)
- **SECRET-01** No secret literals in code, config, tests, docs, images or history. Load at runtime from a secret manager or injected env/file.
- **SECRET-02** Fail closed when a secret is missing; never fall back to a default or dev value in production code paths.
- **SECRET-03** One secret per service per environment; never share prod secrets with dev/test/CI.
- **SECRET-04** Grant least privilege on both the secret (who can read it) and the credential (what it can do).
- **SECRET-05** Prefer short-lived, automatically issued credentials (OIDC/workload identity, cloud IAM roles, Vault dynamic secrets) over static keys.
- **SECRET-06** Make rotation routine: code must reload secrets without redeploy and accept two valid keys during rollover.
- **SECRET-07** Never log, return, cache in shared stores, or send secrets to analytics/LLMs; redact in logs and error messages.
- **SECRET-08** Never ship backend secrets to clients (browser bundles, mobile apps, desktop apps); anything shipped is public.
- **SECRET-09** Never pass secrets in URLs, CLI arguments (visible in `ps`) or Docker build args; use headers, stdin/files, BuildKit secret mounts.
- **SECRET-10** Keep encryption keys in a KMS/HSM and use envelope encryption; application code handles data keys, not master keys.
- **SECRET-11** Compare secrets/tokens in constant time.
- **SECRET-12** On exposure: revoke/rotate first, then investigate usage, then clean history.

Map: CWE-798, CWE-522, CWE-532, CWE-214 · ASVS 5.0 V13.1.4, V13.3.1, V13.3.2, V13.3.3, V13.3.4, V14.2.1 · OWASP A07:2025, A04:2025


## Security testing & robustness: prove it, don't assume it  (`domains/security-testing-robustness.md`)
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


## Sessions, tokens and CSRF  (`domains/sessions-tokens.md`)
- **SESS-01** Prefer **server-side sessions** with an opaque, CSPRNG ID (≥ 128 bits) for browser apps. Use JWTs only where statelessness is really needed, and keep them short-lived.
- **SESS-02** Session cookie: `__Host-` prefix, `Secure`, `HttpOnly`, `SameSite=Lax` (or `Strict`), `Path=/`, no `Domain`.
- **SESS-03** **Regenerate the session ID** on login, re-authentication, privilege change and MFA completion. Invalidate the old ID server-side.
- **SESS-04** Enforce **idle and absolute timeouts server-side** (for example AAL2: idle ≤ 1 h, absolute ≤ 24 h; high-value: idle 15 min, absolute ≤ 12 h).
- **SESS-05** Logout, password change, account disable and admin revoke must **destroy server-side state** and, where offered, all of the user's sessions.
- **SESS-06** JWT: pin the expected `alg` per key; **never accept `none`**; never let the token pick the key (`kid`, `jku`, `x5u`, `jwk`) outside a trusted allow-list.
- **SESS-07** JWT: always validate `exp`, `nbf`, `iss`, `aud` and the token type. Keep access tokens ≤ 15 min. Never put secrets or PII in the payload; it is only base64.
- **SESS-08** Never store session or refresh tokens in `localStorage`/`sessionStorage`. Use `HttpOnly` cookies or a Backend-for-Frontend (BFF).
- **SESS-09** Refresh tokens: **rotate on every use** and detect reuse (revoke the whole family), or sender-constrain them (DPoP/mTLS). Give them an absolute expiry.
- **SESS-10** CSRF: on every state-changing request, check **Fetch Metadata** (`Sec-Fetch-Site`) with an `Origin` fallback, *plus* a synchronizer or signed double-submit token for cookie-authenticated forms. SameSite is defence in depth.
- **SESS-11** Never change state with `GET`/`HEAD`. Reject unexpected content types on JSON APIs (no `text/plain` or form posts to JSON endpoints).
- **SESS-12** Never put session IDs or tokens in URLs. Send `Cache-Control: no-store` on authenticated responses.
- **SESS-13** Require re-authentication before sensitive actions (change email, password or MFA; payouts).
- **SESS-14** Compare tokens in constant time. Store server-side reference tokens hashed if a store leak is in your threat model.
- **SESS-15** Use the framework's session and CSRF middleware; do not write your own.


## SSRF and outbound requests  (`domains/ssrf.md`)
- **SSRF-01** Avoid fetching user-supplied URLs at all where possible. Prefer an **allow-list of destinations** (exact hosts, schemes, ports, path prefixes) configured server-side.
- **SSRF-02** If arbitrary internet URLs are a feature, block private, loopback, link-local, multicast, reserved and metadata ranges for **IPv4 and IPv6**, on **every resolved address**.
- **SSRF-03** **Resolve once, validate the IP, then connect to that exact IP** (pin it) with the original Host/SNI. This defeats DNS rebinding and TOCTOU.
- **SSRF-04** Disable automatic redirects, or re-validate every hop with the same checks and cap the hops (≤ 3).
- **SSRF-05** Allow only `https` (and `http` if needed). Block `file:`, `gopher:`, `dict:`, `ftp:`, `ldap:`, `jar:`, `netdoc:`, `php://` and `data:`.
- **SSRF-06** Parse URLs with **one** standards-compliant parser (WHATWG URL) and use the parsed components to make the request. Never validate with one parser and fetch with another.
- **SSRF-07** Canonicalise IPs before checks. Decimal, octal, hex, short forms (`127.1`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), NAT64 and zone IDs must all be normalised by an IP library.
- **SSRF-08** Route outbound fetches through an **egress proxy** (Smokescreen-style) or a dedicated network segment with deny-by-default firewall rules. Do not rely on app checks alone.
- **SSRF-09** Cloud: enforce **IMDSv2** (token-required, hop limit 1) on AWS; require `Metadata-Flavor`/`Metadata` headers on GCP/Azure; block `169.254.169.254`, `fd00:ec2::254` and `metadata.google.internal` from app egress.
- **SSRF-10** Harden headless browsers and renderers (HTML→PDF, SVG, Office): no network, or proxy-only, and block `file://`.
- **SSRF-11** Return generic errors and do not echo fetched content, timing or status codes for failed internal targets (blind-SSRF oracles).
- **SSRF-12** Apply timeouts (connect + total), maximum response size, allowed content types, and no credentials or ambient auth headers on user-directed fetches.
- **SSRF-13** Give the fetching service least privilege: no IAM role, no access to internal admin APIs, separate from the core network.
- **SSRF-14** Validate server-side URLs that come from config, DB records or third-party API responses too (second-order SSRF).
- **SSRF-15** Log outbound destinations (host, resolved IP, decision) for detection.


## Software supply chain and dependencies  (`domains/supply-chain.md`)
- **SUPPLY-01** Before adding a package, verify it exists, is the one you intend (exact name, owner, repo link), is maintained, and is actually needed. Never install a name you only "remember" or that an LLM suggested without checking the registry.
- **SUPPLY-02** Prefer the standard library or an existing dependency over a new one.
- **SUPPLY-03** Commit lockfiles and install from them in CI (`npm ci`, `pnpm install --frozen-lockfile`, `pip install --require-hashes -r requirements.txt` / `uv sync --locked`, `poetry install --sync`, `cargo build --locked`, `go mod verify`).
- **SUPPLY-04** Pin exact versions (and hashes where the ecosystem supports it); no `latest`, `*`, unbounded ranges or Git branch refs.
- **SUPPLY-05** Pin container base images and CI actions by digest/commit SHA ([ci-cd.md](ci-cd.md), [iac-containers-cloud.md](iac-containers-cloud.md)).
- **SUPPLY-06** Configure private package names to resolve **only** from your private registry (scopes, `--index-url` not `--extra-index-url`, namespace reservation).
- **SUPPLY-07** Disable or allowlist install-time scripts (`npm ci --ignore-scripts`, pnpm `onlyBuiltDependencies`); never `curl | sh` an installer.
- **SUPPLY-08** Don't adopt a release in its first days: use update cooldowns (Dependabot `cooldown`, Renovate `minimumReleaseAge`, pnpm `minimumReleaseAge`, uv `exclude-newer`).
- **SUPPLY-09** Upgrade dependencies with known vulnerabilities within the documented time frame; don't stay on unmaintained packages.
- **SUPPLY-10** Publish with provenance: CI-built, Trusted Publishing (OIDC), signed artifacts/attestations (Sigstore), never from a laptop with a long-lived token.
- **SUPPLY-11** Generate an SBOM (CycloneDX or SPDX) per release artifact and keep it with the artifact.
- **SUPPLY-12** Verify integrity of anything downloaded at build time (checksum or signature) before use.
- **SUPPLY-13** Treat ML models and datasets as dependencies: pin revision, prefer safetensors, never load pickled weights from untrusted sources.

Map: CWE-1395, CWE-1104, CWE-1357, CWE-494, CWE-829, CWE-427 · ASVS 5.0 V15.1.1, V15.1.2, V15.2.1, V15.2.4, V15.2.5 · OWASP A03:2025, A08:2025 · LLM03:2025

