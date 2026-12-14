# iOS / Swift secure coding

Scope: iOS/iPadOS apps in Swift (UIKit/SwiftUI, Foundation, Security, CryptoKit, WebKit). Aligned with OWASP MASVS v2 / MASTG.

## TL;DR rules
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

## Dangerous APIs → safe alternatives

| Don't (insecure) | Do (secure) | Why / CWE |
|---|---|---|
| `UserDefaults.standard.set(token, forKey:)` | `SecItemAdd` with `kSecClassGenericPassword` + `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` | plist is cleartext, backed up · CWE-312 |
| `kSecAttrAccessibleAlways*` / `AfterFirstUnlock` (non-`ThisDeviceOnly`) | `…WhenUnlockedThisDeviceOnly` / `…WhenPasscodeSetThisDeviceOnly` | migrates via backup, readable when locked · CWE-922 |
| `data.write(to:)` with no options | `data.write(to:, options: [.atomic, .completeFileProtection])` | default class `completeUntilFirstUserAuthentication` · CWE-311 |
| `LAContext().evaluatePolicy(...) { ok, _ in if ok { login() } }` | Keychain item / SE key with `SecAccessControlCreateWithFlags(..., .biometryCurrentSet, ...)` | bool is hookable · CWE-603 |
| `completionHandler(.useCredential, URLCredential(trust:))` without evaluation | `SecTrustEvaluateWithError` → then pin compare → else `.cancelAuthenticationChallenge` | trust-all · CWE-295 |
| `NSAllowsArbitraryLoads = YES` | Per-domain `NSExceptionDomains` only if unavoidable; fix the server | cleartext/weak TLS · CWE-319 |
| `UIWebView` | `WKWebView` | deprecated, no process isolation · CWE-749 |
| `webView.configuration.preferences.setValue(true, forKey: "allowFileAccessFromFileURLs")` | `loadFileURL(_:allowingReadAccessTo:)` scoped to one subdirectory | local file exfiltration · CWE-200 |
| `evaluateJavaScript("f('\(userInput)')")` | `callAsyncJavaScript(_:arguments:in:contentWorld:)` with `arguments` | JS injection · CWE-79 |
| `NSKeyedUnarchiver.unarchiveObject(with:)` | `unarchivedObject(ofClass:from:)` / `Codable` | object injection · CWE-502 |
| `UIPasteboard.general.string = otp` | `setItems(_, options: [.localOnly: true, .expirationDate: …])` | Universal Clipboard leak · CWE-200 |
| `print("token=\(token)")` / `NSLog` | `logger.debug("auth ok \(userID, privacy: .private(mask: .hash))")` | logs readable via sysdiagnose · CWE-532 |
| `CC_MD5`, `kCCOptionECBMode`, `kCCAlgorithmDES` | `SHA256`, `AES.GCM`, `ChaChaPoly` (CryptoKit) | broken crypto · CWE-327 |
| `arc4random()` / `rand()` for tokens/keys | `SecRandomCopyBytes` / `SymmetricKey(size: .bits256)` | predictable · CWE-338 |
| `if url.absoluteString.contains("myapp.com")` | `URLComponents` + exact `host ==` / `scheme == "https"` allowlist | host spoofing · CWE-939 |

## Platform specifics

### Keychain & Data Protection (`MASVS-STORAGE-1`, `MASVS-STORAGE-2`)
- Pick accessibility by need: foreground-only → `WhenUnlockedThisDeviceOnly`; background refresh → `AfterFirstUnlockThisDeviceOnly`; must vanish if passcode removed → `WhenPasscodeSetThisDeviceOnly`.
- Keychain items survive app deletion: on first launch after (re)install (flag in `UserDefaults`), wipe your own Keychain items.
- Share secrets with extensions via a dedicated `keychain-access-groups` group, not App Group `UserDefaults`/files (`MASTG-BEST-0068`). Files in App Group containers still need `.completeFileProtection`.
- Set the `com.apple.developer.default-data-protection` entitlement to `NSFileProtectionComplete` so new files default to class A.
- Large sensitive blobs: encrypt with a CryptoKit key stored in Keychain (`ThisDeviceOnly`), decrypt only into memory. `NSURLIsExcludedFromBackupKey` is a hint, not a guarantee (`MASTG-BEST-0023`).
- Clear sensitive caches: `URLCache.shared.removeAllCachedResponses()` on logout; use `URLSessionConfiguration.ephemeral` for sensitive API calls; set `Cache-Control: no-store` server-side.

### Network (`MASVS-NETWORK-1`, `MASVS-NETWORK-2`)
- ATS only covers URL Loading System; with Network.framework / sockets, set TLS ≥ 1.2 explicitly (`MASTG-BEST-0043`). iOS 26+ enforces TLS 1.2 minimum for `URLSession`/Network.
- Pin with `NSPinnedDomains` (`NSPinnedLeafIdentities` / `NSPinnedCAIdentities`, `SPKI-SHA256-BASE64`) — declarative, also covers `WKWebView`. Always ship ≥1 backup pin; pin intermediate/CA SPKI rather than leaf when rotation is frequent. See `../vendor/owasp-cheatsheets/cheatsheets/Pinning_Cheat_Sheet.md`.
- Never disable hostname checks in a custom delegate; never compare whole-certificate DER bytes only (breaks on renewal) — compare SPKI hash.

### Local authentication (`MASVS-AUTH-2`, `MASVS-AUTH-3`)
- `.biometryCurrentSet` invalidates the item when fingerprints/faces change; `.biometryAny` does not — use `CurrentSet` for high-value items.
- `.userPresence` / `.devicePasscode` allow passcode fallback; choose deliberately per risk.
- Server-side sessions: the biometric-unlocked secret should be a refresh token or a signing key whose signature the server verifies — the server decides, not the UI.
- `LAContext.evaluatedPolicyDomainState` (domain state) can detect enrollment changes, but it is advisory; binding via access control is the real control.

### WebView (`MASVS-PLATFORM-2`)
- Disable JS when not needed: `WKWebpagePreferences().allowsContentJavaScript = false`.
- Restrict navigation in `webView(_:decidePolicyFor:decisionHandler:)` to an https host allowlist; open everything else in `SFSafariViewController`/Safari. Consider `WKAppBoundDomains` + `limitsNavigationsToAppBoundDomains = true`.
- Bridges: expose narrow handlers, prefer `WKScriptMessageHandlerWithReply` (`MASTG-BEST-0062`), inject DOM scripts into a separate `WKContentWorld` (`MASTG-BEST-0061`), check `message.frameInfo.isMainFrame` and `securityOrigin.host`.
- `isInspectable = false` in release (iOS 16.4+ default false — don't set it true unconditionally).
- Use `ASWebAuthenticationSession` for OAuth/OIDC, never an embedded `WKWebView` login (RFC 8252).
- Render password/PIN entry natively, not in web content (`MASTG-BEST-0059`, `MASTG-BEST-0060`).

### IPC: URL schemes, Universal Links, pasteboard (`MASVS-PLATFORM-1`)
- Custom schemes are claimable by any app: never receive OAuth codes over them without PKCE; don't trust `sourceApplication` (nil across teams) for authorization (`MASTG-BEST-0055`).
- Universal Links: `applinks:` in Associated Domains; still validate path and query — the link can come from anywhere.
- Actions triggered by a link (payments, account changes, settings) require an in-app confirmation step.
- Third-party keyboards: block via `application(_:shouldAllowExtensionPointIdentifier:)` returning `false` for `.keyboard` in high-risk apps (`MASTG-BEST-0069`).

### UI leakage (`MASVS-PLATFORM-3`)
- On `sceneWillResignActive` / `scenePhase == .inactive`, overlay a privacy view so the app-switcher snapshot hides data; remove on `didBecomeActive`.
- Observe `UIScreen.capturedDidChangeNotification` (or `sceneCaptureState`) to blur sensitive screens while recording/mirroring.
- Notifications: don't put OTPs/balances in push payload body for lock screen; use `Notification Service Extension` to fetch, or set `hiddenPreviewsBodyPlaceholder`.

### Privacy (`MASVS-PRIVACY-1..4`)
- `PrivacyInfo.xcprivacy`: declare `NSPrivacyAccessedAPITypes` with approved reasons (e.g. `UserDefaults`, file timestamps, system boot time, disk space), `NSPrivacyTracking`, `NSPrivacyTrackingDomains`, `NSPrivacyCollectedDataTypes`. Third-party SDKs must ship their own signed manifests.
- Ask for permissions just-in-time with clear purpose strings; prefer `PHPickerViewController` (no photo permission) and approximate location.
- Use `ATTrackingManager` before any tracking; respect denial.

### Resilience (`MASVS-RESILIENCE-1..4`)
- App Attest: `generateKey` → `attestKey(_:clientDataHash:)` once (server verifies attestation chain, App ID, counter) → `generateAssertion` per sensitive request with server nonce. Handle `isSupported == false` with a risk-based fallback (DeviceCheck / step-up), not hard failure.
- Jailbreak/debugger/hook detection (`MASTG-BEST-0074`, `MASTG-BEST-0048`): report signals to the server; respond proportionally; never rely on them to protect secrets.

## What scanners flag (write code that passes)
MobSF (iOS static: plist, binary, Swift/ObjC source), mobsfscan/semgrep iOS rules, Xcode static analyzer:
- Don't write `NSAllowsArbitraryLoads`, `NSAllowsArbitraryLoadsInWebContent`, `NSExceptionAllowsInsecureHTTPLoads`, or `NSExceptionMinimumTLSVersion` < `TLSv1.2`.
- Don't write `kSecAttrAccessibleAlways`, `kSecAttrAccessibleAlwaysThisDeviceOnly`, or Keychain adds without `kSecAttrAccessible`.
- Don't write `UserDefaults` keys named `password|token|secret|pin|apiKey`.
- Don't write `UIWebView`, `allowFileAccessFromFileURLs`, `allowUniversalAccessFromFileURLs`, `javaScriptEnabled = true` paired with remote/untrusted URLs.
- Don't write `.useCredential` without `SecTrustEvaluateWithError`, or `kSecTrustResultProceed` shortcuts.
- Don't write `NSLog`/`print` with sensitive variables, or `privacy: .public` on user data.
- Don't write `CC_MD5`, `CC_SHA1` (for security), `kCCOptionECBMode`, `kCCAlgorithmDES`, `rand()`, `random()`, `arc4random()` for secrets.
- Don't write hardcoded keys/IVs (`let key = "…"`, `Data([0x01, …])` as key), hardcoded URLs with `http://`.
- Don't write `unarchiveObject(with:)`, `NSCoding` without `NSSecureCoding`.
- Don't write `strcpy`, `sprintf`, `gets`, `malloc` without bounds in ObjC/C code — MobSF reports banned/insecure C APIs.
- Binary checks MobSF expects: PIE, stack canaries, ARC, no `get-task-allow` in release entitlements, symbols stripped.

## Build & release hygiene
- Release configuration: `DEBUG` flag off, `SWIFT_ACTIVE_COMPILATION_CONDITIONS` without `DEBUG`, strip debug symbols (`STRIP_INSTALLED_PRODUCT = YES`, `DEPLOYMENT_POSTPROCESSING = YES`), upload dSYMs privately.
- Wrap debug menus, test endpoints and verbose logging in `#if DEBUG`; verify the release archive doesn't contain them.
- Entitlements: release must not contain `get-task-allow`; remove unused entitlements/capabilities (`MASTG-BEST-0051`).
- Set the deployment target to a supported iOS version (`MASVS-CODE-1`); enforce minimum app version server-side (`MASVS-CODE-2`).
- Pin SPM/CocoaPods dependencies (`Package.resolved`, `Podfile.lock` committed); scan with OSV/Dependabot; check SDK privacy manifests and signatures (`MASVS-CODE-3`).
- Keep secrets out of the repo and `.xcconfig`; inject per-environment non-secret config at build time; fetch real secrets from the backend after authentication.
- Run MobSF on the release `.ipa` in CI; fail on high-severity findings.

## Secure snippets

**Keychain write (device-bound, biometric-protected)**
```swift
func storeSecret(_ secret: Data, account: String, requireBiometry: Bool) throws {
    var error: Unmanaged<CFError>?
    let flags: SecAccessControlCreateFlags = requireBiometry ? [.biometryCurrentSet] : []
    guard let access = SecAccessControlCreateWithFlags(nil,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, flags, &error) else {
        throw error!.takeRetainedValue() as Error
    }
    let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                               kSecAttrService as String: "com.example.auth",
                               kSecAttrAccount as String: account]
    SecItemDelete(base as CFDictionary)
    var add = base
    add[kSecValueData as String] = secret
    add[kSecAttrAccessControl as String] = access
    let status = SecItemAdd(add as CFDictionary, nil)
    guard status == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
}
```

**Keychain read (the biometric prompt IS the read — no bool gate)**
```swift
func readSecret(account: String, reason: String) throws -> Data {
    let ctx = LAContext()
    ctx.localizedReason = reason
    let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                            kSecAttrService as String: "com.example.auth",
                            kSecAttrAccount as String: account,
                            kSecReturnData as String: true,
                            kSecUseAuthenticationContext as String: ctx]
    var out: CFTypeRef?
    let status = SecItemCopyMatching(q as CFDictionary, &out)
    guard status == errSecSuccess, let data = out as? Data else {
        throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }
    return data
}
```

**Secure Enclave signing key (private key never leaves SE)**
```swift
import CryptoKit
let access = SecAccessControlCreateWithFlags(nil,
    kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], nil)!
let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
// Persist key.dataRepresentation (an encrypted SE handle) in the Keychain.
// Register key.publicKey.derRepresentation with the server; sign server challenges:
let sig = try key.signature(for: serverChallenge)
```

**AEAD file encryption with Data Protection**
```swift
let key = SymmetricKey(size: .bits256)            // store via storeSecret(...)
let sealed = try AES.GCM.seal(plaintext, using: key)
try sealed.combined!.write(to: url, options: [.atomic, .completeFileProtection])
let opened = try AES.GCM.open(AES.GCM.SealedBox(combined: Data(contentsOf: url)), using: key)
```

**Pinning via Info.plist (`NSPinnedDomains`)**
```xml
<key>NSAppTransportSecurity</key><dict>
  <key>NSPinnedDomains</key><dict>
    <key>api.example.com</key><dict>
      <key>NSIncludesSubdomains</key><false/>
      <key>NSPinnedCAIdentities</key><array>
        <dict><key>SPKI-SHA256-BASE64</key><string>PRIMARY_CA_SPKI_HASH=</string></dict>
        <dict><key>SPKI-SHA256-BASE64</key><string>BACKUP_CA_SPKI_HASH=</string></dict>
      </array></dict></dict></dict>
```

**Custom trust handling (only if you must)**
```swift
func urlSession(_ s: URLSession, didReceive ch: URLAuthenticationChallenge,
                completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
    guard ch.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
          let trust = ch.protectionSpace.serverTrust,
          SecTrustEvaluateWithError(trust, nil),          // full chain + hostname
          spkiPinMatches(trust) else {                    // your SPKI-SHA256 compare
        return completionHandler(.cancelAuthenticationChallenge, nil)
    }
    completionHandler(.useCredential, URLCredential(trust: trust))
}
```

**Universal Link / URL scheme handler**
```swift
func handle(_ url: URL) -> Route? {
    guard let c = URLComponents(url: url, resolvingAgainstBaseURL: false),
          (c.scheme == "https" && c.host == "app.example.com") || c.scheme == "exampleapp",
          c.path == "/orders",
          let id = c.queryItems?.first(where: { $0.name == "id" })?.value,
          id.range(of: #"^[0-9]{1,12}$"#, options: .regularExpression) != nil
    else { return nil }                       // reject unknown routes silently
    return .order(id: id)                     // screen re-checks auth & ownership server-side
}
```

**WKWebView hardened setup**
```swift
let cfg = WKWebViewConfiguration()
cfg.defaultWebpagePreferences.allowsContentJavaScript = false   // enable only for trusted origin
cfg.limitsNavigationsToAppBoundDomains = true                   // + WKAppBoundDomains in Info.plist
cfg.websiteDataStore = .nonPersistent()                         // no lingering cookies/cache
let web = WKWebView(frame: .zero, configuration: cfg)
// WKNavigationDelegate: allow only https + allowlisted hosts, else .cancel and open externally.
```

**Logging and pasteboard**
```swift
let log = Logger(subsystem: "com.example.app", category: "auth")
log.info("login ok for \(userID, privacy: .private(mask: .hash))")   // never log tokens at all
UIPasteboard.general.setItems([[UTType.plainText.identifier: otp]],
    options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)])
```

## References
- `../vendor/owasp-masvs/controls/` — MASVS-STORAGE-1/2, MASVS-CRYPTO-1/2, MASVS-AUTH-1..3, MASVS-NETWORK-1/2, MASVS-PLATFORM-1..3, MASVS-CODE-1..4, MASVS-RESILIENCE-1..4, MASVS-PRIVACY-1..4
- `../vendor/owasp-mastg/best-practices/` — MASTG-BEST-0022, 0023, 0024, 0025, 0026, 0029, 0032, 0033, 0034, 0042, 0043, 0044, 0045, 0048, 0051, 0053, 0054, 0055, 0058–0062, 0064, 0065, 0067, 0068, 0069, 0072, 0073, 0074
- `../vendor/owasp-mastg/tests-beta/ios/`
- `../vendor/owasp-cheatsheets/cheatsheets/Mobile_Application_Security_Cheat_Sheet.md`
- `../vendor/owasp-cheatsheets/cheatsheets/Pinning_Cheat_Sheet.md`
- https://mas.owasp.org/MASVS/ · https://mas.owasp.org/MASTG/
- Apple: https://developer.apple.com/documentation/security/keychain_services · https://support.apple.com/guide/security/welcome/web (Data Protection, Secure Enclave)
- Apple: https://developer.apple.com/documentation/security/preventing-insecure-network-connections · https://developer.apple.com/news/?id=g9ejcf8y (Identity Pinning / `NSPinnedDomains`)
- Apple: https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity (App Attest)
- Apple: https://developer.apple.com/documentation/bundleresources/privacy-manifest-files
- Apple: https://developer.apple.com/documentation/os/logging/generating-log-messages-from-your-code
