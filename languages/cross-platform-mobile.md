# Cross-platform mobile secure coding (React Native, Flutter, Ionic/Capacitor, Kotlin Multiplatform)

Scope: shared-code mobile frameworks. Native platform rules still apply — see [ios-swift.md](ios-swift.md) and [android.md](android.md). Aligned with OWASP MASVS v2 / MASTG.

## TL;DR rules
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

## Dangerous APIs → safe alternatives

| Don't (insecure) | Do (secure) | Why / CWE |
|---|---|---|
| RN `AsyncStorage.setItem('token', t)` | `Keychain.setGenericPassword('u', t, { accessible: ACCESSIBLE.WHEN_UNLOCKED_THIS_DEVICE_ONLY, service: 'auth' })` | cleartext file/DB · CWE-312 |
| Expo `SecureStore.setItemAsync(k, v)` with defaults for high-value secrets | `{ keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY, requireAuthentication: true }` | backup migration · CWE-922 |
| Flutter `SharedPreferences.setString('jwt', t)` | `FlutterSecureStorage().write(key:, value:, iOptions: IOSOptions(accessibility: KeychainAccessibility.first_unlock_this_device))` | cleartext XML/plist · CWE-312 |
| Ionic `localStorage` / `@capacitor/preferences` for tokens | Keychain/Keystore secure-storage plugin or Ionic Identity Vault | WebView storage readable · CWE-312 |
| KMP `multiplatform-settings` default `Settings()` for secrets | `expect/actual` wrapper: iOS `KeychainSettings`/Security, Android Keystore+Tink | not encrypted · CWE-312 |
| `const API_SECRET = '…'` / `react-native-config` / `--dart-define=SECRET=…` | Backend-issued short-lived token; restrict public keys by bundle ID/cert | extractable · CWE-798 |
| `if (await LocalAuthentication.authenticateAsync()).success) login()` | Read a biometric-protected Keychain/Keystore item; server verifies resulting token/signature | hookable bool · CWE-603 |
| CodePush/live update without signing | Expo Updates code signing (`codeSigningCertificate`), CodePush `CodePushPublicKey`, signed bundles in Capgo/Appflow | code injection · CWE-494 |
| `HttpClient()..badCertificateCallback = (c, h, p) => true` | Default validation; pinning via `SecurityContext(withTrustedRoots: false)` + pinned CA, or native NSC | MITM · CWE-295 |
| `<WebView originWhitelist={['*']} source={{ uri: deepLinkUrl }} />` | `originWhitelist={['https://app.example.com']}` + `onShouldStartLoadWithRequest` allowlist | arbitrary origin gets bridge · CWE-942 |
| `onMessage={e => eval(e.nativeEvent.data)}` / dispatch any action | Check `e.nativeEvent.url` origin, `JSON.parse`, validate schema, allowlisted actions | bridge abuse · CWE-749 |
| `injectJavaScript(\`setUser('${name}')\`)` | `postMessage(JSON.stringify({type:'user', name}))` | JS injection · CWE-79 |
| Flutter `controller.setJavaScriptMode(JavaScriptMode.unrestricted)` for any URL | Unrestricted only for app-owned origin; `NavigationDelegate(onNavigationRequest:)` allowlist | XSS → channel · CWE-749 |
| Capacitor `server: { url: 'http://192.168…', cleartext: true }` in release | Remove `server.url`; `cleartext: false`; `android.allowMixedContent: false` | remote code load · CWE-494 |
| Cordova `<access origin="*"/>`, `<allow-navigation href="*"/>` | Exact origins; strict CSP `<meta http-equiv="Content-Security-Policy">` | any site gets plugins · CWE-942 |
| `MethodChannel` handler `File(call.arguments['path']).readAsBytes()` | Fixed operations; resolve path under app dir; validate types | path traversal · CWE-22 |
| `Linking.openURL(route.params.url)` | Allowlist scheme+host via `new URL()` exact match | open redirect · CWE-601 |
| `console.log(response)` / `debugPrint(token)` in release | `babel-plugin-transform-remove-console`; `kReleaseMode` guards; redacting logger | logcat/syslog leak · CWE-532 |

## Platform specifics

### React Native / Expo
- Secure storage: `react-native-keychain` (`accessControl: BIOMETRY_CURRENT_SET`, `securityLevel: SECURE_HARDWARE` on Android) or `expo-secure-store`. MMKV only with an encryption key held in Keychain/Keystore, and not for top-tier secrets.
- JS bundle / Hermes bytecode is trivially decompiled — business rules and authorization belong on the server.
- `react-native-webview`: set `originWhitelist`, `onShouldStartLoadWithRequest`, `javaScriptEnabled` only when needed, `allowFileAccess={false}`, `allowFileAccessFromFileURLs={false}`, `allowUniversalAccessFromFileURLs={false}`, `mixedContentMode="never"`, `webviewDebuggingEnabled={__DEV__}`. Don't use `injectedJavaScriptBeforeContentLoaded` to inject tokens into third-party pages.
- Deep links: React Navigation / Expo Router `linking.config` maps paths → screens; every screen reached by link must treat params as untrusted and re-check auth.
- OAuth: `expo-auth-session`/`react-native-app-auth` (system browser + PKCE). Never a WebView login.
- OTA: Microsoft App Center (hosted CodePush) is retired — self-host only with signing enabled; with EAS Update enable code signing and keep the private key offline/CI-secret. OTA may not change the app's primary purpose (store policies).
- Pinning: `react-native-ssl-public-key-pinning` (TrustKit/OkHttp) or native NSC/`NSPinnedDomains`; always ≥2 pins.
- Release: no Flipper, `__DEV__` false, Hermes enabled, Android R8 on, `android:usesCleartextTraffic` not set to true (RN dev template sets it in debug manifest only — keep it there).

### Flutter
- `flutter_secure_storage`: use the current major; set `IOSOptions(accessibility: KeychainAccessibility.first_unlock_this_device)` (or `unlocked_this_device`); review Android options — older versions relied on deprecated `EncryptedSharedPreferences`.
- `local_auth` returns a bool only — for login, bind to a Keystore/Keychain key (e.g. `biometric_storage` or a native MethodChannel implementing the iOS/Android patterns).
- Platform channels: validate `call.arguments` type and range on the native side; return errors, don't throw raw exceptions with internals.
- `webview_flutter`: `NavigationDelegate(onNavigationRequest:)` allowlist; `addJavaScriptChannel` only for trusted origin — validate `JavaScriptMessage.message` as untrusted JSON; Android `setAllowFileAccess(false)`.
- Deep links: Flutter's built-in deep linking pushes paths into the router — define an explicit `go_router` route table with `redirect` for auth; reject unknown paths.
- Release: `flutter build apk|appbundle|ipa --release --obfuscate --split-debug-info=build/symbols` (keep symbols private); `kDebugMode` guards for debug-only features; no `--dart-define` secrets.
- TLS: never `badCertificateCallback` returning `true`; for pinning prefer native config or `SecurityContext` with only the pinned CA, plus a backup.

### Ionic / Capacitor / Cordova
- The app is a WebView: XSS = full native plugin access. Apply strict CSP (`default-src 'self'; script-src 'self'; connect-src https://api.example.com`), no `unsafe-eval`, sanitize with Angular/React defaults, never `bypassSecurityTrustHtml` on untrusted data.
- `capacitor.config.ts` release: no `server.url`, `server.cleartext: false`, `server.allowNavigation` minimal or absent, `android.allowMixedContent: false`, `android.webContentsDebuggingEnabled: false`, `ios.limitsNavigationsToAppBoundDomains: true` where possible.
- Storage: `@capacitor/preferences` = `UserDefaults`/`SharedPreferences` (cleartext). Use a Keychain/Keystore secure-storage plugin or Ionic Identity Vault. Don't keep tokens in `localStorage`/IndexedDB.
- Custom plugins: validate `call.getString(...)` etc. natively; reject unknown keys; no file paths/URLs from JS without allowlist.
- Cordova: remove `cordova-plugin-whitelist` wildcards; `<allow-intent>` only for `tel:`, `mailto:`, known https hosts; update `cordova-android`/`cordova-ios` to supported versions.
- Live updates (Appflow, Capgo, etc.): require signed bundles/end-to-end encryption and channel pinning.

### Kotlin Multiplatform / Compose Multiplatform
- Put secret storage behind `expect class SecureStore` with `actual` implementations using iOS Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`) and Android Keystore + Tink. Shared `commonMain` code must never fall back to plain settings files.
- Ktor: Android engine OkHttp with `CertificatePinner`; Darwin engine `handleChallenge`/`CertificatePinner` — never a trust-all challenge handler. `Logging` plugin `level = LogLevel.NONE` in release and `sanitizeHeader { it == HttpHeaders.Authorization }`.
- `kotlinx.serialization`: decode into concrete types; for polymorphism register an explicit `SerializersModule`; `ignoreUnknownKeys` is fine, `isLenient` avoid for security-relevant payloads.
- Crypto in common code: use platform crypto via `actual` (CryptoKit/CommonCrypto vs JCA/Tink) or a vetted KMP library (e.g. cryptography-kotlin); never hand-roll primitives.

## What scanners flag (write code that passes)
MobSF (analyzes the built APK/IPA, including bundled JS/`www`), semgrep JS/TS/Dart rules, `eslint-plugin-security`, Android Lint on the host app, `npm audit`/`osv-scanner`:
- Don't write hardcoded keys, tokens, Firebase admin creds or private URLs in JS/Dart/TS or `.env` committed to the bundle (MobSF secret/regex hits in `index.android.bundle`, `main.jsbundle`, `assets/public`, `libapp.so` strings).
- Don't write `AsyncStorage`/`localStorage`/`SharedPreferences` writes with `token|password|secret` keys.
- Don't write `eval`, `new Function`, `setTimeout(string)`, `dangerouslySetInnerHTML`, `innerHTML =`, `bypassSecurityTrust*` with dynamic data.
- Don't write `rejectUnauthorized: false`, `badCertificateCallback => true`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, trust-all OkHttp/URLSession code in native modules.
- Don't write `http://` endpoints, `usesCleartextTraffic="true"`, `NSAllowsArbitraryLoads` (templates often add these for dev — remove for release).
- Don't write WebView props `originWhitelist={['*']}`, `allowUniversalAccessFromFileURLs`, `mixedContentMode="always"`, `webviewDebuggingEnabled` true in release.
- Don't write `Math.random()`/`Random()` for tokens — use `crypto.getRandomValues` (RN via `react-native-get-random-values`/`expo-crypto`), Dart `Random.secure()`.
- Don't write `console.log`/`print` of responses, tokens, PII.
- Don't ship `debuggable`, `get-task-allow`, Flipper, or `server.url` (MobSF manifest/entitlement/binary checks still apply to the host app).

## Build & release hygiene
- Commit lockfiles (`package-lock.json`/`yarn.lock`/`pnpm-lock.yaml`, `pubspec.lock`, `Podfile.lock`, Gradle lock/verification metadata); install with `npm ci`/`flutter pub get --enforce-lockfile`.
- Review new native plugins like native code: they get every app permission and entitlement. Prefer maintained, widely used packages; remove unused plugins and their permissions.
- Generate config per environment at build time; release builds must point only at production HTTPS endpoints.
- OTA: sign updates in CI with a key separate from store signing; enforce runtime version/fingerprint matching so JS can't target incompatible native code; keep a rollback path.
- Hermes/obfuscation on; upload source maps/symbols privately; never ship `.map` files in the bundle.
- Run MobSF on final APK/AAB/IPA, plus semgrep/ESLint/`dart analyze` in CI; fail on secrets or TLS-bypass findings.
- Enforce minimum app version server-side and via store update prompts (`MASVS-CODE-2`).

## Secure snippets

**React Native: secure token storage + biometric-gated read**
```ts
import * as Keychain from 'react-native-keychain';
export const saveRefresh = (t: string) => Keychain.setGenericPassword('refresh', t, {
  service: 'com.example.auth',
  accessible: Keychain.ACCESSIBLE.WHEN_PASSCODE_SET_THIS_DEVICE_ONLY,
  accessControl: Keychain.ACCESS_CONTROL.BIOMETRY_CURRENT_SET,
  securityLevel: Keychain.SECURITY_LEVEL.SECURE_HARDWARE,
});
export async function loadRefresh(): Promise<string | null> {
  const c = await Keychain.getGenericPassword({ service: 'com.example.auth',
    authenticationPrompt: { title: 'Unlock' } });    // OS prompt; the secret is the proof
  return c ? c.password : null;
}
```

**React Native WebView: origin-locked bridge**
```tsx
const ORIGIN = 'https://app.example.com';
<WebView source={{ uri: `${ORIGIN}/help` }} originWhitelist={[ORIGIN]}
  onShouldStartLoadWithRequest={r => new URL(r.url).origin === ORIGIN}
  allowFileAccess={false} allowFileAccessFromFileURLs={false}
  allowUniversalAccessFromFileURLs={false} mixedContentMode="never"
  webviewDebuggingEnabled={__DEV__}
  onMessage={e => {
    if (new URL(e.nativeEvent.url).origin !== ORIGIN) return;
    const m = safeParse(e.nativeEvent.data);              // JSON + schema check
    if (m?.type === 'openOrder' && /^\d{1,12}$/.test(m.id)) nav.navigate('Order', { id: m.id });
  }} />
```

**Flutter: secure storage + no TLS bypass**
```dart
const storage = FlutterSecureStorage(
  iOptions: IOSOptions(accessibility: KeychainAccessibility.first_unlock_this_device),
);
await storage.write(key: 'refresh_token', value: token);
// TLS: default HttpClient validates; NEVER set badCertificateCallback to return true.
final client = HttpClient()..connectionTimeout = const Duration(seconds: 15);
```

**Flutter: validated deep link route**
```dart
GoRoute(path: '/orders/:id', redirect: (ctx, st) {
  final id = st.pathParameters['id'] ?? '';
  if (!RegExp(r'^\d{1,12}$').hasMatch(id)) return '/';
  return auth.isLoggedIn ? null : '/login?next=/orders/$id';
}, builder: (ctx, st) => OrderPage(id: st.pathParameters['id']!)),
```

**Capacitor release config**
```ts
const config: CapacitorConfig = {
  appId: 'com.example.app', appName: 'Example', webDir: 'dist',
  server: { androidScheme: 'https', cleartext: false },          // no server.url in release
  android: { allowMixedContent: false, webContentsDebuggingEnabled: false },
  ios: { limitsNavigationsToAppBoundDomains: true },
};
```

**Expo Updates code signing (app.json excerpt)**
```json
{ "expo": { "updates": {
  "url": "https://u.expo.dev/<project-id>",
  "codeSigningCertificate": "./certs/certificate.pem",
  "codeSigningMetadata": { "keyid": "main", "alg": "rsa-v1_5-sha256" } } } }
```

**KMP: expect/actual secure store**
```kotlin
// commonMain
expect class SecureStore { fun put(key: String, value: ByteArray); fun get(key: String): ByteArray? }
// androidMain: Keystore-wrapped Tink Aead (see android.md AND-08)
// iosMain: SecItemAdd with kSecAttrAccessibleWhenUnlockedThisDeviceOnly (see ios-swift.md IOS-01)
```

## References
- `../vendor/owasp-masvs/controls/` — MASVS-STORAGE-1/2, MASVS-AUTH-2, MASVS-NETWORK-1/2, MASVS-PLATFORM-1..3, MASVS-CODE-2..4, MASVS-RESILIENCE-1..3
- `../vendor/owasp-mastg/best-practices/` — MASTG-BEST-0002, 0014, 0022, 0023, 0029, 0035, 0036, 0058, 0070, 0072
- `../vendor/owasp-cheatsheets/cheatsheets/Mobile_Application_Security_Cheat_Sheet.md` · `../vendor/owasp-cheatsheets/cheatsheets/Pinning_Cheat_Sheet.md` · `../vendor/owasp-cheatsheets/cheatsheets/React_Security_Cheat_Sheet.md`
- https://mas.owasp.org/MASVS/ · https://mas.owasp.org/MASTG/
- React Native: https://reactnative.dev/docs/security · https://github.com/react-native-webview/react-native-webview/blob/master/docs/Reference.md
- Expo: https://docs.expo.dev/versions/latest/sdk/securestore/ · https://docs.expo.dev/eas-update/code-signing/
- Flutter: https://docs.flutter.dev/security · https://docs.flutter.dev/deployment/obfuscate · https://pub.dev/packages/flutter_secure_storage
- Capacitor: https://capacitorjs.com/docs/guides/security · https://capacitorjs.com/docs/config
- Kotlin Multiplatform / Ktor: https://ktor.io/docs/client-engines.html
