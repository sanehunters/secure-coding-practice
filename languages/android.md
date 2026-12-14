# Android (Kotlin/Java) secure coding

Scope: Android apps in Kotlin/Java (Views/Compose, AndroidX, Keystore, WebView, IPC, manifest). Aligned with OWASP MASVS v2 / MASTG.

## TL;DR rules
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

## Dangerous APIs → safe alternatives

| Don't (insecure) | Do (secure) | Why / CWE |
|---|---|---|
| `startActivity(intent.getParcelableExtra("next"))` | Map an allowlisted action string to an explicit `Intent(this, X::class.java)`; or `IntentSanitizer.Builder()…build().sanitizeByFiltering(i)` | intent redirection to private components · CWE-940 |
| `PendingIntent.getActivity(ctx, 0, Intent("ACTION"), FLAG_MUTABLE)` | Explicit intent + `FLAG_IMMUTABLE` | hijack/modify by receiver · CWE-927 |
| `sendBroadcast(Intent("com.x.TOKEN").putExtra("t", tok))` | Explicit `setPackage(packageName)` or in-process `Flow`/`LiveData` | any app receives it · CWE-927 |
| `registerReceiver(r, filter)` (no flag) | `ContextCompat.registerReceiver(ctx, r, f, ContextCompat.RECEIVER_NOT_EXPORTED)` | spoofed broadcasts · CWE-925 |
| `db.rawQuery("… WHERE id=" + sel, null)` in a provider | `query(…, "id=?", arrayOf(id), …)`; `SQLiteQueryBuilder` with `setStrict(true)` + `setProjectionMap` | SQLi · CWE-89 |
| `File(baseDir, uri.lastPathSegment)` in `openFile` | `canonicalFile` + `startsWith(base.canonicalPath + File.separator)` | path traversal · CWE-22 |
| `<root-path>` / `<external-path path=".">` in FileProvider XML | `<files-path name="exports" path="exports/"/>` | over-broad sharing · CWE-22 |
| `Uri.fromFile(f)` shared to other apps | `FileProvider.getUriForFile(...)` + grant flag | `FileUriExposedException`, leaks paths |
| `settings.allowUniversalAccessFromFileURLs = true` | Leave default `false`; `WebViewAssetLoader` (`https://appassets.androidplatform.net/…`) | file → any-origin read · CWE-200 |
| `addJavascriptInterface(obj, "Android")` on remote content | `WebViewCompat.addWebMessageListener(wv, "bridge", setOf("https://app.example.com"), l)` | every frame can call it · CWE-749 |
| `onReceivedSslError { h, _, _ -> h.proceed() }` | `handler.cancel()` (default) | MITM · CWE-295 |
| `X509TrustManager` with empty `checkServerTrusted` / `HostnameVerifier { _, _ -> true }` | Platform default + Network Security Config / OkHttp `CertificatePinner` | MITM · CWE-295 |
| `getSharedPreferences(...).putString("token", t)` | Keystore-wrapped Tink AEAD; DataStore + `AeadSerializer` | cleartext XML · CWE-312 |
| `MODE_WORLD_READABLE`, `getExternalFilesDir()` for secrets | `filesDir`/`noBackupFilesDir` + encryption | other apps read · CWE-922 |
| `Cipher.getInstance("AES")` / `"AES/ECB/…"`, `"DES"`, `MD5` | `"AES/GCM/NoPadding"` (Keystore-generated IV) or Tink `AEAD` | ECB/weak · CWE-327 · MASTG-BEST-0005 · MASTG-BEST-0009 |
| `java.util.Random` / `Math.random()` for tokens | `SecureRandom()` (no seed) | predictable · CWE-338 · MASTG-BEST-0001 |
| `BiometricPrompt.authenticate(info)` (no `CryptoObject`) → unlock | `authenticate(info, CryptoObject(cipher))` and use the cipher result | hookable callback · CWE-603 |
| `setUserAuthenticationValidityDurationSeconds(300)` | `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` | time-window reuse |
| `ObjectInputStream.readObject()` on IPC/network data | `kotlinx.serialization`/Moshi with typed models | deserialization · CWE-502 |
| `DexClassLoader` / `System.load` from external storage | Ship code in the APK/AAB; Play Feature Delivery | code injection · CWE-494 |

## Platform specifics

### Manifest & components (`MASVS-PLATFORM-1`)
- Android 12+ requires explicit `exported` on components with `<intent-filter>`; an intent filter is **not** access control. If only internal, drop the filter and use explicit intents.
- Custom permissions: `protectionLevel="signature"`; `normal`/`dangerous` give no real boundary. Define permissions in the app that owns them.
- Android 14+: implicit intents are only delivered to exported components; Android 16 adds default hardening against intent redirection — don't opt out with `Intent.removeLaunchSecurityProtection()` without review.
- In exported activities, use `getCallingActivity()`/`getCallingPackage()` only as a hint; authorize with permissions, not caller package names.
- Use `getParcelableExtra(name, Clazz::class.java)` (API 33+ / `IntentCompat`) — typed extraction; catch `BadParcelableException`/`RuntimeException` from malformed extras.
- Results from `startActivityForResult`/`ActivityResultContracts`: treat returned `Uri` as hostile — only accept `content://`, sanitize `DISPLAY_NAME` with `File(name).name`, write into `filesDir`/`cacheDir` (`MASTG-BEST-0057`).

### WebView (`MASVS-PLATFORM-2`)
- `WebViewClient.shouldOverrideUrlLoading`: allow only `https` + allowlisted hosts; open others via `CustomTabsIntent`. Use Custom Tabs (not WebView) for OAuth/login (RFC 8252).
- `settings.mixedContentMode = MIXED_CONTENT_NEVER_ALLOW`; keep Safe Browsing enabled (default).
- `WebView.setWebContentsDebuggingEnabled(false)` in release (`MASTG-BEST-0008`). Clear cache/cookies/`WebStorage` on logout (`MASTG-BEST-0028`).
- `@JavascriptInterface` methods (if legacy bridge unavoidable): only for app-owned content, minimal methods, validate args, no reflection/file/shell access.

### Storage & crypto (`MASVS-STORAGE-1`, `MASVS-CRYPTO-1`, `MASVS-CRYPTO-2`)
- Keystore keys: `setIsStrongBoxBacked(true)` with fallback on `StrongBoxUnavailableException`; `setUnlockedDeviceRequired(true)` (API 28+) for data only needed while unlocked.
- Tink: `AndroidKeysetManager.Builder().withSharedPref(...).withKeyTemplate(KeyTemplates.get("AES256_GCM")).withMasterKeyUri("android-keystore://…")` — keyset encrypted by a Keystore key.
- DataStore does not encrypt by default; `androidx.datastore:datastore-tink` `AeadSerializer` wraps your serializer (check maturity before adopting).
- Room/SQLite with sensitive rows: SQLCipher with key from Keystore-wrapped secret, or field-level AEAD.
- Never store data on external/shared storage unless it's meant to be public. Use `noBackupFilesDir` for device-bound caches.

### Authentication (`MASVS-AUTH-1..3`)
- `setAllowedAuthenticators(BIOMETRIC_STRONG)` for crypto ops; `DEVICE_CREDENTIAL` only with deliberate risk acceptance. `setConfirmationRequired(true)` for payments (`MASTG-BEST-0038`).
- The biometric-unlocked key should decrypt a refresh token or sign a server challenge; the server decides.
- Use Credential Manager (passkeys) for sign-in where possible; never store user passwords on device.

### Network (`MASVS-NETWORK-1`, `MASVS-NETWORK-2`)
- Install/update GMS security provider (`ProviderInstaller.installIfNeeded`) on older devices (`MASTG-BEST-0020`).
- Pin via Network Security Config (`<pin-set expiration=…>` with ≥2 SPKI pins) or OkHttp `CertificatePinner`; never pin without a rotation plan.
- Don't trust user-installed CAs in release; debug proxies go in `<debug-overrides>` only.

### Deep links / App Links (`MASVS-PLATFORM-1`)
- `autoVerify="true"` on `https` filters; host `/.well-known/assetlinks.json` with release signing cert SHA-256 (Play App Signing key!). Verify with `adb shell pm get-app-links`.
- Custom schemes can be claimed by any app — no tokens/OAuth codes without PKCE.
- Deep-link → WebView `loadUrl(param)` is a classic bug: allowlist host and scheme exactly via `Uri.parse` (no `startsWith`/`contains`).

### Resilience (`MASVS-RESILIENCE-1..4`)
- Play Integrity: server generates nonce/`requestHash` from the action; app requests token; **server** decrypts/verifies via Google, checks `appIntegrity.appRecognitionVerdict == PLAY_RECOGNIZED`, `deviceIntegrity`, package name, cert digest, timestamp. SafetyNet Attestation is shut down — don't use.
- Root/emulator/hook/debugger checks (`MASTG-BEST-0030`, `MASTG-BEST-0041`, `MASTG-BEST-0046`, `MASTG-BEST-0047`): report to backend, respond proportionally.
- Accessibility: mark sensitive views `setAccessibilityDataSensitive(true)` (API 34+) (`MASTG-BEST-0075`).

## What scanners flag (write code that passes)
Android Lint (Security category), MobSF/mobsfscan (semgrep-based), semgrep `p/kotlin` & `p/java` mobile rules, Play pre-launch/App Bundle Explorer security warnings:
- Don't write components with intent filters and no `exported` (Lint `ExportedService`, `ExportedReceiver`, `ExportedContentProvider`, `ExportedPreferenceActivity`).
- Don't write `android:debuggable="true"` (Lint `HardcodedDebugMode`) or `allowBackup="true"` without rules (`AllowBackup`, `DataExtractionRules`).
- Don't write `PendingIntent` flags without `FLAG_IMMUTABLE`/`FLAG_MUTABLE` (`UnspecifiedImmutableFlag`), or mutable + implicit (`MutableImplicitPendingIntent`).
- Don't write `startActivity` on an extracted intent (`UnsafeIntentLaunch`), or implicit internal intents (`UnsafeImplicitIntentLaunch`).
- Don't write `setJavaScriptEnabled(true)` without need (`SetJavaScriptEnabled`), `addJavascriptInterface` (`AddJavascriptInterface`), `handler.proceed()` in SSL errors (`WebViewClientOnReceivedSslError`).
- Don't write trust-all managers / verifiers (`TrustAllX509TrustManager`, `CustomX509TrustManager`, `BadHostnameVerifier`, `AllowAllHostnameVerifier`, `SSLCertificateSocketFactoryGetInsecure`, `SSLCertificateSocketFactoryCreateSocket`).
- Don't write NSC with `cleartextTrafficPermitted="true"` base (`InsecureBaseConfiguration`), user CAs (`AcceptsUserCertificates`), pin-sets without backup or with stale expiry (`MissingBackupPin`, `PinSetExpiry`).
- Don't write `MODE_WORLD_READABLE/WRITEABLE` (`WorldReadableFiles`, `WorldWriteableFiles`), `setReadable(true, false)` (`SetWorldReadable`).
- Don't write `Cipher.getInstance("AES")`/ECB (`GetInstance`), seeded `SecureRandom` (`SecureRandom`), `DexClassLoader` from writable paths (`UnsafeDynamicallyLoadedCode`), native libs outside `lib/` (`UnsafeNativeCodeLocation`).
- MobSF also flags: `Log.d/v/i` with sensitive vars, hardcoded keys/URLs/`http://`, `rawQuery` concatenation, external storage writes, `getInstance("MD5"|"SHA1")`, clipboard writes of secrets, `TrustManager` in OkHttp builders, `usesCleartextTraffic="true"`, `minSdk` too low, signing v1 only, `android:taskAffinity` / `launchMode="singleTask"` on exported activities (task hijacking — set `taskAffinity=""` where not needed).

## Build & release hygiene
- `buildTypes.release { isMinifyEnabled = true; isShrinkResources = true; isDebuggable = false }`. R8 raises reverse-engineering cost; it doesn't hide strings/keys (`MASVS-RESILIENCE-3`). Keep `mapping.txt` private (upload to Play/crash tool only).
- Strip logs in release:
  ```
  -assumenosideeffects class android.util.Log { public static int v(...); public static int d(...); public static int i(...); }
  ```
- Target the current Play-required `targetSdk`; raise `minSdk` to drop insecure legacy defaults (`MASTG-BEST-0010`).
- Sign with v2/v3 schemes (v1-only is vulnerable — `MASTG-BEST-0006`); use Play App Signing; protect upload key in CI secrets/HSM.
- No secrets in `BuildConfig`, `strings.xml`, `gradle.properties` committed, or native libs; restrict Google API keys by package + SHA-256 cert in Cloud Console.
- Dependencies: Gradle version catalogs, dependency verification (`gradle/verification-metadata.xml`), OSV/Dependabot scanning; keep WebView/Play services current (`MASVS-CODE-3`).
- Enforce updates with Play In-App Updates (`IMMEDIATE`) + server-side minimum version (`MASVS-CODE-2`).
- Run Lint with `abortOnError` for Security issues and MobSF on the release AAB/APK in CI.

## Secure snippets

**Manifest baseline**
```xml
<application android:allowBackup="false" android:dataExtractionRules="@xml/data_extraction_rules"
    android:fullBackupContent="@xml/backup_rules" android:networkSecurityConfig="@xml/network_security_config"
    android:usesCleartextTraffic="false">
  <activity android:name=".MainActivity" android:exported="true">
    <intent-filter android:autoVerify="true">
      <action android:name="android.intent.action.VIEW"/>
      <category android:name="android.intent.category.DEFAULT"/><category android:name="android.intent.category.BROWSABLE"/>
      <data android:scheme="https" android:host="app.example.com" android:pathPrefix="/orders"/>
    </intent-filter></activity>
  <activity android:name=".InternalActivity" android:exported="false"/>
  <provider android:name="androidx.core.content.FileProvider" android:authorities="${applicationId}.files"
      android:exported="false" android:grantUriPermissions="true">
    <meta-data android:name="android.support.FILE_PROVIDER_PATHS" android:resource="@xml/file_paths"/></provider>
</application>
```

**Network Security Config**
```xml
<network-security-config>
  <base-config cleartextTrafficPermitted="false"><trust-anchors><certificates src="system"/></trust-anchors></base-config>
  <domain-config><domain includeSubdomains="false">api.example.com</domain>
    <pin-set expiration="2027-12-31">
      <pin digest="SHA-256">PRIMARY_SPKI_BASE64=</pin><pin digest="SHA-256">BACKUP_SPKI_BASE64=</pin>
    </pin-set></domain-config>
  <debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides>
</network-security-config>
```

**Intent redirection: dispatch, don't forward**
```kotlin
// In an exported activity / deep-link handler
val target = when (intent.getStringExtra("dest")) {
    "orders"  -> Intent(this, OrdersActivity::class.java)
    "profile" -> Intent(this, ProfileActivity::class.java)
    else -> { finish(); return }
}
target.putExtra("orderId", intent.getStringExtra("orderId")?.takeIf { it.matches(Regex("^[0-9]{1,12}$")) })
startActivity(target)   // never startActivity(intent.getParcelableExtra(...))
```

**ContentProvider `openFile` path check**
```kotlin
override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
    require(mode == "r") { "read-only" }
    val base = File(context!!.filesDir, "exports").canonicalFile
    val f = File(base, uri.lastPathSegment ?: throw FileNotFoundException()).canonicalFile
    if (!f.path.startsWith(base.path + File.separator)) throw SecurityException("path traversal")
    return ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY)
}
```

**Keystore key bound to biometrics + `BiometricPrompt` with `CryptoObject`**
```kotlin
fun createKey(alias: String) = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
    init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setKeySize(256).setUserAuthenticationRequired(true)
        .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        .setInvalidatedByBiometricEnrollment(true).build())
}.generateKey()

fun unlock(activity: FragmentActivity, key: SecretKey, iv: ByteArray, blob: ByteArray, onPlain: (ByteArray) -> Unit) {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv)) }
    val info = BiometricPrompt.PromptInfo.Builder().setTitle("Unlock").setNegativeButtonText("Cancel")
        .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG).build()
    BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) {
            onPlain(r.cryptoObject!!.cipher!!.doFinal(blob))   // only an authenticated cipher can decrypt
        }
    }).authenticate(info, BiometricPrompt.CryptoObject(cipher))
}
```

**Tink AEAD with Keystore-wrapped keyset**
```kotlin
AeadConfig.register()
val aead = AndroidKeysetManager.Builder()
    .withSharedPref(ctx, "tink_keyset", "tink_prefs")
    .withKeyTemplate(KeyTemplates.get("AES256_GCM"))
    .withMasterKeyUri("android-keystore://app_master_key")
    .build().keysetHandle.getPrimitive(RegistryConfiguration.get(), Aead::class.java)
val ct = aead.encrypt(token.toByteArray(), "refresh_token".toByteArray())   // associated data = purpose
```

**Hardened WebView**
```kotlin
val loader = WebViewAssetLoader.Builder().addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(ctx)).build()
webView.settings.apply {
    javaScriptEnabled = false; allowFileAccess = false; allowContentAccess = false
    mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
}
webView.webViewClient = object : WebViewClientCompat() {
    override fun shouldInterceptRequest(v: WebView, r: WebResourceRequest) = loader.shouldInterceptRequest(r.url)
    override fun shouldOverrideUrlLoading(v: WebView, r: WebResourceRequest): Boolean {
        val u = r.url; return !(u.scheme == "https" && u.host in setOf("appassets.androidplatform.net", "app.example.com"))
    }
}
if (WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER))
    WebViewCompat.addWebMessageListener(webView, "bridge", setOf("https://app.example.com")) { _, msg, origin, isMain, _ ->
        if (isMain && origin.toString() == "https://app.example.com") handleTyped(msg.data) }
```

**Sensitive screen**
```kotlin
window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
if (Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(false)
if (Build.VERSION.SDK_INT >= 31) window.setHideOverlayWindows(true)   // needs HIDE_OVERLAY_WINDOWS permission
```

## References
- `../vendor/owasp-masvs/controls/` — MASVS-STORAGE-1/2, MASVS-CRYPTO-1/2, MASVS-AUTH-1..3, MASVS-NETWORK-1/2, MASVS-PLATFORM-1..3, MASVS-CODE-1..4, MASVS-RESILIENCE-1..4, MASVS-PRIVACY-1..4
- `../vendor/owasp-mastg/best-practices/` — MASTG-BEST-0001..0021, 0027..0031, 0035..0041, 0046, 0047, 0049, 0050, 0052, 0056, 0057, 0063, 0066, 0070, 0071, 0075
- `../vendor/owasp-mastg/tests-beta/android/`
- `../vendor/owasp-cheatsheets/cheatsheets/Mobile_Application_Security_Cheat_Sheet.md` · `../vendor/owasp-cheatsheets/cheatsheets/Pinning_Cheat_Sheet.md`
- https://mas.owasp.org/MASVS/ · https://mas.owasp.org/MASTG/
- Android security risks: https://developer.android.com/privacy-and-security/risks (intent redirection, pending intents, WebView bridges, backups, exported components)
- https://developer.android.com/privacy-and-security/security-config · https://developer.android.com/privacy-and-security/keystore
- https://developer.android.com/privacy-and-security/cryptography#security-crypto-jetpack-deprecated · https://developers.google.com/tink
- https://developer.android.com/identity/sign-in/biometric-auth · https://developer.android.com/google/play/integrity
- https://developer.android.com/training/app-links/verify-android-applinks · https://developer.android.com/studio/write/lint
