# Desktop apps (Electron, Tauri, native) & browser extensions

Scope: Electron, Tauri, native desktop (.NET/WPF, Qt, macOS/AppKit), auto-updaters, browser extensions (Manifest V3).

## TL;DR rules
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

## Electron: don't → do
| Don't | Do |
|---|---|
| `new BrowserWindow({webPreferences:{nodeIntegration:true, contextIsolation:false}})` | Defaults + `preload` with `contextBridge.exposeInMainWorld('api', { getUser: () => ipcRenderer.invoke('user:get') })` |
| `ipcMain.handle('run', (e, cmd) => exec(cmd))` | Fixed, named handlers; validate args with a schema; check `e.senderFrame.url` |
| `win.loadURL(userUrl)` | `win.loadFile('index.html')`; allow-list remote origins |
| `shell.openExternal(link)` | `if (new URL(link).protocol === 'https:' && ALLOWED.has(new URL(link).host)) shell.openExternal(link)` |

## References
- Electron security checklist https://www.electronjs.org/docs/latest/tutorial/security · Tauri security https://v2.tauri.app/security/
- Chrome extension security https://developer.chrome.com/docs/extensions/develop/security-privacy/stay-secure
- [../vendor/owasp-cheatsheets/cheatsheets/](../vendor/owasp-cheatsheets/cheatsheets/) (Browser_Extension_Vulnerabilities, HTML5_Security)
