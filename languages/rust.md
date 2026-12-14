# Rust

Scope: Rust 2021/2024 edition services, CLIs and libraries (axum/actix-web/tokio, SQLx/Diesel, serde, FFI). Read TL;DR first.

## TL;DR rules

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

## Dangerous APIs → safe alternatives

| Don't (insecure) | Do (secure) | Why / CWE |
|---|---|---|
| `let n = a + b;` (sizes, money) | `a.checked_add(b).ok_or(Error::Overflow)?` | Release wraps · CWE-190 |
| `let x = big as u32;` | `u32::try_from(big)?` | Truncation · CWE-681 |
| `buf[idx]`, `&s[start..end]` from input | `buf.get(idx)`, `s.get(start..end)` → `Option` | Panic DoS · CWE-129 |
| `s[..n]` on `&str` | `s.get(..n)` / `s.char_indices()` | Panics on non-char boundary |
| `.unwrap()` / `.expect()` on request data | `?` with typed errors (`thiserror`), map to 4xx | Panic DoS · CWE-248 |
| `format!("SELECT ... '{}'", name)` + `query(&sql)` | `sqlx::query!("SELECT ... WHERE name = $1", name)` | SQLi · CWE-89 |
| `diesel::sql_query(format!(...))` | `sql_query("... WHERE id = $1").bind::<Integer, _>(id)` | CWE-89 |
| `order_by` from a user column string | `match col { "name" => q.order(users::name), _ => q.order(users::id) }` | CWE-89 |
| `Command::new("sh").arg("-c").arg(cmd)` | `Command::new("/usr/bin/tar").args(["-xf", "--"]).arg(path)` | CWE-78 |
| `base.join(user_path)` | Check components / canonicalize + `starts_with` (snippet below) | CWE-22 |
| `std::mem::transmute`, `from_raw_parts`, `set_len`, `get_unchecked` | Safe APIs (`bytemuck`, `zerocopy`, `try_into`, iterators); `MaybeUninit` only with a proof | UB · CWE-119 |
| `static mut COUNTER` | `AtomicU64`, `OnceLock`, `Mutex` | Data race · CWE-362 |
| `CStr::from_ptr(p)` without null/termination guarantee | Check `p.is_null()`; prefer `(ptr, len)` + `slice::from_raw_parts` after a length check | CWE-476/CWE-125 |
| `extern "C" fn cb() { may_panic() }` | `catch_unwind(...)` → return an error code | Abort/UB at the boundary |
| `bincode::deserialize(&bytes)` with no limit | `bincode` config with a size limit (`with_limit::<N>()`) | Alloc DoS · CWE-770 |
| `serde_json::from_slice` on an unbounded body | Framework body limit + typed struct with `deny_unknown_fields` | CWE-400 |
| `Regex::new(&user_pattern)` | `regex::escape(user)`; set `RegexBuilder::size_limit`. `fancy-regex` with user patterns allows backtracking | CWE-1333 |
| `rand::thread_rng()` for keys/tokens | `OsRng.fill_bytes(&mut key)` / `getrandom::fill` | CWE-338 |
| `token == expected` | `token.as_bytes().ct_eq(expected.as_bytes()).into()` | Timing · CWE-208 |
| `reqwest::Client::builder().danger_accept_invalid_certs(true)` | Default builder; pin a custom root CA store if needed | CWE-295 |
| `println!("{:?}", config)` with secrets | `SecretString` fields; `#[derive(Debug)]` only on redacted types | CWE-532 |
| `std::env::set_var` in multi-threaded code | Configure before spawning threads (it is `unsafe` in edition 2024) | Data race |

## Framework specifics

- **axum:** add `DefaultBodyLimit::max(1 << 20)` (default 2 MB; set it explicitly), `TimeoutLayer`, `ConcurrencyLimitLayer`, and `tower_http::limit::RequestBodyLimitLayer` for streaming bodies. Extract with typed `Json<Dto>`/`Path<Uuid>`, not raw strings. Implement `IntoResponse` for your error type so that handlers return `Result<_, AppError>` and log details server-side while sending a generic body.
- **actix-web:** `web::JsonConfig::default().limit(1 << 20)`, `PayloadConfig`, `.client_request_timeout(...)`. Return `Result<impl Responder, actix_web::Error>`.
- **Panics in tasks:** a panic in a `tokio::spawn` task is captured in its `JoinHandle`. Always `.await` and handle `JoinError`. Release profile: `panic = "abort"` makes panics crash the process (fail closed but DoS-prone), so pair it with process supervision. With `panic = "unwind"` (default), add `tower_http::catch_panic::CatchPanicLayer`.
- **serde:** `#[serde(deny_unknown_fields)]` on inbound DTOs. Validate after deserializing (`validator` / `garde` crates): string lengths, `Vec` max length, numeric ranges. `serde_json` has a default recursion limit of 128; don't disable it (`disable_recursion_limit`). Avoid `serde_yaml` (archived, unmaintained); prefer JSON/TOML for untrusted input.
- **SQLx:** prefer the `query!`/`query_as!` macros (compile-time checked, values always bound). Use `QueryBuilder::push_bind` for dynamic `WHERE`/`IN` lists, and `push` only for allow-listed identifiers. Use `PgPoolOptions::acquire_timeout` and set `statement_timeout`.
- **Diesel:** the DSL is parameterised. `sql::<T>(...)`, `sql_query` and `.filter(sql(...))` are raw SQL; always `.bind`.
- **Auth/web:** `argon2::Argon2::default()` (Argon2id) with `PasswordHash`/`PasswordVerifier`. For sessions: `tower-sessions` with `Secure`, `HttpOnly`, `SameSite=Lax` cookies. Templating: Askama/Tera/minijinja autoescape HTML; don't mark user data `|safe`.
- **FFI:** generate bindings with `bindgen`/`cbindgen`. Use `#[repr(C)]` types only. Every `unsafe fn` documents a `# Safety` section; enforce with `clippy::missing_safety_doc`. Edition 2024: `unsafe extern` blocks and `unsafe_op_in_unsafe_fn` (warn) require explicit `unsafe {}` inside `unsafe fn`.

## What scanners flag (write code that passes)

Clippy, cargo-audit/cargo-deny, CodeQL `rust` and Semgrep `p/rust` flag the following. Enable in `Cargo.toml` and don't write code that trips them:

```toml
[lints.rust]
unsafe_code = "forbid"            # use "deny" + #[allow] only in the reviewed ffi module
unsafe_op_in_unsafe_fn = "deny"
[lints.clippy]
unwrap_used = "deny"
expect_used = "warn"
panic = "deny"
indexing_slicing = "warn"
arithmetic_side_effects = "warn"
cast_possible_truncation = "warn"
undocumented_unsafe_blocks = "deny"
multiple_unsafe_ops_per_block = "deny"
mem_forget = "deny"
dbg_macro = "deny"
```

- RUSTSEC advisories (vulnerable, unsound, unmaintained, yanked crates): `cargo audit`, `cargo deny check advisories`.
- `format!`-built SQL reaching `sqlx::query`/`sql_query` (CodeQL `rust/sql-injection`). Secrets reaching logs (`rust/cleartext-logging`).
- `danger_accept_invalid_certs`, `danger_accept_invalid_hostnames`, custom `ServerCertVerifier` that returns `Ok` unconditionally.
- `Command::new("sh"|"bash"|"cmd")` with `-c`/`/C` and a non-literal argument.
- `#[allow(clippy::...)]` without a `reason = "..."` (use `#[expect(lint, reason = "...")]`, Rust ≥ 1.81).

## Dependency & config hygiene

- `deny.toml`: `[advisories] yanked = "deny"`, `[bans] multiple-versions = "warn"` and deny known-bad crates, `[sources] unknown-registry = "deny"`, `unknown-git = "deny"`, `[licenses] allow = [...]`.
- CI: `cargo build --locked --release`, `cargo audit`, `cargo deny check`, `cargo clippy --all-targets -- -D warnings`, `cargo +nightly miri test -p unsafe_crate`, `cargo fuzz run parser -- -max_total_time=300`.
- `[profile.release] overflow-checks = true`, `debug-assertions = false`. Consider `panic = "abort"` only with supervised processes.
- Minimise dependencies and default features (`default-features = false`). Review new crates with `cargo vet` / `cargo crev`; check how much `unsafe` they contain with `cargo geiger`.
- Pin the toolchain in `rust-toolchain.toml`, and update to stable releases promptly (std security fixes ship there).

## Secure snippets

Checked arithmetic + safe parsing:
```rust
fn total_size(count: u64, item: u64) -> Result<usize, AppError> {
    let bytes = count.checked_mul(item).ok_or(AppError::TooLarge)?;
    if bytes > MAX_BYTES { return Err(AppError::TooLarge); }
    usize::try_from(bytes).map_err(|_| AppError::TooLarge)
}
```

Path confinement:
```rust
use std::path::{Component, Path, PathBuf};
fn confined(base: &Path, user: &str) -> Result<PathBuf, AppError> {
    let rel = Path::new(user);
    if !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(AppError::BadPath);
    }
    let full = base.join(rel).canonicalize()?;            // resolves symlinks
    if !full.starts_with(base.canonicalize()?) { return Err(AppError::BadPath); }
    Ok(full)
}
```

axum handler with limits, SQLx and no panics:
```rust
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rename { name: String }

async fn rename(State(db): State<PgPool>, user: AuthUser, Path(id): Path<Uuid>,
                Json(body): Json<Rename>) -> Result<StatusCode, AppError> {
    if body.name.is_empty() || body.name.len() > 100 { return Err(AppError::BadRequest); }
    let res = sqlx::query!("UPDATE projects SET name = $1 WHERE id = $2 AND owner_id = $3",
                           body.name, id, user.id).execute(&db).await?;
    if res.rows_affected() == 0 { return Err(AppError::NotFound); }
    Ok(StatusCode::NO_CONTENT)
}
// Router::new().route("/projects/{id}", patch(rename)).layer(DefaultBodyLimit::max(64 * 1024))
```

FFI export that never unwinds:
```rust
/// # Safety
/// `buf` must point to `len` readable bytes, or be null.
#[unsafe(no_mangle)]   // edition 2024 syntax; Rust >= 1.82
pub unsafe extern "C" fn lib_parse(buf: *const u8, len: usize) -> i32 {
    if buf.is_null() || len > MAX_INPUT { return -1; }
    // SAFETY: non-null and caller guarantees `len` readable bytes (documented contract).
    let data = unsafe { std::slice::from_raw_parts(buf, len) };
    std::panic::catch_unwind(|| match parse(data) { Ok(_) => 0, Err(_) => -2 }).unwrap_or(-3)
}
```

## References

- [../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md](../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Denial_of_Service_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Denial_of_Service_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Query_Parameterization_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Query_Parameterization_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Password_Storage_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Password_Storage_Cheat_Sheet.md)
- Rustonomicon: https://doc.rust-lang.org/nomicon/ · Clippy lints: https://rust-lang.github.io/rust-clippy/ · RustSec: https://rustsec.org/ · cargo-deny: https://embarkstudios.github.io/cargo-deny/ · ANSSI Rust guide: https://anssi-fr.github.io/rust-guide/
