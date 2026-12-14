# Memory safety

Scope: language-agnostic rules for preventing memory-corruption bugs (out-of-bounds, use-after-free, double free, uninitialised memory, integer overflow, type confusion, data races) and for containing them at `unsafe`/FFI boundaries. Language specifics belong in the CPP and RS rule files.

## TL;DR rules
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

## Bug classes → Don't / Do
| ID | Don't (insecure) | Do (secure) | Why / mapping |
|---|---|---|---|
| MEM-04 | `char buf[64]; strcpy(buf, in);` / `sprintf(buf, "%s", in)` | `snprintf(buf, sizeof buf, "%s", in)` with a truncation check; `std::string`; `strlcpy` where available | CWE-120, CWE-787 · ASVS 5.0 V1.4.1 |
| MEM-04 | `memcpy(dst, src, user_len)` | `if (user_len > sizeof dst) return ERR;` then copy; size by the destination | CWE-787, CWE-125, CWE-119 |
| MEM-04 | `v[i]` with unchecked `i` from input | `v.at(i)`, `std::span` + hardened libc++/libstdc++ (`_GLIBCXX_ASSERTIONS`); Rust `get(i)` | CWE-129, CWE-125 |
| MEM-04 | Off-by-one with NUL terminators (`len` vs `len+1`) | Length-carrying string types; `std::string_view`; unit tests at the boundaries | CWE-193 |
| MEM-05 | Use a pointer after `free`/`delete`; iterator use after `vector` reallocation | Ownership via `unique_ptr`; no raw owning pointers; do not hold iterators across mutation | CWE-416 · ASVS 5.0 V1.4.3 |
| MEM-05 | Free on several error paths (double free) | Single owner, RAII; `goto cleanup` pattern in C with NULL-after-free | CWE-415 |
| MEM-05 | Return a pointer or reference to a stack local | Return by value or owned heap object | CWE-562 |
| MEM-06 | `malloc(count * size)` with an attacker `count` | `calloc(count, size)` or checked multiply; cap `count` | CWE-190, CWE-680 · ASVS 5.0 V1.4.2 |
| MEM-06 | `int len = (int)size_t_value;` / signed-unsigned comparisons | Use `size_t` consistently; `-Wconversion -Wsign-compare`; explicit range checks before narrowing | CWE-681, CWE-195, CWE-197 |
| MEM-07 | Struct sent over the network with uninitialised padding | `memset`/`= {}` before filling; explicit serialization | CWE-457, CWE-908, CWE-200 |
| MEM-11 | `printf(user)`, `syslog(LOG_ERR, user)` | `printf("%s", user)`; `-Wformat-security -Werror=format-security` | CWE-134 · ASVS 5.0 V1.3.10 |
| MEM-12 | Unsynchronised shared counters or caches across threads | `std::atomic`, `std::mutex`, message passing; TSan in CI | CWE-362 · ASVS 5.0 V15.4.1 |
| MEM-13 | Pass a Java/C#/Go buffer to C without length; C keeps the pointer after the call | Pass (ptr, len); copy if C retains it; `fixed`/`GCHandle` pinning; cgo pointer rules | CWE-119, CWE-416 |
| MEM-16 | `reinterpret_cast`/union punning on untrusted data; wrong `static_cast` downcast | Parse into typed structs with validation; `dynamic_cast` or `std::variant`; `-fsanitize=cfi` | CWE-843 |
| MEM-17 | `assert()` as the only bounds check (compiled out in release) | Real runtime checks that return errors | CWE-617 |
| MEM-18 | Ignore `malloc` returning NULL | Check every allocation; fail safely | CWE-476, CWE-252 · A10:2025 |

## Rust and other memory-safe languages
- Default to safe Rust. Allow `unsafe` only in modules with `#![deny(unsafe_op_in_unsafe_fn)]` and a `// SAFETY:` comment per block. Run **Miri** on tests that touch `unsafe`.
- Integer overflow wraps in Rust release builds. Use `checked_*`/`saturating_*` for sizes and money, or set `overflow-checks = true` in the release profile for security-critical crates.
- Avoid `mem::transmute`, `from_raw_parts` with unvalidated lengths, `get_unchecked`, and `static mut`. Audit dependencies with `cargo geiger`, `cargo vet` and `cargo audit`.
- Go: avoid `unsafe` and `reflect` tricks; data races are still memory-unsafe in Go, so run `-race` in CI. cgo code inherits all the C rules.
- Java/.NET/Python/JS: memory-unsafety enters through native extensions, `sun.misc.Unsafe`, `Span`/`stackalloc` misuse with `unsafe`, `ctypes`/`cffi`, N-API addons and WebAssembly memory views. Apply MEM-13 to them.

## Hardening flags (MEM-08)
```make
# GCC/Clang, Linux. See the OpenSSF Compiler Options Hardening Guide for current flags.
CFLAGS  += -O2 -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong \
           -fstack-clash-protection -fcf-protection=full -fPIE \
           -ftrivial-auto-var-init=zero -fno-strict-overflow -fno-delete-null-pointer-checks \
           -Wall -Wextra -Wformat=2 -Wconversion -Wimplicit-fallthrough -Werror=format-security
CXXFLAGS += $(CFLAGS) -D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST
LDFLAGS += -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack
# Arm64: add -mbranch-protection=standard.  MSVC: /GS /guard:cf /CETCOMPAT /DYNAMICBASE /NXCOMPAT /sdl
```

## Sanitizers and fuzzing (MEM-09/10)
| Tool | Catches | How |
|---|---|---|
| AddressSanitizer (ASan) | OOB, UAF, double free, leaks (LSan) | `-fsanitize=address -fno-omit-frame-pointer` in a CI test build |
| UndefinedBehaviorSanitizer | Signed overflow, bad shifts, misaligned access, invalid casts | `-fsanitize=undefined -fno-sanitize-recover=all` |
| MemorySanitizer (Clang) | Uninitialised reads | `-fsanitize=memory` (all deps instrumented) |
| ThreadSanitizer | Data races | `-fsanitize=thread`; Go `-race` |
| HWASan / MTE (Arm64) | UAF and OOB with low overhead; MTE usable in production | `-fsanitize=hwaddress`; enable MTE on supported devices |
| Fuzzers | Crashes on malformed input | libFuzzer/AFL++ harness per parser; corpus in the repo; run on each PR (short) and continuously (long) |

```c
// libFuzzer harness: one per parser entry point; build with -fsanitize=fuzzer,address,undefined
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct msg m;
    if (parse_msg(data, size, &m) == 0) free_msg(&m);
    return 0;
}
```

## Migration strategy (MEM-01/02/14)
1. **Inventory** memory-unsafe code by exposure: network-facing, parses untrusted data, runs privileged.
2. **New code** goes in a memory-safe language. Add new components behind a narrow FFI (Rust via `cxx`/`bindgen`, Go services, WebAssembly modules).
3. **Rewrite or replace** the top-risk components first (parsers, codecs, protocol handlers). Prefer memory-safe libraries (rustls, image-rs, etc.).
4. **Harden what remains:** the flags above, sanitizers, fuzzing, sandboxing (MEM-14), and safe-subset guidelines (C++ Core Guidelines, MISRA/CERT C for embedded).
5. **Track and publish** progress (the roadmap), and count memory-safety CVEs as a KPI.

## References
- [../vendor/owasp-cheatsheets/cheatsheets/C-Based_Toolchain_Hardening_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/C-Based_Toolchain_Hardening_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md](../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md) (V1.4 Memory, String, and Unmanaged Code), [0x24-V15-Secure-Coding-and-Architecture.md](../vendor/owasp-asvs-5.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md) (V15.4)
- [../vendor/owasp-top10/2025/docs/en/A10_2025-Mishandling_of_Exceptional_Conditions.md](../vendor/owasp-top10/2025/docs/en/A10_2025-Mishandling_of_Exceptional_Conditions.md)
- CISA/NSA, *Memory Safe Languages: Reducing Vulnerabilities in Modern Software Development* (Jun 2025): https://www.cisa.gov/resources-tools/resources/memory-safe-languages-reducing-vulnerabilities-modern-software-development
- CISA et al., *The Case for Memory Safe Roadmaps* (Dec 2023): https://www.cisa.gov/case-memory-safe-roadmaps · CISA/FBI *Product Security Bad Practices*: https://www.cisa.gov/resources-tools/resources/product-security-bad-practices
- OpenSSF Compiler Options Hardening Guide for C and C++: https://best.openssf.org/Compiler-Hardening-Guides/Compiler-Options-Hardening-Guide-for-C-and-C++.html
- CWE Top 25 (memory-safety entries: CWE-787, CWE-416, CWE-125, CWE-190, CWE-476): https://cwe.mitre.org/top25/
