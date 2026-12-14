# C / C++

Scope: C11/C17/C23 and C++17/20/23 code built with GCC or Clang on Linux/BSD/macOS (most of it also applies to MSVC). Covers memory safety, banned APIs, hardening flags, sanitizers and fuzzing. Rule IDs cite SEI CERT C (`-C`) and CERT C++ (`-CPP`).

## TL;DR rules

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

## Dangerous APIs → safe alternatives

| Don't (insecure) | Do (secure) | Why / CWE · CERT |
|---|---|---|
| `gets(buf)` | `fgets(buf, sizeof buf, stdin)` + strip `\n` | No bound · CWE-242 · STR31-C |
| `strcpy(d, s)` / `strcat(d, s)` | `snprintf(d, sizeof d, "%s", s)` + check truncation; `strlcpy`/`strlcat` (BSD, glibc ≥ 2.38) + check return ≥ size | CWE-120 · STR31-C |
| `strncpy(d, s, n)` | `strlcpy`/`snprintf` (`strncpy` doesn't guarantee NUL termination) | CWE-170 · STR32-C |
| `sprintf` / `vsprintf` | `snprintf` / `vsnprintf` with check; C++: `std::format` / `fmt::format` | CWE-787 |
| `scanf("%s", b)` | `scanf("%63s", b)` for `char b[64]`, or `fgets` + parse | CWE-120 |
| `printf(user)`, `syslog(p, user)` | `printf("%s", user)`, `syslog(p, "%s", user)` | CWE-134 · FIO30-C |
| `atoi`/`atol`/`sscanf("%d")` | `strtol`/`strtoull` with `errno = 0`, `endptr` and range check; C++ `std::from_chars` | Silent overflow/garbage · CWE-190 · ERR34-C |
| `malloc(n * size)` | `calloc(n, size)` / `reallocarray(p, n, size)` / `ckd_mul(&tot, n, size)` | CWE-190/CWE-131 · INT30-C |
| `p = realloc(p, n)` | `tmp = realloc(p, n); if (!tmp) {...} p = tmp;` | Leak on failure · CWE-401 |
| `alloca(n)`, VLA `char b[n]` from input | Heap allocation with an upper bound | Stack clash · CWE-770 · ARR32-C |
| `memcpy(d, s, n)` with unchecked `n` | `if (n > dsz) return -1; memcpy(d, s, n);` | CWE-787 · ARR38-C |
| `system(cmd)`, `popen(cmd)` | `posix_spawnp(&pid, "prog", NULL, NULL, argv, envp)` | CWE-78 · ENV33-C |
| `tmpnam`, `tempnam`, `mktemp` | `mkstemp(template)` (0600), `O_TMPFILE` | CWE-379 |
| `access(path)` then `open(path)` | `open(path, O_RDONLY\|O_NOFOLLOW\|O_CLOEXEC)` then `fstat(fd)` | TOCTOU · CWE-367 · FIO45-C |
| `rand()`, `srand(time(0))`, `std::rand` | `getrandom(buf, n, 0)`, `arc4random_buf`, `RAND_bytes` | CWE-338 · MSC30-C, MSC50-CPP |
| `memset(key, 0, n)` before free | `explicit_bzero(key, n)` / `OPENSSL_cleanse` | Dead-store elimination · CWE-14 |
| `strtok` | `strtok_r` / `strsep` | Not reentrant · CWE-362 |
| `memcmp(mac, exp, n)` on secrets | `CRYPTO_memcmp` / `timingsafe_bcmp` | Timing · CWE-208 |
| `char *p = new char[n]; ... delete p;` | `std::vector<char> v(n);` / `std::make_unique<char[]>(n)` | Mismatched delete · MEM51-CPP |
| `v[i]` with untrusted `i` | `v.at(i)` or check `i < v.size()`; enable `_GLIBCXX_ASSERTIONS` / libc++ hardening | CWE-125 · CTR50-CPP |
| Returning `string_view`/`span`/reference to a temporary | Return by value or make sure the owner outlives the view | Dangling · CWE-416 · EXP54-CPP |
| `(int)size_t_value`, implicit narrowing | `static_cast` after range check; `-Wconversion -Wsign-conversion` | CWE-681/CWE-197 · INT31-C |
| `signed` overflow (`a + b` with `int`) | `ckd_add(&r, a, b)` / `__builtin_add_overflow` | UB · CWE-190 · INT32-C |

## Framework specifics

**Compiler hardening (GCC ≥ 12 / Clang ≥ 16, from the OpenSSF Compiler Options Hardening Guide)**

| Purpose | Flags |
|---|---|
| Warnings | `-Wall -Wextra -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion` |
| Fortify libc calls | `-O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3` (needs optimisation) |
| C++ stdlib assertions | `-D_GLIBCXX_ASSERTIONS` (libstdc++) or `-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST` (libc++) |
| Stack | `-fstack-protector-strong -fstack-clash-protection` |
| Bounds/UB hardening | `-fstrict-flex-arrays=3 -ftrivial-auto-var-init=zero -fno-delete-null-pointer-checks -fno-strict-overflow -fno-strict-aliasing` |
| Control flow | x86-64: `-fcf-protection=full`; AArch64: `-mbranch-protection=standard`; Clang CFI: `-flto -fvisibility=hidden -fsanitize=cfi` |
| PIE / ASLR | `-fPIE -pie` (executables), `-fPIC -shared` (libraries) |
| Linker | `-Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,-z,nodlopen -Wl,--as-needed -Wl,--no-copy-dt-needed-entries` |
| MSVC | `/W4 /sdl /GS /guard:cf /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /CETCOMPAT /Qspectre` |

Verify the binary with `checksec --file=./app` or `readelf -d ./app | grep -E 'BIND_NOW|RELRO'`. Expect: Full RELRO, Canary, NX, PIE, FORTIFY.

**Sanitizers (tests/CI only; never ship sanitizer builds)**
- `-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g` for unit and integration tests. `ASAN_OPTIONS=detect_leaks=1:abort_on_error=1`.
- Use separate CI jobs for `-fsanitize=thread` (data races) and `-fsanitize=memory` (Clang, uninitialised reads; needs an instrumented libc++).
- `-fsanitize=integer` (Clang) to catch unsigned wrap in size code.

**Fuzzing**
- Write a libFuzzer harness `LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)` for every parser/decoder. Build with `-fsanitize=fuzzer,address,undefined`. Keep a seed corpus in the repo and run it as a regression test.
- Run AFL++ or libFuzzer in CI (ClusterFuzzLite) and apply to OSS-Fuzz for open-source projects.

**Static analysis config**: clang-tidy `bugprone-*,cert-*,clang-analyzer-security.*,cppcoreguidelines-pro-bounds-*,cppcoreguidelines-owning-memory`. cppcheck `--enable=warning,portability --inconclusive`. Clang `-Wunsafe-buffer-usage` for C++ codebases migrating to `std::span`.

**Privileges**: drop privileges permanently (`setgroups(0,NULL)`, `setgid`, `setuid`, and check each return value, CERT POS36-C/POS37-C). Use `O_CLOEXEC` on every fd. Close file descriptors before `exec`.

## What scanners flag (write code that passes)

clang-tidy, cppcheck, CodeQL `cpp`, Semgrep `p/c`, Flawfinder and MSVC `/analyze` flag the following. Don't write:
- Calls to banned functions: clang-tidy `bugprone-unsafe-functions`, `clang-analyzer-security.insecureAPI.strcpy`, `...insecureAPI.gets`, `...insecureAPI.DeprecatedOrUnsafeBufferHandling`. CodeQL `cpp/dangerous-function-overflow`, `cpp/potentially-dangerous-function`. MSVC C4996.
- Non-literal format strings: `-Wformat-security`, CodeQL `cpp/tainted-format-string`, `cpp/non-constant-format`.
- Writes without a provable bound: CodeQL `cpp/unbounded-write`, `cpp/overflow-buffer`, `cpp/overflowing-snprintf`. cppcheck `bufferAccessOutOfBounds`, `arrayIndexOutOfBounds`.
- Unchecked arithmetic in allocation sizes: CodeQL `cpp/uncontrolled-allocation-size`, `cpp/integer-multiplication-cast-to-long`. clang-tidy `bugprone-implicit-widening-of-multiplication-result`.
- Unchecked return values: `cert-err33-c`, `-Wunused-result` (`warn_unused_result` / `[[nodiscard]]`).
- `system()` (`cert-env33-c`), `rand()` (`cert-msc30-c`, `cert-msc50-cpp`), and tainted `exec*` args (CodeQL `cpp/command-line-injection`).
- Use-after-free, double free, leaks: CodeQL `cpp/use-after-free`, `cpp/double-free`; cppcheck `deallocuse`, `doubleFree`, `memleak`; clang-analyzer `unix.Malloc`.
- Uninitialised reads (cppcheck `uninitvar`), NULL deref (`nullPointer`, clang-analyzer `core.NullDereference`).
- `strncpy` without explicit termination: `bugprone-not-null-terminated-result`.
- TOCTOU on paths: CodeQL `cpp/toctou-race-condition`. Path from input: `cpp/path-injection`.

Fix the issue rather than adding `// NOLINT`. If suppression is unavoidable, use `// NOLINT(check-name): reason` on that single line.

## Dependency & config hygiene

- Pin third-party code via a package manager with lock/hashes (vcpkg manifest + `builtin-baseline`, Conan lockfiles), or vendored sources with recorded upstream commit + checksum. `ASVS 5.0 V15.2.4 · OWASP A03:2025`
- Generate an SBOM (e.g. `syft`, CMake/Conan/vcpkg SBOM features) and scan with OSV-Scanner/Grype for CVEs in vendored libraries (zlib, libpng, OpenSSL, expat...). `ASVS 5.0 V15.1.2, V15.2.1`
- Use system crypto (OpenSSL 3.x, BoringSSL, libsodium). Never hand-roll crypto primitives.
- CMake: `set(CMAKE_POSITION_INDEPENDENT_CODE ON)`, `include(CheckPIESupported)`, add hardening flags in a toolchain/preset, and `CMAKE_COMPILE_WARNING_AS_ERROR ON` in CI.
- Reproducible builds: `-ffile-prefix-map=$(pwd)=.`, `SOURCE_DATE_EPOCH`. Strip debug info from release artifacts but keep the separate debug symbols.

## Secure snippets

Bounded copy with truncation check (C):
```c
int copy_name(char *dst, size_t dst_sz, const char *src) {
    if (dst == NULL || src == NULL || dst_sz == 0) return -1;
    int n = snprintf(dst, dst_sz, "%s", src);
    if (n < 0 || (size_t)n >= dst_sz) return -1;   /* error or truncated */
    return 0;
}
```

Overflow-checked allocation + parse (C23 / GCC/Clang builtins):
```c
#include <stdckdint.h>   /* C23; else use __builtin_mul_overflow */
uint8_t *alloc_records(size_t count, size_t rec_sz) {
    size_t total;
    if (count > MAX_RECORDS || ckd_mul(&total, count, rec_sz)) return NULL;
    return calloc(1, total);
}
bool parse_port(const char *s, uint16_t *out) {
    char *end; errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < 1 || v > 65535) return false;
    *out = (uint16_t)v; return true;
}
```

Spawn without a shell (C):
```c
extern char **environ;
int run_convert(const char *in, const char *out) {
    char *const argv[] = { "convert", "--", (char *)in, (char *)out, NULL };
    pid_t pid; int status;
    if (posix_spawn(&pid, "/usr/bin/convert", NULL, NULL, argv, environ) != 0) return -1;
    if (waitpid(pid, &status, 0) < 0) return -1;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}
```

Modern C++ buffer handling:
```cpp
std::optional<Header> parse_header(std::span<const std::byte> buf) {
    if (buf.size() < sizeof(RawHeader)) return std::nullopt;
    RawHeader raw{};
    std::memcpy(&raw, buf.data(), sizeof raw);          // size proven above
    const auto len = std::size_t{ntohl(raw.len)};
    if (len > buf.size() - sizeof raw || len > kMaxBody) return std::nullopt;
    return Header{raw.type, buf.subspan(sizeof raw, len)};
}
```

Fuzz harness:
```c
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct msg m;
    (void)parse_msg(data, size, &m);   /* must never crash, leak or read OOB */
    return 0;
}
```

## References

- [../vendor/owasp-cheatsheets/cheatsheets/C-Based_Toolchain_Hardening_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/C-Based_Toolchain_Hardening_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md](../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md) (V1.4 Memory, String, and Unmanaged Code)
- SEI CERT C: https://wiki.sei.cmu.edu/confluence/display/c/SEI+CERT+C+Coding+Standard · CERT C++: https://wiki.sei.cmu.edu/confluence/display/cplusplus
- OpenSSF Compiler Options Hardening Guide: https://best.openssf.org/Compiler-Hardening-Guides/Compiler-Options-Hardening-Guide-for-C-and-C++.html
- Clang sanitizers: https://clang.llvm.org/docs/AddressSanitizer.html · libFuzzer: https://llvm.org/docs/LibFuzzer.html · CodeQL C/C++ queries: https://codeql.github.com/codeql-query-help/cpp/
