# Shell / Bash

Scope: Bash 4.4+ and POSIX `sh` scripts: CI steps, entrypoints, installers, ops tooling. Read TL;DR first; ShellCheck codes are under "What scanners flag".

## TL;DR rules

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

## Dangerous APIs → safe alternatives

| Don't (insecure) | Do (secure) | Why / CWE |
|---|---|---|
| `rm -rf $dir/*` | `rm -rf -- "${dir:?}"/*` | Empty var → `/*`; splitting · SC2115 |
| `cp $src $dst` | `cp -- "$src" "$dst"` | Word splitting, option injection · CWE-88 · SC2086 |
| `eval "$cmd $arg"` | `cmd=(prog --opt "$arg"); "${cmd[@]}"` | Code injection · CWE-95 · SC2294 |
| `bash -c "process $file"` | `bash -c 'process "$1"' _ "$file"` | Data passed as `$1`, not code · CWE-78 |
| `ssh host "rm $path"` | `ssh host "rm -- $(printf '%q' "$path")"` (or pass via stdin) | Remote re-parsing · SC2029 · CWE-78 |
| `for f in $(ls *.log)` | `for f in ./*.log; do [[ -e $f ]] \|\| continue; ...` | Splitting/globbing · SC2045 |
| `for f in $(find . -name '*.txt')` | `find . -name '*.txt' -print0 \| while IFS= read -r -d '' f; do ...; done` | Filenames with spaces/newlines · SC2044 |
| `cat list \| xargs rm` | `xargs -0 rm -- < <(find ... -print0)` | CWE-88 |
| `read line` | `IFS= read -r line` | Backslash/whitespace mangling · SC2162 |
| `` x=`cmd` `` | `x="$(cmd)"` | Nesting/quoting · SC2006 |
| `local x=$(cmd)` | `local x; x="$(cmd)"` | Masks exit status · SC2155 |
| `cd "$d"; rm -rf *` | `cd -- "$d" \|\| exit 1` | Runs in the wrong dir · SC2164 |
| `tmp=/tmp/myapp.$$` | `tmp="$(mktemp)"`, `tmpd="$(mktemp -d)"` | Predictable name, symlink race · CWE-379 |
| `trap "rm -f $tmp" EXIT` | `trap 'rm -f -- "$tmp"' EXIT` | Expands early · SC2064 |
| `curl -s $URL \| sudo bash` | Download → `sha256sum -c` → run | No integrity · CWE-494 |
| `curl -k https://...` | Default verification; `--cacert ca.pem` for private CAs | CWE-295 |
| `mysql -p"$PASS" ...` | `mysql --defaults-extra-file=<(printf '[client]\npassword=%s\n' "$PASS")` or an option file with 0600 permissions | Secret in `ps` · CWE-214 |
| `echo "$TOKEN"` with `set -x` on | `{ set +x; } 2>/dev/null` around secret use | Logged secret · CWE-532 |
| `printf "$msg"` | `printf '%s\n' "$msg"` | Format injection · SC2059 |
| `[ $a == $b ]` | `[[ $a == "$b" ]]` (quote RHS for literal match) | Pattern match/splitting · SC2053 |
| `(( count = $input ))` | Validate `^[0-9]+$` first | Arithmetic eval of subscripts · CWE-78 |
| `source ./.env` (untrusted) | Parse `KEY=VALUE` lines with an allow-list of keys | Code execution · CWE-94 |
| `sed -i "s/$a/$b/" f` | Use a tool with literal matching (`awk -v`, `python -I`), or escape the regex | Injection into sed program · CWE-77 |
| `chmod 777 "$f"` | `chmod 600`/`640`, `umask 077` | CWE-732 |
| `$*`, `$@` unquoted | `"$@"` | SC2048 / SC2068 |

## Framework specifics

**Script template (header for every script)**

```bash
#!/usr/bin/env bash
set -Eeuo pipefail
shopt -s inherit_errexit nullglob
umask 077
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"; readonly SCRIPT_DIR
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
trap 'printf "failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
tmpd="$(mktemp -d)"; trap 'rm -rf -- "$tmpd"' EXIT
```

**CI (GitHub Actions / GitLab)**: Never interpolate untrusted context (`${{ github.event.pull_request.title }}`, branch names, commit messages) directly into `run:`. Pass it through `env:` and quote it as `"$TITLE"`. See the GitHub Actions cheat sheet. `CWE-78`

**Docker entrypoints**: `exec "$@"` (quoted) so signals reach the app. Don't `chmod -R 777`. Drop to an unprivileged user with `exec gosu app "$@"` / `setpriv`.

**sudo**: grant specific commands with fixed args in `sudoers`, never a script writable by the invoking user. Scripts run via sudo must not `source` user-writable files.

**POSIX sh**: no arrays; `pipefail` only became POSIX in 2024 and older `dash` lacks it, so use `set -eu` and check pipeline stages explicitly. Build argument lists with `set -- "$@" "$arg"`.

## What scanners flag (write code that passes)

ShellCheck (`shellcheck -x -S style -o all` for strict mode), Semgrep `p/bash` (e.g. curl-pipe-bash, IFS tampering) and CodeQL's Actions/shell queries flag the following. Don't write:

| Code | Don't write |
|---|---|
| SC2086 | Unquoted `$var` as a command argument |
| SC2046 | Unquoted `$(cmd)` as arguments |
| SC2068 / SC2048 | Unquoted `$@` / `$*` |
| SC2294 | `eval "${array[@]}"`; use the array directly |
| SC2029 | Client-side expansion inside `ssh host "…$var…"` without intent |
| SC2115 | `rm -rf "$dir/"*` without `${dir:?}` |
| SC2164 | `cd` without `\|\| exit` |
| SC2155 | `local`/`export x=$(cmd)` (masks failure) |
| SC2162 | `read` without `-r` |
| SC2045 / SC2044 / SC2012 | Iterating or parsing `ls`/`find` output with `for` |
| SC2035 | Globs that can expand to `-option` filenames (`rm *`) |
| SC2059 | Variables in the `printf` format string |
| SC2064 | Double-quoted `trap` commands referencing variables |
| SC2006 | Backticks |
| SC2181 | Checking `$?` after the fact; use `if cmd; then` |
| SC2034 / SC2154 | Unused / unassigned variables (typos defeat `set -u` logic) |

Disable a check only on the line, with a reason: `# shellcheck disable=SC2086 # intentional splitting of validated flag list`.

## Dependency & config hygiene

- Pin downloaded tools by version **and** checksum. Store the checksums in the repo, not fetched alongside the artifact. Prefer distro packages or signed releases (`gpg --verify`, `cosign verify-blob`). `ASVS 5.0 V15.2.4 · OWASP A03:2025`
- Pin container base images by digest in scripts that pull them.
- Lint (`shellcheck`) and test (`bats-core`) scripts in CI like application code.
- Prefer a real language (Python with `subprocess.run([...])`, Go) once a script handles untrusted input, JSON, or exceeds ~100 lines.
- Use `jq --arg k "$v"` / `--argjson` to build JSON; never string-concatenate JSON. `CWE-116`

## Secure snippets

Verified download and install:
```bash
version="1.2.3"
sha256="$(<"$SCRIPT_DIR/checksums/tool-${version}.sha256")"   # pinned, committed to the repo
url="https://example.com/tool/v${version}/tool-linux-amd64.tar.gz"
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
     -o "$tmpd/tool.tgz" "$url"
printf '%s  %s\n' "$sha256" "$tmpd/tool.tgz" | sha256sum --check --strict -
tar -xzf "$tmpd/tool.tgz" -C "$tmpd" -- tool
install -m 0755 -- "$tmpd/tool" /usr/local/bin/tool
```

Validated input and array-built command:
```bash
user_input="${1:?usage: $0 <name> <count>}"
count="${2:?}"
[[ $user_input =~ ^[A-Za-z0-9._-]{1,64}$ ]] || die "invalid name"
[[ $count =~ ^[0-9]{1,6}$ ]] || die "invalid count"
args=(--name "$user_input" --limit "$count")
[[ ${VERBOSE:-0} == 1 ]] && args+=(--verbose)
mytool "${args[@]}" -- "./data/${user_input}.csv"
```

Secret from stdin, never argv:
```bash
IFS= read -rs -p 'API token: ' token; printf '\n'
curl --fail -sS --proto '=https' -K - "https://api.example.com/v1/me" \
     <<<"header = \"Authorization: Bearer ${token}\""   # config via stdin, not argv
unset token
```

## References

- [../vendor/owasp-cheatsheets/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/CI_CD_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/CI_CD_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.md)
- ShellCheck wiki: https://www.shellcheck.net/wiki/ · Bash pitfalls: https://mywiki.wooledge.org/BashPitfalls · Bash manual: https://www.gnu.org/software/bash/manual/
