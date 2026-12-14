#!/usr/bin/env python3
"""secure-coding-practice guard hook (fast, deterministic backstop; not a scanner).

PostToolUse Write|Edit|MultiEdit: scan only the text just written for high-signal insecure patterns and
  hand any findings back to Claude as context so it fixes them right away. Runs in milliseconds.
PreToolUse Bash: when the command installs packages (npm/pnpm/yarn/bun/pip/uv/poetry/cargo/go/gem/bundle/
  composer/dotnet), check each package with dep_check.py first. Block nonexistent (hallucinated),
  malicious, actively exploited, vulnerable or deprecated packages.
  Override for an explicit user decision: put SCP_ALLOW_VULN=1 in the command. Never overrides missing/malicious.
Disable entirely: env SCP_GUARD=off. Skip a line: add `scp-ignore`, `nosec` or `SECURITY TODO` on that line.
"""
import json, os, re, shlex, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "skills", "secure-coding-practice", "scripts"))

SECRETS = [
    (r"\b(?:AKIA|ASIA|A3T[A-Z0-9])[A-Z0-9]{16}\b", "AWS access key"),
    (r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}", "GitHub token"),
    (r"\bxox[abprs]-[A-Za-z0-9-]{10,}", "Slack token"),
    (r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----", "private key"),
    (r"\bAIza[0-9A-Za-z_\-]{35}\b", "Google API key"),
    (r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}", "Stripe live key"),
    (r"\bsk-(?:ant|proj)-[A-Za-z0-9_\-]{20,}", "LLM provider API key"),
    (r"""(?i)\b(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token|client_?secret)\b["']?\s*[:=]\s*["'](?![^"']*(?:\$\{|\{\{|<|changeme|example|placeholder|your[_-]|xxx|\*\*\*|dummy|test|fake|redacted|env))[^"'\s]{8,}["']""",
     "hardcoded credential"),
]
CODE = {
    "py": [(r"verify\s*=\s*False", "TLS verification disabled; remove verify=False"),
           (r"shell\s*=\s*True", "shell=True; pass an argv list without a shell"),
           (r"\bpickle\.loads?\(|\bcPickle\.|\bshelve\.open\(", "pickle on data that may be untrusted; use JSON + schema"),
           (r"\byaml\.load\((?![^)]*SafeLoader)", "yaml.load; use yaml.safe_load"),
           (r"(?<![\w.])(?:eval|exec)\(", "eval/exec; never on input, use a parser or dispatch table"),
           (r"\bos\.system\(|\bos\.popen\(", "os.system/popen; use subprocess.run([...])"),
           (r"hashlib\.(?:md5|sha1)\(", "MD5/SHA-1; use SHA-256+ (passwords: argon2/bcrypt)"),
           (r"_create_unverified_context|CERT_NONE", "TLS verification disabled"),
           (r"""\.execute\(\s*f["']|\.execute\([^)]*["']\s*%\s|\.execute\([^)]*\.format\(""", "SQL built with string formatting; use parameters"),
           (r"^\s*DEBUG\s*=\s*True", "DEBUG=True; read from env, default off")],
    "js": [(r"dangerouslySetInnerHTML", "dangerouslySetInnerHTML; render text or sanitize with DOMPurify"),
           (r"\.innerHTML\s*=|\.outerHTML\s*=|document\.write\(|insertAdjacentHTML\(", "HTML sink; use textContent or sanitize"),
           (r"(?<![\w.])eval\(|new Function\(", "eval/new Function; avoid dynamic code"),
           (r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED", "TLS verification disabled"),
           (r"\bexec(?:Sync)?\(\s*`|\bexec(?:Sync)?\([^)]*\+", "shell command built from strings; use execFile/spawn with args array"),
           (r"""\.(?:query|execute|raw)\(\s*`[^`]*\$\{""", "SQL built with template literal; use placeholders"),
           (r"""createHash\(\s*["'](?:md5|sha1)["']""", "MD5/SHA-1; use sha256+ / argon2 for passwords"),
           (r"""origin\s*:\s*["']\*["'][^\n]*credentials\s*:\s*true|credentials\s*:\s*true[^\n]*origin\s*:\s*["']\*["']""", "CORS * with credentials"),
           (r"""(?i)jwt\.(?:decode)\(|algorithms?\s*:\s*\[?\s*["']none["']""", "JWT decoded without verification / alg none; use verify with explicit algorithms")],
    "go": [(r"InsecureSkipVerify\s*:\s*true", "TLS verification disabled"),
           (r"""exec\.Command\(\s*"(?:sh|bash|cmd)"\s*,\s*"(?:-c|/c)\"""", "shell -c; call the binary with args"),
           (r"\bmd5\.|\bsha1\.|\"crypto/des\"|\"crypto/rc4\"", "weak crypto (MD5/SHA-1/DES/RC4)"),
           (r"""\.(?:Query|Exec|QueryRow)(?:Context)?\([^)]*(?:fmt\.Sprintf|\+\s*\w)""", "SQL built with Sprintf/concat; use placeholders"),
           (r"\"text/template\"", "text/template does not escape HTML; use html/template for web output"),
           (r"\"math/rand\"", "math/rand is not for secrets; use crypto/rand for tokens/keys")],
    "java": [(r"new\s+ObjectInputStream\(|XMLDecoder\(|enableDefaultTyping\(", "native/unsafe deserialization"),
             (r"""MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|Cipher\.getInstance\(\s*"(?:DES|AES/ECB|AES")""", "weak hash/cipher; use SHA-256+, AES/GCM"),
             (r"Runtime\.getRuntime\(\)\.exec\(", "Runtime.exec; use ProcessBuilder with fixed command + args"),
             (r"""(?:createStatement\(\)|\.execute(?:Query|Update)?\()\s*[^;]*"\s*\+""", "SQL concatenation; use PreparedStatement"),
             (r"X509TrustManager|HostnameVerifier[^;]*true|ALLOW_ALL_HOSTNAME", "custom trust manager/hostname verifier; keep default verification")],
    "php": [(r"\bunserialize\(", "unserialize on input; use json_decode"),
            (r"\bmysql_query\(|\bmysqli_query\([^)]*\$_", "raw query; use PDO prepared statements"),
            (r"(?<![\w>])(?:eval|assert|create_function)\(", "dynamic code execution"),
            (r"\b(?:shell_exec|system|passthru|exec|popen)\(\s*[^)]*\$", "shell with variables; escapeshellarg or avoid shell"),
            (r"\b(?:md5|sha1)\(\s*\$pass", "MD5/SHA-1 password; use password_hash"),
            (r"(?:include|require)(?:_once)?\s*\(?\s*\$_", "file inclusion from input")],
    "rb": [(r"\bYAML\.load\(|\bMarshal\.load\(", "unsafe deserialization; YAML.safe_load / JSON"),
           (r"\.html_safe\b|\braw\(", "html_safe/raw; let Rails escape"),
           (r"\.constantize\b|\.send\(\s*params", "dynamic dispatch from input; allow-list"),
           (r"""\.where\(\s*["'][^"']*#\{""", "SQL interpolation; use where(col: val) or ?"),
           (r"(?<![\w.])eval\(|\bopen\(\s*params", "eval/open with input")],
    "cs": [(r"\bBinaryFormatter\b|\bNetDataContractSerializer\b|TypeNameHandling\.(?:All|Auto|Objects)", "unsafe deserialization"),
           (r"FromSqlRaw\([^)]*(?:\+|\$\")|ExecuteSqlRaw\([^)]*(?:\+|\$\")", "raw SQL with interpolation; use FromSqlInterpolated/parameters"),
           (r"ServerCertificateCustomValidationCallback|ServerCertificateValidationCallback", "custom cert validation; keep default"),
           (r"\bMD5\.Create\(|\bSHA1\.Create\(|\bDES\.Create\(|CipherMode\.ECB", "weak crypto")],
    "c": [(r"\b(?:strcpy|strcat|sprintf|vsprintf|gets)\s*\(", "banned unbounded function; use snprintf/strlcpy/fgets"),
          (r"\bsystem\s*\(|\bpopen\s*\(", "shell execution; use execve with fixed argv"),
          (r"\bprintf\s*\(\s*[a-zA-Z_]\w*\s*\)", "format string from variable; use printf(\"%s\", s)"),
          (r"\brand\s*\(\s*\)", "rand() is not a CSPRNG for secrets")],
    "sh": [(r"curl[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|wget[^|\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b", "pipe-to-shell; download, verify checksum/signature, then run"),
           (r"chmod\s+(?:-R\s+)?(?:777|666|a\+w)", "world-writable permissions"),
           (r"(?<![\w-])eval\s", "eval in shell"),
           (r"--insecure\b|\bcurl\s+[^\n]*\s-k\b|--no-check-certificate", "TLS verification disabled")],
    "gha": [(r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|head_commit|commits|pages)\.[^}]*\}\}", "untrusted event data in expression; pass via env: and quote \"$VAR\""),
            (r"^\s*pull_request_target\s*:", "pull_request_target; never checkout/run PR code with it"),
            (r"uses:\s*[\w.-]+/[\w./-]+@(?![0-9a-f]{40}\b)", "action not pinned to a full commit SHA"),
            (r"permissions\s*:\s*write-all", "write-all token; use least-privilege permissions")],
    "docker": [(r"(?i)^FROM\s+\S+:latest\b|^FROM\s+[^:@\s]+\s*$", "unpinned base image; pin version + digest"),
               (r"(?im)^USER\s+root\b", "runs as root; add a non-root USER"),
               (r"(?im)^ADD\s+https?://", "ADD from URL; download with checksum verification"),
               (r"(?im)^(?:ENV|ARG)\s+\w*(?:PASSWORD|SECRET|TOKEN|API_KEY)\w*\s*=?\s*\S+", "secret in image layer; use build secrets/runtime env")],
    "tf": [(r"0\.0\.0\.0/0", "open to the internet; restrict CIDR (never for admin ports)"),
           (r"""acl\s*=\s*"public-read""", "public bucket ACL"),
           (r"encrypted\s*=\s*false|storage_encrypted\s*=\s*false", "encryption disabled"),
           (r"""\"Action\"\s*:\s*\"\*\"|actions\s*=\s*\[\s*\"\*\"""", "wildcard IAM action; least privilege")],
}

CODE.update({
    "swift": [(r"\bUIWebView\b", "UIWebView is deprecated/insecure; use WKWebView"),
              (r"NSAllowsArbitraryLoads|allowsArbitraryLoads", "ATS disabled; keep HTTPS-only"),
              (r"\.performDefaultHandling|completionHandler\(\s*\.useCredential\s*,\s*URLCredential\(trust", "custom TLS trust; keep default evaluation or pin properly"),
              (r"UserDefaults[^\n]*(?:token|password|secret|key)", "secret in UserDefaults; use Keychain"),
              (r"kSecAttrAccessibleAlways\b", "Keychain item always accessible; use ...WhenUnlockedThisDeviceOnly"),
              (r"\bInsecure\.(?:MD5|SHA1)\b|CC_MD5\(|CC_SHA1\(", "weak hash")],
    "rust": [(r"\bunsafe\s*\{", "unsafe block; justify with // SAFETY: and minimise"),
             (r"danger_accept_invalid_certs\(\s*true|danger_accept_invalid_hostnames\(\s*true", "TLS verification disabled"),
             (r"Command::new\(\s*\"(?:sh|bash|cmd)\"\s*\)", "shell invocation; call the binary with args"),
             (r"""(?:query|execute)\(\s*&?format!\(""", "SQL built with format!; use bind parameters"),
             (r"\bmd5::|\bsha1::", "weak hash")],
    "dart": [(r"badCertificateCallback\s*=", "custom bad-cert callback; never return true"),
             (r"SharedPreferences[^\n]*(?:token|password|secret)", "secret in SharedPreferences; use flutter_secure_storage"),
             (r"setJavaScriptMode\(\s*JavaScriptMode\.unrestricted", "unrestricted WebView JS; only for trusted content"),
             (r"""rawQuery\(\s*['"][^'"]*\$""", "SQL interpolation; use whereArgs")],
    "pl": [(r"(?<![\w$])eval\s*[({\"]|`[^`]*\$", "eval/backticks with variables"),
           (r"\bopen\s*\([^,]+,\s*[\"']\|", "pipe open; use list-form system/open"),
           (r"\bsystem\s*\(\s*\"[^\"]*\$", "system() with interpolated string; use list form")],
    "lua": [(r"\bloadstring\(|\bload\(\s*[a-z_]", "dynamic code load"),
            (r"os\.execute\(|io\.popen\(", "shell execution")],
    "ex": [(r"Code\.eval_string|:erlang\.binary_to_term\((?![^)]*:safe)", "dynamic code / unsafe term decoding"),
           (r"String\.to_atom\(", "atom exhaustion; use String.to_existing_atom"),
           (r"""Ecto\.Adapters\.SQL\.query!?\([^,]+,\s*\"[^\"]*#\{""", "SQL interpolation; use parameters"),
           (r"verify:\s*:verify_none", "TLS verification disabled")],
    "ps": [(r"Invoke-Expression|\biex\b", "Invoke-Expression; avoid dynamic code"),
           (r"ServerCertificateValidationCallback\s*=\s*\{\s*\$true", "TLS verification disabled"),
           (r"-SkipCertificateCheck|ExecutionPolicy\s+Bypass", "security check bypass"),
           (r"ConvertTo-SecureString[^\n]*-AsPlainText", "plaintext secret in script")],
    "sql": [(r"(?i)GRANT\s+ALL|TO\s+PUBLIC", "over-broad grant; least privilege"),
            (r"(?i)EXEC(?:UTE)?\s*\(\s*@|EXEC(?:UTE)?\s+IMMEDIATE\s+[^;']*\|\|", "dynamic SQL from variables; use sp_executesql/USING params")],
    "html": [(r"\{\{\{|\|\s*safe\b|\{!!|v-html=|\[innerHTML\]=|<%==|th:utext", "unescaped template output; let the engine escape"),
             (r"<script[^>]+src=\"https?://(?![^\"]*integrity)", "third-party script without SRI"),
             (r"target=\"_blank\"(?![^>]*noopener)", "target=_blank without rel=noopener")],
    "k8s": [(r"privileged:\s*true|allowPrivilegeEscalation:\s*true", "privileged container"),
            (r"runAsUser:\s*0\b|runAsNonRoot:\s*false", "runs as root"),
            (r"hostNetwork:\s*true|hostPID:\s*true|hostPath:", "host namespace/path access"),
            (r"image:\s*\S+:latest\b", "unpinned image")],
    "generic": [(r"(?i)(?:verify|ssl|tls)[_-]?(?:peer|cert|verify)?\s*[:=]\s*(?:false|0|off)\b|insecure[_-]?skip[_-]?verify", "TLS verification disabled"),
                (r"(?<![\w.])eval\s*\(", "dynamic code evaluation"),
                (r"(?i)\b(?:md5|sha1)\s*\(", "weak hash for security use")],
})
EXT = {".py": "py", ".js": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".mjs": "js", ".cjs": "js", ".vue": "js",
       ".svelte": "js", ".go": "go", ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java", ".php": "php",
       ".rb": "rb", ".erb": "rb", ".cs": "cs", ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".hpp": "c", ".m": "c",
       ".mm": "c", ".sh": "sh", ".bash": "sh", ".zsh": "sh", ".tf": "tf", ".hcl": "tf",
       ".swift": "swift", ".rs": "rust", ".dart": "dart", ".pl": "pl", ".pm": "pl", ".lua": "lua", ".ex": "ex",
       ".exs": "ex", ".ps1": "ps", ".psm1": "ps", ".sql": "sql", ".html": "html", ".htm": "html", ".hbs": "html",
       ".mustache": "html", ".j2": "html", ".jinja": "html", ".twig": "html", ".blade.php": "html", ".ejs": "html",
       ".cshtml": "html", ".razor": "html", ".plist": "swift"}
DOCS = {".md", ".mdx", ".rst", ".txt", ".adoc", ".lock", ".sum", ".svg", ".min.js"}
SKIP = ("scp-ignore", "nosec", "security todo", "nosemgrep", "noqa: s")


def lang_of(path):
    p = path.replace("\\", "/").lower()
    base = os.path.basename(p)
    if "/.github/workflows/" in p or p.startswith(".github/workflows/"):
        return "gha"
    if base == "dockerfile" or base.startswith("dockerfile.") or base.endswith(".dockerfile") or base == "containerfile":
        return "docker"
    if base.endswith((".yaml", ".yml")) and re.search(r"k8s|kube|helm|charts?/|manifests?/|deploy", p):
        return "k8s"
    return EXT.get(os.path.splitext(p)[1]) or "generic"


def scan(path, text):
    if not text or "/node_modules/" in path or "/vendor/" in path or "/.git/" in path:
        return []
    ext = os.path.splitext(path.lower())[1]
    lang = lang_of(path)
    rules = [(r, f"possible {name} committed in code: move to env/secret manager and rotate it") for r, name in SECRETS]
    if ext not in DOCS and lang:
        rules += CODE[lang] + (CODE["generic"] if lang != "generic" else [])
    hits = []
    for i, line in enumerate(text.splitlines(), 1):
        low = line.lower()
        if len(line) > 2000 or any(s in low for s in SKIP):
            continue
        for rx, msg in rules:
            if re.search(rx, line):
                hits.append(f"- {os.path.basename(path)} (edit line {i}): {msg}")
                break
        if len(hits) >= 8:
            break
    return hits


def post_write(ev):
    ti = ev.get("tool_input", {})
    path = ti.get("file_path") or ti.get("notebook_path") or ""
    text = ti.get("content") or ti.get("new_string") or ""
    if ti.get("edits"):
        text = "\n".join(e.get("new_string", "") for e in ti["edits"])
    hits = scan(path, text)
    if not hits:
        return
    msg = ("[secure-coding-practice guard] Possible insecure patterns in what you just wrote:\n" + "\n".join(hits) +
           "\nFix them now unless the user explicitly asked for this (then add a `SECURITY TODO:` comment on that line "
           "and warn the user in one line). Ignore genuine false positives.")
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": msg}}))


# ---------- package install gate ----------
PIP_OPTS_WITH_ARG = {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
                     "--extra-index-url", "-t", "--target", "--python", "-f", "--find-links"}


def specs_from(tokens):
    if not tokens:
        return []
    t0 = os.path.basename(tokens[0])
    args = tokens[1:]
    eco, pkgs = None, []
    if t0 in ("npm", "pnpm", "yarn", "bun") and args and args[0] in ("i", "install", "add"):
        eco = "npm"; pkgs = args[1:]
    elif t0 in ("pip", "pip3") and args[:1] == ["install"]:
        eco = "pypi"; pkgs = args[1:]
    elif t0 in ("python", "python3") and args[:3] == ["-m", "pip", "install"]:
        eco = "pypi"; pkgs = args[3:]
    elif t0 == "uv" and (args[:1] == ["add"] or args[:2] == ["pip", "install"]):
        eco = "pypi"; pkgs = args[1:] if args[0] == "add" else args[2:]
    elif t0 == "poetry" and args[:1] == ["add"]:
        eco = "pypi"; pkgs = args[1:]
    elif t0 == "cargo" and args[:1] == ["add"]:
        eco = "crates"; pkgs = args[1:]
    elif t0 == "go" and args[:1] in (["get"], ["install"]):
        eco = "go"; pkgs = args[1:]
    elif t0 == "gem" and args[:1] == ["install"]:
        eco = "rubygems"; pkgs = args[1:]
    elif t0 == "bundle" and args[:1] == ["add"]:
        eco = "rubygems"; pkgs = args[1:]
    elif t0 == "composer" and args[:1] == ["require"]:
        eco = "packagist"; pkgs = args[1:]
    elif t0 in ("dart", "flutter") and args[:2] == ["pub", "add"]:
        eco = "pub"; pkgs = args[2:]
    elif t0 == "dotnet" and args[:2] == ["add", "package"]:
        eco = "nuget"; pkgs = args[2:3]
        if "--version" in args:
            pkgs = [f"{args[2]}@{args[args.index('--version') + 1]}"]
    if not eco:
        return []
    out, skip = [], False
    for a in pkgs:
        if skip:
            skip = False; continue
        if a in PIP_OPTS_WITH_ARG or a in ("--registry", "-v", "--version", "--features", "-F"):
            skip = True; continue
        if a.startswith("-") or "://" in a or a.startswith((".", "/", "~", "git+", "file:")) or a.endswith((".whl", ".tgz", ".tar.gz")) or a in ("./...", "...") :
            continue
        name, ver = a, None
        if eco == "pypi":
            m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(?:==\s*([\w.\-+]+))?", a)
            if not m:
                continue
            name, ver = m.group(1), m.group(2)
        elif eco == "pub" and ":" in a:
            name, ver = a.split(":", 1)
            ver = ver.lstrip("^") if re.match(r"^\^?\d", ver) else None
        elif eco == "packagist" and ":" in a:
            name, ver = a.split(":", 1)
            ver = ver if re.match(r"^\d[\w.\-]*$", ver) else None
        elif "@" in a[1:]:
            name, ver = a[0] + a[1:].split("@", 1)[0], a[1:].split("@", 1)[1]
            if ver in ("latest", "") or not re.match(r"^v?\d", ver):
                ver = None
        if eco == "go" and "." not in name.split("/")[0]:
            continue
        out.append(f"{eco}:{name}" + (f"@{ver}" if ver else ""))
    return out


def pre_bash(ev):
    cmd = ev.get("tool_input", {}).get("command", "")
    if not re.search(r"\b(?:install|add|get|require|i)\b", cmd):
        return
    specs = []
    for seg in re.split(r"&&|\|\||;|\|", cmd):
        try:
            toks = shlex.split(seg)
        except ValueError:
            continue
        while toks and (re.match(r"^\w+=", toks[0]) or toks[0] in ("sudo", "env", "npx", "time")):
            toks = toks[1:]
        specs += specs_from(toks)
    if not specs:
        return
    import dep_check
    from concurrent.futures import ThreadPoolExecutor
    try:
        with ThreadPoolExecutor(max_workers=8) as ex:
            results = list(ex.map(dep_check.check, specs[:20]))
    except Exception:
        return  # offline or registry error: don't block the user's work
    lines = [l for ls, _ in results for l in ls]
    text = "\n".join(lines)
    hard = re.search(r"DOES NOT EXIST|MALICIOUS", text)
    soft = any(bad for _, bad in results)
    if hard or (soft and "SCP_ALLOW_VULN=1" not in cmd):
        reason = ("[secure-coding-practice] Package check failed:\n" + text +
                  ("\nDo not install this. Find the correct, legitimate package." if hard else
                   "\nInstall the latest non-vulnerable, non-deprecated version or a maintained alternative instead. "
                   "Only if the user explicitly insists, prefix the command with SCP_ALLOW_VULN=1 and warn them."))
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                 "permissionDecisionReason": reason}}))


def main():
    if os.environ.get("SCP_GUARD", "").lower() in ("off", "0", "false"):
        return
    try:
        ev = json.load(sys.stdin)
    except Exception:
        return
    tool = ev.get("tool_name", "")
    if ev.get("hook_event_name") == "PreToolUse" and tool == "Bash":
        pre_bash(ev)
    elif tool in ("Write", "Edit", "MultiEdit"):
        post_write(ev)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        pass  # a guard must never break the session
    sys.exit(0)
