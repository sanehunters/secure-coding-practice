# Python secure coding

Scope: Python 3.10+ services and scripts, covering Django, Flask, FastAPI, SQLAlchemy, Pydantic, Jinja2, `requests`/`httpx` and packaging.
Mappings use `CWE · ASVS 5.0 requirement · OWASP Top 10:2025`.

## TL;DR rules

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

## Dangerous APIs → safe alternatives

| ID | Don't (insecure) | Do (secure) | Why / mapping |
|---|---|---|---|
| PY-02 | `cur.execute(f"SELECT * FROM u WHERE n='{n}'")` | `cur.execute("SELECT * FROM u WHERE n = %s", (n,))` | CWE-89 · V1.2.4 · A05:2025 |
| PY-02 | `session.execute(text(f"... {x}"))` | `session.execute(text("... WHERE id = :id"), {"id": x})`, `select(User).where(User.id == x)` | CWE-89 · V1.2.4 · A05:2025 |
| PY-02 | `Model.objects.raw(f"...")`, `.extra(where=[s])`, `RawSQL(s)` | ORM filters; `raw("... %s", [x])` | CWE-89 · V1.2.4 · A05:2025 |
| PY-02 | `order_by(request.GET["sort"])` | `order_by(SORTS.get(key, "created"))` against an allowlist | CWE-89 · V1.2.4 |
| PY-03 | `os.system(f"ping {h}")`, `subprocess.run(cmd, shell=True)` | `subprocess.run(["ping", "-c1", "--", h], check=True, timeout=10)` | CWE-78/88 · V1.2.5 · A05:2025 |
| PY-04 | `eval(expr)`, `exec(code)` | `ast.literal_eval(s)`, `json.loads(s)`, a dispatch dict | CWE-95 · V1.3.2 · A05:2025 |
| PY-04 | `importlib.import_module(user)`, `getattr(mod, user)()` | `HANDLERS = {"a": fa}`; `HANDLERS[key]` | CWE-470 · A05:2025 |
| PY-05 | `pickle.loads(data)`, `shelve`, `marshal.loads`, `jsonpickle.decode` | `json.loads` + Pydantic; sign server-side blobs with HMAC if they must round-trip | CWE-502 · V1.5.2 · A08:2025 |
| PY-05 | `yaml.load(s)`, `yaml.load(s, Loader=yaml.Loader)`, `yaml.unsafe_load` | `yaml.safe_load(s)` | CWE-502 · V1.5.2 · A08:2025 |
| PY-05 | `torch.load(f)` on downloaded models; `numpy.load(f, allow_pickle=True)` | `torch.load(f, weights_only=True)`; safetensors; `allow_pickle=False` | CWE-502 · A08:2025 |
| PY-06 | `xml.etree.ElementTree.fromstring(x)`, `minidom.parseString`, `lxml.etree.fromstring(x)` | `defusedxml.ElementTree.fromstring(x)`; lxml with `XMLParser(resolve_entities=False, no_network=True)` | CWE-611/776 · V1.5.1 · A02:2025 |
| PY-07 | `Environment()` (autoescape off), `render_template_string(user)` | `Environment(autoescape=select_autoescape())`; fixed template files | CWE-79/1336 · V1.3.7 · A05:2025 |
| PY-07 | `mark_safe(user)`, `Markup(user)`, `{{ x\|safe }}`, `{% autoescape off %}` | Default escaping; `format_html("<b>{}</b>", x)`; `bleach`/`nh3` for rich text | CWE-79 · V1.3.1 · A05:2025 |
| PY-08 | `requests.get(url, verify=False)`, `ssl._create_unverified_context()` | Default verification; `ssl.create_default_context()` | CWE-295 · V12.3.2 · A07:2025 |
| PY-08 | `requests.get(url)` (no timeout) | `requests.get(url, timeout=(3.05, 10))`; `httpx.Client(timeout=10)` | CWE-400 · V15.2.2 |
| PY-08 | `requests.get(request.args["url"])`, `urllib.request.urlopen(user)` | Allowlist the host and scheme, resolve and reject private IPs, `allow_redirects=False` | CWE-918 · V1.3.6 · V15.3.2 · A01:2025 |
| PY-09 | `random.random()`, `random.choice` for tokens; `uuid1()` | `secrets.token_urlsafe(32)`, `secrets.choice`, `uuid4()` | CWE-338 · V11.5.1 · A04:2025 |
| PY-09 | `hashlib.md5(pw)`, `sha256(pw)` for passwords | `argon2.PasswordHasher().hash(pw)`; Django `make_password` | CWE-916 · V11.4.2 · A04:2025 |
| PY-09 | `md5`/`sha1` for integrity; AES `MODE_ECB`; DES/RC4/Blowfish | SHA-256+; `cryptography` `AESGCM`; `hashlib.md5(b, usedforsecurity=False)` for non-security use only | CWE-327/328 · V11.3.2 · V11.4.1 · A04:2025 |
| PY-09 | `token == expected` | `hmac.compare_digest(token, expected)` | V11.2.4 |
| PY-10 | `tempfile.mktemp()`, `open("/tmp/x", "w")` | `tempfile.NamedTemporaryFile()`, `mkstemp()`, `TemporaryDirectory()` | CWE-377 · A01:2025 |
| PY-10 | `open(os.path.join(BASE, name))` | `p = (BASE / name).resolve(); p.is_relative_to(BASE.resolve())` | CWE-22 · V5.3.2 · A01:2025 |
| PY-10 | `tar.extractall(dest)`, `zipfile.extractall` on untrusted archives | `tar.extractall(dest, filter="data")`; check each zip member path and the total size | CWE-22/409 · V5.3.3 · V5.2.3 |
| PY-10 | `os.chmod(p, 0o777)`, world-writable files | `0o600` files, `0o700` dirs | CWE-732 · A01:2025 |
| PY-11 | `app.run(debug=True)`, `DEBUG = True` in production | Debug from env, defaulting to `False` | CWE-489 · V13.4.2 · A02:2025 |
| PY-11 | `SECRET_KEY = "dev"`, passwords in source | `os.environ["DJANGO_SECRET_KEY"]`, a vault | CWE-798 · V13.3.1 · A07:2025 |
| PY-12 | `jwt.decode(t, options={"verify_signature": False})`, no `algorithms` | `jwt.decode(t, key, algorithms=["ES256"], audience=AUD, issuer=ISS)` | CWE-347 · V9.1.1 · V9.2.3 · A04:2025 |
| PY-14 | `assert user.is_admin` | `if not user.is_admin: raise PermissionDenied` | V8.3.1 · V16.5.3 |
| PY-16 | `re.match(r"(a+)+$", s)` on long input | Bound the input length; `google-re2`; atomic groups `(?>...)` (3.11+) | CWE-1333 · V1.3.12 |
| PY-16 | `re.compile(user)` | `re.escape(user)` | V1.2.9 |
| PY-17 | `return redirect(request.GET["next"])` | `url_has_allowed_host_and_scheme(next, allowed_hosts={request.get_host()}, require_https=True)` | CWE-601 · V3.7.2 · A01:2025 |
| PY-18 | `logger.info("login %s pw=%s", u, pw)`; logging raw `\n` from users | Never log secrets; structured JSON logging escapes control characters | CWE-532/117 · V16.2.5 · V16.4.1 · A09:2025 |

## Framework specifics

**Django**
- Production settings:
  - `DEBUG=False`, `ALLOWED_HOSTS=[...]` and `SECRET_KEY` from the environment.
  - `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE`, `SESSION_COOKIE_HTTPONLY` (the default) and `SECURE_SSL_REDIRECT`.
  - `SECURE_HSTS_SECONDS>=31536000`, `SECURE_CONTENT_TYPE_NOSNIFF` and `X_FRAME_OPTIONS="DENY"`.
  - Django 6.0+ has built-in CSP via `SECURE_CSP`. Use `django-csp` on older versions.
- Gate deploys on `python manage.py check --deploy --fail-level WARNING`.
- Keep `CsrfViewMiddleware`. Don't use `@csrf_exempt` on cookie-authenticated views.
- `ModelForm`: set explicit `fields = [...]`, never `exclude` or `"__all__"` (CWE-915 · V15.3.3 · A08:2025).
- Use `LoginRequiredMiddleware` (Django 5.1+) or `@login_required`. Filter querysets by owner, e.g. `Doc.objects.get(pk=pk, owner=request.user)` (CWE-639 · V8.2.2).
- Don't use `|safe`, `mark_safe` or `{% autoescape off %}`. Build HTML fragments with `format_html()`.
- Uploads: set `DATA_UPLOAD_MAX_MEMORY_SIZE` and `FILE_UPLOAD_MAX_MEMORY_SIZE`, add `FileExtensionValidator`, store outside `STATIC_ROOT`, and serve through a view with authorization.
- DRF: set default `DEFAULT_PERMISSION_CLASSES = ["rest_framework.permissions.IsAuthenticated"]`, add throttling (`DEFAULT_THROTTLE_CLASSES`), list explicit serializer `fields`, and use `read_only_fields` for owner and role.

**Flask**
- Set `SECRET_KEY` from the environment, with `SESSION_COOKIE_SECURE=True`, `SESSION_COOKIE_HTTPONLY=True` and `SESSION_COOKIE_SAMESITE="Lax"`.
- Set `MAX_CONTENT_LENGTH`. Never use `app.run(debug=True)` or the Werkzeug debugger in production. Serve with gunicorn or uWSGI.
- Use Flask-WTF `CSRFProtect(app)` for form and cookie sessions. Flask-Talisman (or manual headers) provides CSP and HSTS.
- Serve files with `send_from_directory(dir, name)`, never `send_file(user_path)`. Use `render_template` with `.html` files, which autoescape. Never use `render_template_string` with input.
- Flask-CORS: use explicit `origins=[...]`, never `"*"` with `supports_credentials=True`.

**FastAPI / Starlette**
- Use Pydantic v2 models with `model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)`, and constrain fields with `Field(max_length=..., ge=..., pattern=...)`.
- Set `response_model=` (or return a DTO) so that ORM objects never leak extra fields (V15.3.1).
- Put authentication on the router (`APIRouter(dependencies=[Depends(current_user)])`) and check ownership inside handlers. `Security` scopes are not object-level authorization.
- `CORSMiddleware(allow_origins=[...], allow_credentials=True)` must not use `["*"]`. Use `TrustedHostMiddleware` and `HTTPSRedirectMiddleware` behind TLS termination as needed.
- Disable `/docs` and `/openapi.json` in production unless the API is public (V13.4.5). In `async def` routes, run blocking I/O in a threadpool to avoid self-DoS.

**SQLAlchemy**
- `text()` is only safe with bound parameters. `literal_column(user)`, `.order_by(text(user))` and string `filter()` are injection sinks.
- `Column.op(user)` and `getattr(Model, user)` also need allowlists.

**Jinja2 (standalone)**
- Use `Environment(loader=FileSystemLoader(dir), autoescape=select_autoescape(["html", "xml"]))`.
- For user-authored templates, use `jinja2.sandbox.ImmutableSandboxedEnvironment`. Even then, prefer a logic-less format such as `string.Template.safe_substitute`.

**Pydantic**
- `model_validate` is validation. `model_construct` skips validation and must never receive untrusted data.
- Use `SecretStr` for secrets so they don't appear in `repr` or logs.

## What scanners flag (write code that passes)

- **Bandit** (`bandit -r src -ll`). Don't write any of the following:
  - B102 `exec_used`, B307 `eval`.
  - B301 `pickle`, B302 `marshal`, B506 `yaml_load`, B614 `pytorch_load`.
  - B602 `subprocess_popen_with_shell_equals_true`, B605 `start_process_with_a_shell`, B603/B607 (partial path; use absolute paths or `shutil.which` checked at startup).
  - B608 `hardcoded_sql_expressions`, B610 `django_extra_used`, B611 `django_rawsql_used`.
  - B313–B320 xml_bad_* (use defusedxml).
  - B501 `request_with_no_cert_validation`, B323 `unverified_context`, B502–B504 bad SSL versions, B113 `request_without_timeout`.
  - B303/B324 weak hashes (md5/sha1, unless `usedforsecurity=False`), B304/B305 weak ciphers or ECB, B505 weak key sizes.
  - B311 `random`, B306 `mktemp_q`, B108 `hardcoded_tmp_directory`, B103 `set_bad_file_permissions`.
  - B105/B106/B107 hardcoded passwords, B104 `hardcoded_bind_all_interfaces`.
  - B201 `flask_debug_true`, B701 `jinja2_autoescape_false`, B702 `use_of_mako_templates`, B703 `django_mark_safe`, B704 `markupsafe_markup_xss`.
  - B202 `tarfile_unsafe_members`, B507 `ssh_no_host_key_verification`, B101 `assert_used`, B110 `try_except_pass`.
- **Semgrep `p/python`, `p/django`, `p/flask`, `p/bandit`:**
  - Commands and code: `python.lang.security.audit.subprocess-shell-true`, `dangerous-subprocess-use`, `dangerous-system-call`, `eval-detected`, `exec-detected`.
  - SQL: `python.lang.security.audit.formatted-sql-query`, `python.sqlalchemy.security.sqlalchemy-execute-raw-query`, `avoid-sqlalchemy-text`, `python.django.security.injection.sql.*`.
  - Deserialization and XML: `python.lang.security.deserialization.avoid-pyyaml-load`, `deserialization.pickle`, `use-defused-xml`.
  - TLS and transport: `python.requests.security.disabled-cert-validation`, `python.lang.security.audit.insecure-transport.*`.
  - Flask: `python.flask.security.audit.debug-enabled`, `render-template-string`, `secure-set-cookie`, `wtf-csrf-disabled`, `open-redirect`.
  - Jinja2: `python.jinja2.security.audit.autoescape-disabled-false`, `missing-autoescape-disabled`.
  - Django: `python.django.security.audit.csrf-exempt`, `avoid-mark-safe`, `raw-query`, `query-set-extra`, `secure-cookies`, `python.django.security.injection.mass-assignment`, `path-traversal-*`, `ssrf-*`.
  - JWT: `python.jwt.security.unverified-jwt-decode`, `jwt-none-alg`, `jwt-hardcode`.
  - FastAPI: `python.fastapi.security.wildcard-cors`.
- **CodeQL (`python`):**
  - Injection: `py/sql-injection`, `py/command-line-injection`, `py/shell-command-constructed-from-input`, `py/code-injection`, `py/template-injection`, `py/nosql-injection`, `py/ldap-injection`, `py/xpath-injection`.
  - Files and archives: `py/path-injection`, `py/tarslip`, `py/insecure-temporary-file`, `py/overly-permissive-file`.
  - Parsers and deserialization: `py/unsafe-deserialization`, `py/xxe`, `py/xml-bomb`.
  - Requests and redirects: `py/full-ssrf`, `py/partial-ssrf`, `py/url-redirection`, `py/reflective-xss`.
  - Templates and framework config: `py/jinja2-autoescape-false`, `py/flask-debug`, `py/csrf-protection-disabled`, `py/insecure-cookie`.
  - TLS and network: `py/request-without-cert-validation`, `py/insecure-protocol`, `py/insecure-default-protocol`, `py/paramiko-missing-host-key-validation`, `py/bind-socket-all-network-interfaces`.
  - Crypto: `py/weak-crypto-key`, `py/weak-cryptographic-algorithm`, `py/weak-sensitive-data-hashing`.
  - Data leaks: `py/clear-text-logging-sensitive-data`, `py/clear-text-storage-sensitive-data`, `py/stack-trace-exposure`, `py/log-injection`.
  - Regex: `py/redos`, `py/polynomial-redos`, `py/regex-injection`.
- When a finding is a true false positive (e.g. `subprocess.run` with a constant list), add a scoped `# nosec B603` or `# nosemgrep: <rule-id>` comment with a reason. Never suppress across the whole file.

## Dependency & config hygiene

- Lock dependencies with hashes: `uv lock`/`uv sync --locked`, or `pip-compile --generate-hashes` with `pip install --require-hashes -r requirements.txt` (CWE-1104 · V15.2.4 · A03:2025).
- In CI, run `pip-audit` (or OSV-Scanner) and Bandit/Semgrep. Generate an SBOM (`cyclonedx-py`) (V15.1.2).
- Use a private index with `--index-url` only, not `--extra-index-url`, which allows dependency confusion. Never `pip install` from a URL or git ref without pinning a commit and hash.
- Load secrets from the environment or a secret manager. Commit no `.env` files. `pydantic-settings` with `SecretStr` fields keeps secrets out of logs.
- Use supported Python only. Python 3.14 defaults `tarfile` extraction to `filter="data"`; pass it explicitly on 3.12–3.13.
- Run as non-root; never deploy with `--reload` or a debug server.

## Secure snippets

Parameterized SQL with psycopg and SQLAlchemy (PY-02):
```python
cur.execute("SELECT id, email FROM users WHERE org_id = %s AND email = %s", (org_id, email))

from sqlalchemy import select, text
stmt = select(User).where(User.org_id == org_id, User.email == email)
user = session.scalars(stmt).one_or_none()
rows = session.execute(text("SELECT id FROM audit WHERE actor = :a"), {"a": actor}).all()
SORTS = {"new": User.created_at.desc(), "name": User.name.asc()}
stmt = stmt.order_by(SORTS.get(sort_key, User.created_at.desc()))
```

FastAPI with a Pydantic boundary, router authentication, an ownership check and a response model (PY-01, PY-13):
```python
from pydantic import BaseModel, ConfigDict, Field
from fastapi import APIRouter, Depends, HTTPException

class NoteIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=1, max_length=200)
class NoteOut(BaseModel):
    id: int; title: str

router = APIRouter(dependencies=[Depends(current_user)])
@router.patch("/notes/{note_id}", response_model=NoteOut)
def update(note_id: int, body: NoteIn, user=Depends(current_user), db=Depends(get_db)):
    note = db.get(Note, note_id)
    if note is None or note.owner_id != user.id:
        raise HTTPException(status_code=404)
    note.title = body.title; db.commit()
    return note
```

Safe subprocess, YAML, XML, tokens and passwords (PY-03, PY-05, PY-06, PY-09):
```python
import subprocess, yaml, secrets, hmac
from defusedxml.ElementTree import fromstring
from argon2 import PasswordHasher

subprocess.run(["/usr/bin/git", "clone", "--depth=1", "--", repo_url, dest],
               check=True, timeout=120, shell=False)
cfg = yaml.safe_load(stream)
root = fromstring(xml_bytes)
token = secrets.token_urlsafe(32)
ok = hmac.compare_digest(provided_sig, expected_sig)
ph = PasswordHasher()                 # argon2id defaults
stored = ph.hash(password); ph.verify(stored, attempt)
```

Path containment, archive extraction and outbound HTTP (PY-08, PY-10):
```python
from pathlib import Path
import tarfile, ipaddress, socket, requests
from urllib.parse import urlsplit
BASE = Path("/srv/files").resolve()
def safe_path(name: str) -> Path:
    p = (BASE / name).resolve()
    if not p.is_relative_to(BASE): raise ValueError("path escapes base")
    return p
with tarfile.open(upload) as tf:
    tf.extractall(dest, filter="data")          # blocks abs paths, .., links out, devices
ALLOWED = {"api.partner.example"}
def fetch(url: str) -> requests.Response:
    u = urlsplit(url)
    if u.scheme != "https" or u.hostname not in ALLOWED: raise ValueError("blocked")
    for *_, sa in socket.getaddrinfo(u.hostname, 443):
        if not ipaddress.ip_address(sa[0]).is_global: raise ValueError("blocked")
    return requests.get(url, timeout=(3.05, 10), allow_redirects=False)
```

## References

- [../vendor/owasp-cheatsheets/cheatsheets/Django_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Django_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Django_REST_Framework_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Django_REST_Framework_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/FastAPI_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/FastAPI_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Deserialization_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Deserialization_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Query_Parameterization_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Query_Parameterization_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Server_Side_Template_Injection_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Server_Side_Template_Injection_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Password_Storage_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Password_Storage_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/](../vendor/owasp-asvs-5.0/5.0/en/) · [../vendor/owasp-top10/2025/docs/en/](../vendor/owasp-top10/2025/docs/en/)
- https://bandit.readthedocs.io/en/latest/plugins/index.html · https://codeql.github.com/codeql-query-help/python/ · https://semgrep.dev/p/python
- https://docs.djangoproject.com/en/stable/topics/security/ · https://docs.python.org/3/library/tarfile.html#extraction-filters
