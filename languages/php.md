# PHP (Laravel, Symfony, plain PHP 8.x)

Scope: server-side PHP 8.1+ code, including Laravel 10+ and Symfony 6.4+. Read TL;DR first; tables after it are lookup material.

## TL;DR rules

- **PHP-01** Query with prepared statements and bound parameters only (PDO `prepare`/`execute`, Eloquent/Query Builder bindings, Doctrine `setParameter`). Never interpolate request data into SQL, including in `*Raw()` methods. `CWE-89 · ASVS 5.0 V1.2.4 · OWASP A05:2025`
- **PHP-02** Create PDO with `PDO::ATTR_EMULATE_PREPARES => false` and `PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION`. `CWE-89`
- **PHP-03** Map column names, sort directions and table names through an allow-list array. Placeholders cannot bind identifiers. `CWE-89 · ASVS 5.0 V1.2.4`
- **PHP-04** Never pass user input to `include`/`require`/`include_once`/`require_once`. Pick the file from a fixed map. `CWE-98 · CWE-22 · ASVS 5.0 V5.3.2`
- **PHP-05** Never call `unserialize()` on untrusted data, cookies, or cache entries an attacker can write. Use `json_decode($s, true, 512, JSON_THROW_ON_ERROR)`. `CWE-502 · ASVS 5.0 V1.5.2 · OWASP A08:2025`
- **PHP-06** Add `declare(strict_types=1);` to every file. Compare with `===`/`!==`, `in_array($x, $a, true)`, and `match` (not `switch`). Compare secrets with `hash_equals()`. `CWE-697 · CWE-208 · ASVS 5.0 V15.3.5, V11.2.4`
- **PHP-07** Hash passwords with `password_hash($pw, PASSWORD_ARGON2ID)` (or `PASSWORD_DEFAULT`) and check them with `password_verify()` + `password_needs_rehash()`. Never use `md5`/`sha1`/`crypt` for passwords. `CWE-916 · ASVS 5.0 V11.4.2`
- **PHP-08** Escape output by context. In templates, rely on Blade `{{ }}` and Twig autoescape. In raw PHP, use `htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8')`. Do not use `{!! !!}` or `|raw` on user data. `CWE-79 · ASVS 5.0 V1.2.1, V3.2.2`
- **PHP-09** Run commands as argument arrays: Symfony `Process(['cmd', $arg])` / `Illuminate\Support\Facades\Process::run([...])` / `proc_open([...])`. Never pass user data to `exec`/`system`/`shell_exec`/`passthru`/backticks. `CWE-78 · ASVS 5.0 V1.2.5`
- **PHP-10** For uploads: check size, check the extension against an allow-list, sniff the MIME type with `finfo`, save under a random name outside the web root, and never execute or `include` an uploaded file. `CWE-434 · ASVS 5.0 V5.2.1, V5.2.2, V5.3.1`
- **PHP-11** Never call `eval`, `assert` with strings, `preg_replace` with `/e`, `create_function`, `extract($_REQUEST)`, or `$$var` on input. `CWE-95 · CWE-621 · ASVS 5.0 V1.3.2`
- **PHP-12** Mass assignment: list `$fillable` in Eloquent models (never `$guarded = []` or `Model::unguard()`), and pass `$request->validated()` / `$request->safe()->only([...])`, not `$request->all()`. `CWE-915 · ASVS 5.0 V15.3.3`
- **PHP-13** Use `random_bytes()` / `random_int()` for tokens. Never use `rand`, `mt_rand`, `uniqid`, or `lcg_value` for security. `CWE-338 · ASVS 5.0 V11.5.1`
- **PHP-14** Keep CSRF protection on (`@csrf`, Symfony form CSRF). Set session cookies `Secure`, `HttpOnly`, `SameSite=Lax`, and set `session.use_strict_mode=1`. `CWE-352 · CWE-614 · ASVS 5.0 V3.5.1, V3.3.1, V3.3.4`
- **PHP-15** In production: `APP_DEBUG=false` / `APP_ENV=prod`, `display_errors=Off`, `expose_php=Off`, `allow_url_include=Off`. Run `composer audit` in CI. `CWE-209 · CWE-1395 · ASVS 5.0 V13.4.2, V15.2.1 · OWASP A02:2025, A03:2025`

## Dangerous APIs → safe alternatives

| Don't (insecure) | Do (secure) | Why / CWE |
|---|---|---|
| `$pdo->query("... WHERE id = $id")` | `$st = $pdo->prepare('... WHERE id = ?'); $st->execute([$id]);` | SQLi · CWE-89 |
| `DB::select("... '$name'")`, `whereRaw("name = '$n'")` | `DB::select('... = ?', [$n])`, `whereRaw('name = ?', [$n])`, `where('name', $n)` | CWE-89 |
| `orderBy($request->sort)` / `orderByRaw($s)` | `orderBy(['name'=>'name','date'=>'created_at'][$s] ?? 'id')` | Identifier injection · CWE-89 |
| `include $_GET['page'] . '.php';` | `include __DIR__ . '/pages/' . (PAGES[$p] ?? 'home.php');` | LFI/RFI · CWE-98 |
| `unserialize($_COOKIE['cart'])` | `json_decode($c, true, 512, JSON_THROW_ON_ERROR)`. If legacy data forces `unserialize`, pass `['allowed_classes' => false]` and sign the data with HMAC | Object injection · CWE-502 |
| `$a == $b` (tokens, hashes, IDs) | `hash_equals($known, $given)`; `===` elsewhere | Type juggling, timing · CWE-697, CWE-208 |
| `in_array($role, $allowed)` / `array_search` | `in_array($role, $allowed, true)` | Loose comparison · CWE-697 |
| `strcmp($pw, $in) == 0` | `hash_equals()` / `password_verify()` | `strcmp(array, string)` returns `null`, which `== 0` treats as a match · CWE-697 |
| `md5($pw)`, `sha1($pw)`, `hash('sha256', $pw)` | `password_hash($pw, PASSWORD_ARGON2ID)` | CWE-916 |
| `echo $_GET['q'];` | `echo htmlspecialchars($q, ENT_QUOTES \| ENT_SUBSTITUTE \| ENT_HTML5, 'UTF-8');` | XSS · CWE-79 |
| `exec("convert $in $out")` | `(new Process(['convert', '--', $in, $out]))->mustRun();` | CWE-78 / CWE-88 |
| `escapeshellcmd($cmd)` | Argument array (above). Use `escapeshellarg()` per argument only as a last resort | `escapeshellcmd` does not stop argument injection · CWE-88 |
| `file_get_contents($userUrl)`, `curl` on user URLs | Allow-list scheme and host, resolve the host and block private ranges, disable redirects | SSRF · CWE-918 |
| `header('Location: ' . $_GET['next'])` | Redirect only to a relative path or an allow-listed host | Open redirect · CWE-601 |
| `rand()`, `mt_rand()`, `uniqid()` for tokens | `bin2hex(random_bytes(32))`, `random_int()` | CWE-338 |
| `simplexml_load_string($x, null, LIBXML_NOENT)` | Default flags (libxml ≥ 2.9 does not load external entities). Never pass `LIBXML_NOENT` or `LIBXML_DTDLOAD` | XXE · CWE-611 |
| `extract($_POST)`, `parse_str($q)` into scope, `$$name` | Read explicit keys from validated arrays | Variable overwrite · CWE-621 |
| `fopen($_GET['f'])`, `file_exists('phar://...')` | `basename()` + `realpath()` + prefix check against the base dir; reject `://` wrappers | Path traversal, phar · CWE-22 |
| `mail($to, $subj, $body, "From: $userInput")` | Symfony Mailer / Laravel Mail with typed addresses | Header injection · CWE-93 |

## Framework specifics

**Laravel**
- Query Builder/Eloquent bind values automatically, but `DB::raw`, `selectRaw`, `whereRaw`, `havingRaw`, `orderByRaw` and `groupByRaw` take raw SQL. Pass bindings as the 2nd argument, and never pass a column name taken from the request.
- Validate with a `FormRequest`, then use `$request->validated()`. Always add `'id' => 'integer'` / `'email' => 'email:rfc'`-style rules.
- Authorization: use Policies with `$this->authorize('update', $post)` or `Gate::authorize`. Scope lookups to the owner (`$request->user()->posts()->findOrFail($id)`) to prevent IDOR (CWE-639, ASVS V8.2.2).
- Blade `{{ $x }}` escapes. `{!! $x !!}` does not; use it only for HTML you sanitized with a vetted HTML sanitizer (for example `symfony/html-sanitizer`).
- Uploads: `$request->validate(['file' => 'required|file|mimes:pdf,png|max:5120'])`, then `$file->store('uploads', 's3')` (generates a random `hashName()`). Never use `getClientOriginalName()` in a path.
- Keep `APP_KEY` secret and rotate it if leaked. Laravel's encrypted cookies and some queue/cache payloads are serialized, so a leaked key can lead to RCE.
- `Crypt::encryptString()` for app-level encryption; `Hash::make()` for passwords (driver `argon2id` or `bcrypt`).
- CSRF: keep `ValidateCsrfToken` (`VerifyCsrfToken` before Laravel 11) on web routes. Keep `$except` lists to webhook routes that verify signatures.
- Signed URLs: `URL::temporarySignedRoute()` + `signed` middleware.

**Symfony**
- Doctrine: use `createQueryBuilder()->where('u.email = :e')->setParameter('e', $e)` or `$conn->executeQuery($sql, [$v], [ParameterType::STRING])`. Never concatenate strings into DQL.
- Twig autoescape is on by default (`html`). Don't add `|raw` to user data, and don't build templates from user strings (`createTemplate($userInput)` is SSTI, CWE-1336, ASVS V1.3.7).
- Forms carry a CSRF token by default; keep `csrf_protection: true`. For non-form POST actions, call `$this->isCsrfTokenValid('id', $token)`.
- Passwords: `UserPasswordHasherInterface` with `algorithm: auto` in `security.yaml`.
- Access control: put `#[IsGranted('ROLE_X')]` on controllers and use Voters for object-level checks.
- `Process` component with an array command. `Filesystem` + `Path::canonicalize()` for path handling.
- Disable the profiler and debug in prod (`APP_ENV=prod`, `APP_DEBUG=0`). Never deploy `web_profiler` routes.

**Plain PHP sessions**: call `session_regenerate_id(true)` after login. `session.cookie_secure=1`, `session.cookie_httponly=1`, `session.cookie_samesite=Lax`, `session.use_only_cookies=1`, `session.use_strict_mode=1`.

## What scanners flag (write code that passes)

Psalm `--taint-analysis` issue types, Semgrep `p/php` / `p/phpcs-security-audit`, and SonarQube PHP rules flag the following. Don't write:
- Request data (`$_GET/$_POST/$_COOKIE/$_REQUEST/$_SERVER`, `$request->input()`) flowing into a SQL string (Psalm `TaintedSql`), into `echo`/`print` (`TaintedHtml`), into a shell function (`TaintedShell`), into `include`/`require` (`TaintedInclude`), into `unserialize` (`TaintedUnserialize`), into file paths (`TaintedFile`), into `eval` (`TaintedEval`), into `header()` (`TaintedHeader`), into `curl`/`file_get_contents` URLs (`TaintedSSRF`), or into dynamic callables (`TaintedCallable`).
- `==` with a string literal, a hash, or `"0e…"` values; `in_array`/`array_search` without `true`.
- `md5`/`sha1` near "password", `crypt()`, `mcrypt_*`, `openssl_encrypt(..., 'aes-*-ecb')`, or a hardcoded IV/key.
- `rand`/`mt_rand`/`uniqid`/`str_shuffle` for tokens.
- `curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false)` or `CURLOPT_SSL_VERIFYHOST, 0` (CWE-295).
- `ini_set('display_errors', 1)`, `phpinfo()`, `var_dump`/`print_r` of request or exception data in responses.
- `{!! $var !!}` and `|raw` on variables, `Model::unguard()`, `$guarded = []`, `$request->all()` passed to `create`/`update`/`fill`.
- Hardcoded secrets in config/PHP files. Read them from `env()` only inside `config/*.php`, and from a secret manager in prod.

Suppress only with an inline justification (`/** @psalm-suppress TaintedSql reason: allow-listed */`), never project-wide.

## Dependency & config hygiene

- Commit `composer.lock`. Install with `composer install --no-dev --classmap-authoritative` in prod. Run `composer audit` (fails on known advisories) in CI. `CWE-1395 · ASVS 5.0 V15.2.1 · OWASP A03:2025`
- Keep `"config": {"secure-http": true}` (the default) and only use trusted repositories. Composer 2.7+ blocks plugins unless you list them in `allow-plugins`; list only the plugins you need.
- php.ini (prod): `display_errors=Off`, `log_errors=On`, `expose_php=Off`, `allow_url_include=Off`, `allow_url_fopen=Off` (unless needed), `session.*` as above, `open_basedir` to the app dir, `disable_functions` for `exec,passthru,shell_exec,system,proc_open,popen` when they are unused.
- Web server: document root = `public/` only. Deny execution of PHP in upload/storage directories. Don't serve `.env`, `.git`, or `composer.*`. `ASVS 5.0 V13.4.1, V5.3.1`
- Run a supported PHP version (security support). Treat EOL PHP as a vulnerability.

## Secure snippets

PDO connection + query:
```php
<?php declare(strict_types=1);
$pdo = new PDO($dsn, $user, $pass, [
    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_EMULATE_PREPARES   => false,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
]);
$sortCols = ['name' => 'name', 'created' => 'created_at'];
$col  = $sortCols[$_GET['sort'] ?? ''] ?? 'id';
$st = $pdo->prepare("SELECT id, name FROM users WHERE org_id = :org ORDER BY $col LIMIT 50");
$st->execute(['org' => $orgId]);
```

Password storage:
```php
$hash = password_hash($password, PASSWORD_ARGON2ID);
if (!password_verify($input, $user->hash)) { throw new AuthFailed(); }
if (password_needs_rehash($user->hash, PASSWORD_ARGON2ID)) { $user->hash = password_hash($input, PASSWORD_ARGON2ID); }
```

Upload (plain PHP):
```php
$allowed = ['image/png' => 'png', 'image/jpeg' => 'jpg', 'application/pdf' => 'pdf'];
$f = $_FILES['doc'] ?? null;
if (!$f || $f['error'] !== UPLOAD_ERR_OK || $f['size'] > 5_000_000) { throw new BadRequest(); }
$mime = (new finfo(FILEINFO_MIME_TYPE))->file($f['tmp_name']);
$ext  = $allowed[$mime] ?? throw new BadRequest('type');
$name = bin2hex(random_bytes(16)) . '.' . $ext;
if (!move_uploaded_file($f['tmp_name'], '/srv/app/storage/uploads/' . $name)) { throw new RuntimeException(); }
```

Safe include and path resolution:
```php
const PAGES = ['home' => 'home.php', 'about' => 'about.php'];
require __DIR__ . '/pages/' . (PAGES[$_GET['p'] ?? 'home'] ?? 'home.php');

$base = realpath('/srv/app/storage/files');
$path = realpath($base . '/' . basename($name));
if ($path === false || !str_starts_with($path, $base . DIRECTORY_SEPARATOR)) { throw new NotFound(); }
```

Laravel controller (mass assignment + authz + command):
```php
public function update(UpdatePostRequest $request, Post $post): RedirectResponse
{
    $this->authorize('update', $post);
    $post->update($request->safe()->only(['title', 'body']));
    Process::run(['pdftotext', '--', $post->pdfPath(), '-'])->throw();
    return to_route('posts.show', $post);
}
```

## References

- [../vendor/owasp-cheatsheets/cheatsheets/Laravel_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Laravel_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Symfony_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Symfony_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/PHP_Configuration_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/PHP_Configuration_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Query_Parameterization_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Query_Parameterization_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Deserialization_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Deserialization_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/File_Upload_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/File_Upload_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Password_Storage_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Password_Storage_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Mass_Assignment_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Mass_Assignment_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md](../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- https://www.php.net/manual/en/security.php · https://psalm.dev/docs/security_analysis/ · https://laravel.com/docs/security · https://symfony.com/doc/current/security.html
