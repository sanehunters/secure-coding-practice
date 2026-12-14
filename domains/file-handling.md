# File handling, uploads and paths

Scope: accepting, storing, processing and serving files. Covers filesystem paths, archives, symlinks, temp files, document and image parsers. XML, YAML and archive bombs: [deserialization-parsers.md](deserialization-parsers.md).

## TL;DR rules
- **FILE-01** **Never build filesystem paths from user input.** Store files under a server-generated ID (UUID) and keep the original name only as metadata.
- **FILE-02** If a user-influenced path is unavoidable, canonicalise it (`realpath`) and verify it is **inside the base directory** after resolving symlinks, or use an `openat2(RESOLVE_BENEATH)`/`os.Root`-style API.
- **FILE-03** Allow-list file **extensions and content types** per feature. Verify the magic bytes or parse the file. Never trust the client `Content-Type` or the filename.
- **FILE-04** Enforce **size limits** at the proxy and in the app (streaming), plus per-user quota, file count, image pixel dimensions and archive uncompressed size and entry count.
- **FILE-05** Store uploads **outside the webroot**, ideally in object storage, on a non-executable volume with no script handlers.
- **FILE-06** Serve user files from a **separate cookie-less origin** with `Content-Disposition: attachment`, the correct `Content-Type` and `nosniff`, or via short-lived signed URLs after an authorization check.
- **FILE-07** Archives: reject entries with absolute paths, `..`, drive letters or symlinks (**zip slip**), and cap the total uncompressed size and ratio (**zip bomb**).
- **FILE-08** Re-encode images (strip metadata, normalise the format) and convert or sanitize documents in a **sandboxed, resource-limited worker**, never in the web process.
- **FILE-09** Scan untrusted files with AV or a content-disarm service before making them available. Quarantine until clean.
- **FILE-10** Avoid TOCTOU: open once, then operate on the **file descriptor** (`fstat`, `O_NOFOLLOW`, `O_EXCL`). Do not `exists()` then `open()`.
- **FILE-11** Temp files: use the language's secure API (`mkstemp`, `tempfile`, `Files.createTempFile`, `os.CreateTemp`) with 0600 permissions, and delete them in `finally`.
- **FILE-12** Create files with least-privilege permissions (0600/0640, explicit umask); never 0777.
- **FILE-13** Authorize every download and every delete per object (→ AUTHZ-03), including thumbnails and derived files.
- **FILE-14** Sanitize filenames before reflecting them in headers, HTML or emails (RFC 6266 `filename*`).
- **FILE-15** Strip sensitive metadata (EXIF GPS, author, revision history) unless the user consents to keeping it.

## Upload validation
| ID | Don't (insecure) | Do (secure) | Why / mapping |
|---|---|---|---|
| FILE-03 | Check `file.mimetype` from the request, or `endswith(".jpg")` | Allow-list the extension, check magic bytes (libmagic or `file-type`), *and* parse or decode with the target library | CWE-434, CWE-646 · ASVS 5.0 V5.2.2 · A06:2025 |
| FILE-03 | Deny-list `.php`, `.jsp` | Allow-list (`{".png",".jpg",".pdf"}`). Double extensions (`a.php.jpg`), trailing dots or spaces, `::$DATA` and case variants fail closed | CWE-434, CWE-184 |
| FILE-04 | Read the whole upload into memory, then check the size | Stream with a hard byte limit (`client_max_body_size`, `MaxRequestBodySize`, `multer limits`) | CWE-400, CWE-770 · ASVS 5.0 V5.2.1 |
| FILE-04 | Accept a 50000×50000 PNG | Read the dimensions from the header first; reject above the pixel cap (decompression or pixel flood) | CWE-409 · ASVS 5.0 V5.2.6 |
| FILE-04 | No per-user limits | Quota on bytes and file count per user or tenant | ASVS 5.0 V5.2.4 |
| FILE-09 | Publish immediately | Quarantine bucket, async AV/CDR scan, publish only on a clean result | ASVS 5.0 V5.4.3 |
| FILE-15 | Keep EXIF GPS, author metadata | Re-encode and strip metadata | CWE-359 · ASVS 5.0 V14.2.8 |

## Storage and serving
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| FILE-05 | Save to `public/uploads/<original name>` | Save to object storage or a non-webroot dir under `<uuid>`; keep the name and type in the DB | CWE-552, CWE-219 · ASVS 5.0 V5.3.1, V5.3.2 · A01:2025 |
| FILE-05 | Executable upload dir (PHP/CGI handlers, `.htaccess` honoured) | Disable script execution; `noexec` mount; serve as static bytes | CWE-434 · ASVS 5.0 V5.3.1 |
| FILE-06 | Serve user HTML or SVG inline on the app origin | Serve from a sandbox domain, `Content-Disposition: attachment`, `CSP: sandbox`, `nosniff` | CWE-79 · ASVS 5.0 V3.2.1 |
| FILE-14 | `Content-Disposition: attachment; filename="${name}"` | `filename="safe_ascii.ext"; filename*=UTF-8''<pct-encoded>`; strip CR/LF, quotes and path separators | CWE-113 · ASVS 5.0 V5.4.2 |
| FILE-13 | `GET /files/<id>` with no owner check; public buckets | Authorize per request, or issue pre-signed URLs scoped to one object with a short TTL (minutes) | CWE-639 · A01:2025 |
| FILE-16 | The web tier serves backups, `.git`, `.env`, `*.bak` | Serve only allow-listed extensions from a dedicated static dir | CWE-538 · ASVS 5.0 V13.4.1, V13.4.7 |

## Path traversal (FILE-01/02)
| Don't | Do | Why / mapping |
|---|---|---|
| `open(BASE + "/" + request.args["f"])` | Map an ID to a stored path (`files[id].path`) | CWE-22 · ASVS 5.0 V5.3.2 · A01:2025 |
| `if ".." not in name` (bypassed by encodings, `..\\`, absolute paths, NUL) | Resolve, then check containment (below); reject NUL bytes | CWE-22, CWE-23, CWE-36 |
| `path.join(base, user)` assumed safe (an absolute `user` replaces `base`) | `realpath` + prefix check with a trailing separator, or a rooted API | CWE-36 |
| Check the path, then open it later (symlink swapped in between) | Open with `O_NOFOLLOW` / `openat2(RESOLVE_BENEATH)`; Go ≥ 1.24 `os.Root`; operate on the fd | CWE-59, CWE-367 · ASVS 5.0 V15.4.2 |
| PHP `include($_GET['page'])` | Map keys to fixed include files | CWE-98 · A05:2025 |

```python
from pathlib import Path
BASE = Path("/srv/app/data").resolve()
def safe_path(user_rel: str) -> Path:
    if "\x00" in user_rel:
        raise ValueError("bad path")
    p = (BASE / user_rel).resolve()          # resolves .. and symlinks
    if not p.is_relative_to(BASE):           # Python 3.9+
        raise PermissionError("path escapes base")
    return p
# Still prefer: store as BASE / f"{uuid4()}" and never accept a path at all.
```

```go
// Go 1.24+: traversal- and symlink-escape-resistant access
root, err := os.OpenRoot("/srv/app/data")
if err != nil { return err }
defer root.Close()
f, err := root.Open(userRel)   // fails if userRel escapes root (incl. via symlinks)
```

## Archives (FILE-07)
| Don't | Do | Why / mapping |
|---|---|---|
| `zip.extractall(dest)` / `tar.extractall(dest)` on untrusted archives | Iterate entries; reject absolute paths, `..`, symlinks and hardlinks; check containment of each resolved target. Python ≥ 3.12: `tar.extractall(filter="data")` | CWE-22 · ASVS 5.0 V5.3.3, V5.2.5 |
| Trust the declared sizes in headers | Count actual bytes while extracting; abort over a total-size cap, entry-count cap or ratio cap (for example > 100:1) | CWE-409 · ASVS 5.0 V5.2.3 |
| Recursive extraction of nested archives | Limit nesting depth (1–2) or reject nested archives | CWE-409 |
| Preserve archive permissions and owners (setuid) | Extract with fixed safe modes; never set owner or setuid | CWE-281 |

## Parsers for images, documents and media (FILE-08)
- **Untrusted files are attacker-controlled parser input.** ImageMagick, Ghostscript, LibreOffice, ffmpeg, PDF renderers, ExifTool and font engines have a long RCE history.
- Run converters in an **isolated sandbox**: a separate container or microVM, seccomp, no network, read-only FS, CPU, memory and time limits, a non-root user. ASVS 5.0 V15.2.5.
- ImageMagick: restrictive `policy.xml` (disable `MVG`, `MSL`, `PS`, `EPS`, `PDF`, `XPS`, `URL`, `@`-file reads), set resource limits, allow-list coders.
- Prefer memory-safe decoders where they exist (Rust `image`, `pdf.js` in sandboxed contexts, WebAssembly-sandboxed libraries).
- Office files are ZIPs containing XML: apply the archive and XXE rules. Disable macros and external links in converters.
- Server-side HTML-to-PDF and headless browsers: block network access (SSRF: `file://`, metadata IPs) and disable JS if it is not needed (→ SSRF-10).

## Temp files and permissions
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| FILE-11 | `/tmp/upload_` + username, `mktemp()` (name only), `tempfile.mktemp` | `tempfile.NamedTemporaryFile(delete=True)`, `mkstemp`, `Files.createTempFile` (0600), `os.CreateTemp` | CWE-379, CWE-379 · A01:2025 |
| FILE-10 | `if not os.path.exists(p): open(p, "w")` | `os.open(p, os.O_CREAT \| os.O_EXCL \| os.O_WRONLY \| os.O_NOFOLLOW, 0o600)` | CWE-367 · ASVS 5.0 V15.4.2 |
| FILE-12 | `chmod 777`; default umask in daemons | Explicit 0600/0640; dirs 0700/0750; `umask(077)` for daemons | CWE-732, CWE-276 · A01:2025 |
| FILE-11 | Leave temp files after a crash | `finally` or context manager cleanup; periodic sweeper; temp dir on tmpfs where suitable | CWE-459 |

## References
- [../vendor/owasp-cheatsheets/cheatsheets/File_Upload_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/File_Upload_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Path_Traversal_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Path_Traversal_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Server_Side_Document_and_Media_Rendering_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Server_Side_Document_and_Media_Rendering_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x14-V5-File-Handling.md](../vendor/owasp-asvs-5.0/5.0/en/0x14-V5-File-Handling.md)
- [../vendor/owasp-top10/2025/docs/en/A01_2025-Broken_Access_Control.md](../vendor/owasp-top10/2025/docs/en/A01_2025-Broken_Access_Control.md), [A06_2025-Insecure_Design.md](../vendor/owasp-top10/2025/docs/en/A06_2025-Insecure_Design.md)
- Go `os.Root`: https://pkg.go.dev/os#Root · Python tarfile extraction filters: https://docs.python.org/3/library/tarfile.html#extraction-filters · RFC 6266: https://www.rfc-editor.org/rfc/rfc6266
