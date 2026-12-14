# Privacy and data protection

Scope: handling personal and sensitive data in code: minimisation, classification, retention/deletion, encryption at rest, PII in logs/analytics/LLMs, consent, and hooks for data subject rights (access, export, rectification, erasure).

## TL;DR rules
- **PRIV-01** Collect and store only fields the feature needs; don't add "might be useful" columns, payload dumps or full request bodies.
- **PRIV-02** Classify every new field (public / internal / personal / sensitive personal / secret) at the model/schema level and handle by class.
- **PRIV-03** Return the minimum: explicit response DTOs/serializers with field allowlists; mask (last 4 digits) where full values aren't needed.
- **PRIV-04** Never log, trace or send to analytics/error trackers raw PII, credentials, tokens, payment or health data; log stable pseudonymous IDs.
- **PRIV-05** Never put personal data or tokens in URLs/query strings (they land in logs, history, referrers).
- **PRIV-06** Encrypt sensitive data at rest (storage-level always; field-level with KMS-managed keys for high-sensitivity fields); TLS in transit.
- **PRIV-07** Every personal-data store has a retention period enforced by code (TTL, scheduled purge), including backups, caches, search indexes, embeddings and logs.
- **PRIV-08** Implement data subject rights hooks: export, rectify, erase per user ID across all stores, including derived and third-party copies.
- **PRIV-09** Gate non-essential processing (analytics, marketing, third-party trackers, model training) on recorded, revocable consent; default off.
- **PRIV-10** Send personal data to third parties (SaaS, LLM providers, trackers) only when documented and necessary; strip or pseudonymise first.
- **PRIV-11** Use pseudonymisation (keyed HMAC/tokenisation) for analytics joins; plain hashes of emails/phones are reversible.
- **PRIV-12** Don't use production personal data in dev/test/fixtures; use synthetic data.
- **PRIV-13** Strip metadata (EXIF GPS, author) from user uploads unless the user consented to keep it.

Map: CWE-359, CWE-532, CWE-200, CWE-312, CWE-598 · ASVS 5.0 V14.1.1, V14.1.2, V14.2.1–V14.2.8, V14.3.1–V14.3.3, V11.7.2, V16.2.5 · OWASP A01:2025

## Minimisation and exposure
| Don't (insecure) | Do (secure) | Why / CWE |
|---|---|---|
| `return jsonify(user.__dict__)` / `res.json(user)` | `UserPublic.model_validate(user)` with explicit fields | CWE-200 · ASVS 5.0 V15.3.1 |
| Store full date of birth to check age ≥ 18 | Store `is_adult` / birth year if sufficient | Minimisation |
| Store full card number | Use the PSP token; store brand + last 4 | PCI scope |
| `GET /reset?email=a@b.com&token=...` | POST body; token single-use, short TTL | CWE-598 · ASVS 5.0 V14.2.1 |
| Cache personal responses in shared/CDN caches | `Cache-Control: no-store` / `private` | ASVS 5.0 V14.2.2, V14.3.2 |
| Personal data in `localStorage` | Server-side session; clear client storage on logout | ASVS 5.0 V14.3.1, V14.3.3 |
| Free-text "notes" fields that collect anything | Structured fields; warn users; scan/redact on input if needed | Uncontrolled collection |

## Logs, analytics, error tracking, LLMs
| Don't | Do |
|---|---|
| `log.info(f"user {email} logged in from {ip}")` | `log.info("login", extra={"user_id": uid})`; IP only if needed for security, with retention |
| Sentry/APM capturing request bodies, headers, cookies | Scrub via SDK hooks (`before_send`, denylist + allowlist); disable default PII sending |
| Analytics events carrying email/name | Pseudonymous ID (keyed HMAC); no free text |
| Third-party scripts on pages with sensitive data | Remove trackers from authenticated/sensitive pages (ASVS 5.0 V14.2.3) |
| Full customer records sent to an LLM provider | Send needed fields only; redact/tokenise; provider with no-training, bounded retention ([ai-llm-apps.md](ai-llm-apps.md)) |
| Logging full exceptions containing query params / ORM entities | Log error type + correlation ID; entity IDs only |

```python
import hmac, hashlib
def pseudonymise(value: str, key: bytes) -> str:
    # Keyed: not reversible by dictionary attack without the key (unlike plain sha256(email))
    return hmac.new(key, value.strip().lower().encode(), hashlib.sha256).hexdigest()

SCRUB = {"email", "phone", "name", "address", "dob", "ssn", "password", "token", "authorization"}
def scrub(event: dict) -> dict:
    return {k: ("[REDACTED]" if k.lower() in SCRUB else v) for k, v in event.items()}
```

## Classification in code
- Annotate fields where the framework allows (`Field(json_schema_extra={"pii": "sensitive"})`, custom column info, struct tags) so serializers, log scrubbers and export/erase jobs can find them.
- Keep a data inventory (store → fields → class → retention → processors); update it in the same PR that adds a field (ASVS 5.0 V14.1.1, V14.1.2).
- Special categories (health, biometrics, religion, sexual orientation, precise location, children's data) need explicit justification and stronger controls.

## Encryption at rest
| Don't | Do |
|---|---|
| Rely on "the DB is internal" | Storage/volume/bucket encryption on (KMS), plus TLS to the DB |
| Encrypt fields with a key in app config | Envelope encryption: KMS master key, per-record/per-tenant data keys, AES-256-GCM, unique nonces |
| Encrypt then need to search | Blind index (keyed HMAC) for equality lookup on encrypted fields |
| Base64/"obfuscation" as protection | Real encryption; base64 is encoding (ASVS 5.0 V14.1.1 counts it as unprotected) |
| Password stored encrypted | Password hashed with Argon2id/scrypt/bcrypt (not reversible) |

## Retention and deletion
- Define retention per class; implement with DB TTL indexes, partition drops or scheduled purge jobs, and test them (ASVS 5.0 V14.2.7).
- Erasure must reach: primary DB, read replicas, caches, search indexes, object storage, vector stores/embeddings, analytics, logs (via retention), queues/dead-letter queues, third-party processors (via their APIs). Backups expire on their schedule; record that.
- Prefer hard delete or crypto-shredding (delete the per-user data key) over a `deleted` flag for personal data.
- Keep a minimal tombstone (user ID + deletion timestamp) only if needed to prevent re-import.

## Consent and data subject rights hooks
| Capability | Implementation hook |
|---|---|
| Consent | Store purpose, version of notice, timestamp, source; check purpose-specific consent before processing; withdrawal takes effect immediately; default no consent |
| Access / export (portability) | `export_user_data(user_id)` gathering all classified fields into a machine-readable format (JSON/CSV), authenticated and rate-limited |
| Rectification | Edit flows for user-provided data; propagate to processors |
| Erasure | `erase_user(user_id)` orchestrating all stores above; idempotent; audit-logged without the erased data |
| Objection / restriction | Per-purpose processing flags checked in jobs and analytics pipelines |
| Authorization | Only the data subject (re-authenticated) or authorised staff can trigger export/erase; never by guessable ID (CWE-639) |

(GDPR terms used for concreteness: Art. 5 principles, Art. 7 consent, Arts. 15–21 rights, Art. 25 by design, Art. 32 security. Equivalent duties exist under CCPA/CPRA, LGPD and others; follow the user's jurisdiction.)

## References
- [../vendor/owasp-asvs-5.0/5.0/en/0x23-V14-Data-Protection.md](../vendor/owasp-asvs-5.0/5.0/en/0x23-V14-Data-Protection.md)
- [../vendor/owasp-cheatsheets/cheatsheets/User_Privacy_Protection_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/User_Privacy_Protection_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Logging_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Logging_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Cryptographic_Storage_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Cryptographic_Storage_Cheat_Sheet.md)
- [../vendor/owasp-top10/2025/docs/en/A01_2025-Broken_Access_Control.md](../vendor/owasp-top10/2025/docs/en/A01_2025-Broken_Access_Control.md)
- GDPR text: https://eur-lex.europa.eu/eli/reg/2016/679/oj
