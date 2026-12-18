# CipherChat – Security Analysis

## 1. Controls, CIA goals and OWASP Top 10:2021

| Implemented control | Where | CIA | OWASP |
|---|---|---|---|
| Client-side E2EE: ephemeral ECDH P-256 → AES-256-GCM, ECDSA signature, replay and timestamp checks | `static/js/crypto.js`, `events.py` | Confidentiality, Integrity | A02 Cryptographic Failures |
| Approved contacts and participant authorization on every send and reconnect | `contacts.py`, `events.py`, `api.py` | Confidentiality, Integrity | A01 Broken Access Control |
| Argon2id password hashes, secure HttpOnly SameSite cookies, login rate limit + lockout, CSRF tokens | `auth.py`, `config.py` | Confidentiality, Availability | A07 Authentication Failures |
| Safe rendering (`textContent` only), strict CSP, input and envelope validation, parameterised SQL | `static/js/chat.js`, `events.py`, `app.py` | Integrity | A03 Injection (stored XSS) |
| Metadata-only audit events (no content, no keys) | `audit.py` | Accountability | A09 Logging & Monitoring Failures |
| Ephemeral storage: deletion on both-logout and after 10 min inactivity | `cleanup.py`, `events.py`, `auth.py` | Confidentiality | A04 Insecure Design |
| PNG structural scanner (signature, chunks, CRC, dimensions) before any decode | `scanner.py`, `static/js/scanner.js` | Integrity, Availability | A08 Software and Data Integrity |

## 2. STRIDE

| Threat | Example | Mitigation | Demo |
|---|---|---|---|
| **S**poofing | Impersonating a contact | Sessions + ECDSA signature per message; key-change warning (TOFU fingerprint) | Changed key blocks messages until trusted |
| **T**ampering | Modifying ciphertext in transit | AES-GCM tag + signature over the envelope | Altered message is rejected by the client |
| **R**epudiation | Denying an action | Metadata-only audit log of logins, contact changes, rejections | `logs/audit.log` |
| **I**nformation disclosure | Server operator or DB reader | Server stores only ciphertext; deleted on expiry; no-store caching headers | Inspect `pending_messages`: unreadable ciphertext |
| **D**enial of service | Login or message flooding | Login rate limit/lockout, per-socket send limits, size and queue caps | 6th rapid send returns `rate_limited` |
| **E**levation of privilege | Third party reads or joins a chat | Contact approval + recipient-only delivery rooms + ownership-checked ack | Non-contact send returns `contact not approved` |

## 3. Demonstration checklist

1. Third party (no contact approval) cannot send or receive → `contact not approved`.
2. Database shows only ciphertext; no plaintext anywhere on the server.
3. A message like `<script>alert(1)</script>` is shown as plain text.
4. Repeated wrong passwords trigger lockout / 429.
5. Leave a chat idle for `CHAT_INACTIVITY_MINUTES` (use 0.5 for the demo): queued messages disappear. Logging both users out deletes them immediately.
6. Image mode and Unicode mode round-trip a hidden message; the recipient sees the cover and the recovered secret.
