# CipherChat

**Secure one-to-one ephemeral messaging with end-to-end encryption and steganography.**
NUST SEECS · CS-353 Information Security · Group 16

| Member | CMS ID | Responsibility |
|---|---|---|
| Zainab Parveen | 550827 | Authentication, contact approvals, session security, access control |
| Muhammad Hassan | 544023 | E2EE messaging, relay, temporary storage and expiry, chat UI |
| Mohad Aamir Chaudhry | 569717 | PNG/Unicode modes, security tests, STRIDE documentation |

> Audio/voice steganography and group chat are **out of scope** (see the proposal).
> The codebase is adapted from an open-source classmate project (`StegChat1`) and
> reduced/amended to match this proposal. Credit the original author in your report.

## Features

- **Contact approval.** You can only message someone after they accept your request. Accepted contacts stay in both phone books.
- **One-to-one chat only.** The server checks approval and conversation membership on every send and on reconnect.
- **Three message modes**
  - **Normal** – end-to-end encrypted text.
  - **Image** – the encrypted text is hidden in a PNG (LSB steganography).
  - **Unicode** – the encrypted text is hidden in invisible zero-width characters inside visible cover text.
- **Client-side E2EE.** ECDH P-256 key agreement, AES-256-GCM, ECDSA signatures. Private keys are non-extractable and stay in the browser (IndexedDB). The server only relays ciphertext.
- **Ephemeral chat.** Temporary messages and stego attachments are deleted:
  - when **both participants have logged out**, or
  - after **10 minutes with no activity** from either participant (`CHAT_INACTIVITY_MINUTES`).
  Accounts and approved contacts are kept. Only a server-side last-activity timestamp is stored, never message content.
- **Security controls:** Argon2id password hashes, secure/HttpOnly/SameSite sessions, login rate limiting and lockout, CSRF protection, strict CSP/HSTS headers, safe DOM rendering (no `innerHTML`), parameterised SQL, metadata-only audit log.

## Run locally

Requires Python 3.10+, Node 18+ (for the JS tests only) and [mkcert](https://github.com/FiloSottile/mkcert) (the app serves HTTPS only).

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt

mkcert -install
mkdir certs
mkcert -cert-file certs/localhost.pem -key-file certs/localhost-key.pem localhost 127.0.0.1 ::1

copy .env.example .env
python -c "import secrets; print(secrets.token_hex(32))"   # paste into SECRET_KEY in .env

python app.py
```

Open <https://localhost:5000>. To try it, register two users (one normal and one private window), send a contact request, accept it, and chat.
For a quick expiry demo set `CHAT_INACTIVITY_MINUTES=0.5` in `.env`.

## Tests

```powershell
pytest -q
node --test tests/test_scanner.mjs tests/test_attachments.mjs tests/test_stego.mjs tests/test_text_stego.mjs tests/test_recommender.mjs
```

## Deploy

CipherChat needs a host that supports long-lived WebSocket connections (Render, Railway, Fly.io, a VPS). It will **not** work on serverless platforms such as Vercel. A `Dockerfile` and `render.yaml` are included.

1. Push this repo to GitHub.
2. On Render choose **New → Blueprint**, select the repo (it reads `render.yaml`).
3. After the first deploy set `APP_ORIGIN` to the service URL (for example `https://cipherchat.onrender.com`) and redeploy.
4. Run with **one** gunicorn worker (already configured); live connection state is in memory.

SQLite on a free instance resets when the instance restarts, which is acceptable for a demo; set `DATABASE_URL` to a PostgreSQL URL (`postgresql+psycopg://...`) for persistence.

## Original project material

`docs/` (step-by-step design notes), `evidence/` (test and analysis output), `tools/stego_analysis.py` and `PROJECT_STATUS_AUDIT.md` come from the original StegChat project and are kept. Audio steganography and audio attachments were removed from the code and from the docs; `evidence/` logs are historical (see `evidence/NOTE.md`). `wsgi_vercel.py` and `prepare_vercel.py` are the original Vercel hooks; use `wsgi.py` + the Dockerfile for a real deployment.

## Security documentation

See [docs/SECURITY.md](docs/SECURITY.md) for the OWASP/CIA mapping, STRIDE analysis and demo checklist.
