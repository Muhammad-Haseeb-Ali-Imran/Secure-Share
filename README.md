<div align="center">

# 🔐 SecureShare 

**Encrypted, resumable, audited file sharing for trusted LANs.**

🔗 **Live Demo:** [secureshare-portal.vercel.app](https://secureshare-portal.vercel.app)

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React_18-61DAFB?logo=react&logoColor=black)
![Vite](https://img.shields.io/badge/Vite-646CFF?logo=vite&logoColor=white)
![AES-256-GCM](https://img.shields.io/badge/AES--256--GCM-at_rest-2ea44f)
![Argon2id](https://img.shields.io/badge/Argon2id-passwords-2ea44f)
![TOTP 2FA](https://img.shields.io/badge/TOTP_2FA-Google_Authenticator-2ea44f)
![Tests](https://img.shields.io/badge/tests-25_passing_cases-brightgreen)

*Upload once · Encrypt automatically · Share deliberately · Verify on download*

<br>

<img src="assets/image_765bc79b.jpg" alt="SecureShare overview: AES-256-GCM segment encryption, SHA-256 fingerprint verification, RBAC with live revocation, resumable chunked uploads and a full audit trail" width="900">

</div>

---

## ✨ Highlights

- 🔒 **Authenticated encryption at rest** — files are stored as AES-256-GCM segments; tampering, truncation, or reordering is detected on download.
- 📦 **Resumable chunked uploads** — interrupted transfers pick up where they stopped, verified end to end with SHA-256.
- 🧾 **Fingerprint verification** — the browser hashes before upload and re-checks after download via Web Crypto.
- 👥 **Per-user sharing** — grant or revoke access per file, with optional download permission.
- 🛡️ **RBAC + live revocation** — role and active status are re-read from the database on every request, so disabling a user takes effect instantly.
- 📜 **Full audit trail** — uploads, downloads, shares, deletions, admin actions, and failures.
- 🌗 **Polished UI** — list/grid views, search, sort, drag-and-drop, light/dark themes, admin console.

---

## 🧬 How a file is protected

```text
UPLOAD
┌─────────────────────┐  resumable chunks  ┌─────────────────────┐
│ BROWSER             │ ─────────────────▶ │ SERVER              │
│ SHA-256 fingerprint │                    │ reassemble + verify │
│                     │                    │ + encrypt           │
└─────────────────────┘                    └──────────┬──────────┘
                                                      │ 1 MB segments
                                                      ▼
                                           ┌─────────────────────┐
                                           │ STORAGE             │
                                           │ AES-256-GCM at rest │
                                           └──────────┬──────────┘
DOWNLOAD                                              │ decrypt + authenticate
┌─────────────────────┐  streamed segments            │
│ BROWSER             │ ◀─────────────────────────────┘
│ re-verify SHA-256   │
└─────────────────────┘
```

| Layer | Technology | Guarantee |
|---|---|---|
| Passwords | **Argon2id** + dummy verify for unknown users | Memory-hard hashing, no user-enumeration timing leak |
| Two-factor auth | Mandatory **TOTP** (RFC 6238 / Google Authenticator) | AES-256-GCM encrypted secrets, replay & brute-force protection |
| Sessions | **JWT** (HS256, 60 min, scoped `typ`) | Stateless auth, DB re-check on each call |
| Brute force | Per-username throttle | 5 failures / 5 min |
| Authorization | Owner / recipient / admin checks | Least privilege |
| Integrity | **SHA-256** | Upload and download verification |
| Storage | **AES-256-GCM** | Confidentiality + tamper detection |
| Transport | Optional **TLS 1.2/1.3** (private CA script) | Encryption in transit |

<details>
<summary><b>🔬 Encrypted file format (SSE1)</b></summary>

```text
SSE1 | segment | segment | ...
segment = last_flag(1) | ct_len(4, BE) | nonce(12, random) | ciphertext + GCM tag(16)
AAD     = segment_index(8) | last_flag(1)
```

Binding the index and final flag into the authenticated data means reordered, dropped, or truncated segments fail authentication instead of yielding a valid-looking file. Files are processed as a stream, so memory stays flat regardless of size.

</details>

---

## 🏗️ Architecture

```text
┌─────────────────────────────────────────────┐
│ React 18 + Vite                             │
│ sessionStorage JWT · Web Crypto SHA-256     │
└──────────────────────┬──────────────────────┘
                       │  HTTP / HTTPS
┌──────────────────────▼──────────────────────┐
│ FastAPI backend                             │
│ routers: auth · files · shares · transfers  │
│          · admin                            │
│ security.py: Argon2id · JWT · AES-GCM       │
└──────────┬───────────────────────┬──────────┘
           │                       │
┌──────────▼──────────┐   ┌────────▼─────────────┐
│ SQLite              │   │ storage/uploads      │
│ users · files       │   │ encrypted segments   │
│ shares · transfers  │   │ (SSE1 format)        │
│ upload_sessions     │   │                      │
└─────────────────────┘   └──────────────────────┘
```

```text
SecureShare/
├── assets/    image_765bc79b.jpg (README banner)
├── backend/   app/{routers,security,models,deps,audit,config}.py · tests/ · scripts/gen_certs.ps1
└── frontend/  src/{api,Files,Dashboard,Activity,Admin,Login}.jsx
```

---

## 🚀 Quick start (Windows)

**Backend**

```powershell
cd backend
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Create your config and generate the two required secrets:

```powershell
copy .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"   # paste as SECRET_KEY
python -c "import secrets; print(secrets.token_hex(32))"       # paste as AES_KEY_HEX
```

```powershell
python run.py          # API → http://localhost:8000  ·  Docs → /docs
```

**Frontend**

```powershell
cd frontend; npm install; npm run dev     # → http://localhost:5173
```

**Make an admin** (after registering): `python make_admin.py <username>`

> [!CAUTION]
> Back up `AES_KEY_HEX`. Losing or changing it makes every stored file permanently unreadable.

<details>
<summary><b>🌐 LAN access & HTTPS</b></summary>

1. Add your LAN origin to `CORS_ORIGINS` (e.g. `http://192.168.1.20:5173`) and open ports `5173` / `8000`.
2. For TLS run `powershell -ExecutionPolicy Bypass -File .\scripts\gen_certs.ps1`, then set `TLS_CERTFILE` and `TLS_KEYFILE` in `.env`. The API moves to port `8443`.
3. Import `backend/certs/ca.crt` into **Trusted Root Certification Authorities** on each client.

Web Crypto needs HTTPS or `localhost`; over plain LAN HTTP the browser skips fingerprint re-verification (the server still hashes on upload).

</details>

---

## 🔌 API at a glance

| Area | Endpoints |
|---|---|
| **Auth** | `POST /auth/register` · `POST /auth/login` · `POST /auth/login/2fa` · `GET /auth/me` |
| **Files** | `GET /files` · `GET /files/{id}` · `DELETE /files/{id}` · `POST /files/upload` |
| **Resumable** | `POST /files/upload/init` · `…/{session}/chunk` · `GET …/status` · `POST …/complete` · `DELETE …/{session}` |
| **Sharing** | `POST /shares` · `GET /shares` · `DELETE /shares/{id}` |
| **Activity / Admin** | `GET /transfers` · `GET /admin/users` · `PATCH /admin/users/{id}` · `GET /admin/transfers` |

Full interactive reference at `/docs` (Swagger UI).

---

## 🧪 Testing

```powershell
cd backend; pip install -r requirements-dev.txt; python -m pytest tests -q
```

Covers auth, brute-force throttling, chunk resume, checksum mismatch, encrypted round trips, tampering and truncation, sharing, RBAC, audit events, and admin actions.

---

<div align="center">

**SecureShare 2.0** · FastAPI · React · AES-256-GCM

</div>