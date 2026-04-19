# NARRATE Auth Lab

A single FastAPI + PostgreSQL project implementing every authentication and
authorization scheme worth learning, grouped by *mechanism* rather than vendor
label. Every method exposes a `whoami` endpoint that returns a `"via": "<method>"`
key so you can watch the same user traverse every auth path.

## Families covered

| Family | Members |
|---|---|
| HTTP challenge/response | Basic, Digest, NTLM |
| Tokens you carry | Bearer (opaque), Bearer (JWT), API Key |
| Request signing (HMAC) | Hawk, AWS SigV4, Akamai EdgeGrid |
| Request signing (asymmetric JWT) | Atlassian ASAP |
| Delegated authorization | OAuth 1.0a, OAuth 2.0 |
| Federated identity on OAuth 2.0 | OpenID Connect (Google), GitHub (plain OAuth2) |

See [`docs/00_taxonomy.md`](docs/00_taxonomy.md) for the mechanical grouping and
why it disagrees with the usual vendor-labeled diagrams.

## Quick start

```bash
python -m venv .venv && source .venv/Scripts/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
docker compose up -d db
alembic upgrade head
uvicorn app.main:app --reload
```

Then hit `http://localhost:8000/docs` for the interactive Swagger UI.

## Layout

- `app/auth/<method>.py` — the *how* (verifier / dependency per method).
- `app/routes/<method>.py` — the *routes showing it work*.
- `docs/<nn>_<method>.md` — the *why* (first-principles deep dive per method).
- `app/core/` — shared primitives (bcrypt wrapper, HMAC helpers, JWT helpers, nonce store).
- `app/models/` — SQLAlchemy models for users and per-scheme credentials.

## Phase order

Build phases are independent and runnable. See the `start.md` plan at repo root
for the full execution order.
