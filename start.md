# NARRATE Auth Lab — Master Build Plan

> **Audience:** Claude Code executing this plan + NARRATE reading alongside.
> **Goal:** Build a single FastAPI + PostgreSQL project that implements every authentication and authorization scheme from the reference image, grouped by mechanism rather than by vendor label, with a detailed first-principles doc per method.

---

## 0. Taxonomy (read this first — corrects the reference image)

The reference image groups methods by label ("Authentication Methods", "Authorization Frameworks", "Vendor-Specific"). That grouping hides the actual mechanical families. We regroup by how they *work*:

| Family | Mechanism | Members |
|---|---|---|
| HTTP challenge/response | Server sends `WWW-Authenticate`, client retries with creds | Basic, Digest, NTLM |
| Tokens you carry | Client sends an opaque or structured string; server validates | Bearer (opaque), Bearer (JWT), API Key |
| Request signing (HMAC over canonical request) | Client proves possession of a shared secret by signing a normalized representation of the request | Hawk, AWS SigV4, Akamai EdgeGrid |
| Request signing (asymmetric JWT) | Service-to-service JWT with a kid → public-key lookup | Atlassian ASAP |
| Delegated authorization | A three-party dance where a user grants a client access to their resources on a provider | OAuth 1.0a, OAuth 2.0 |
| Federated identity on top of OAuth 2.0 | OAuth 2.0 + an ID token that authenticates the user | OpenID Connect (Google) |

**Key clarifications NARRATE must internalize before implementing:**

- **JWT Bearer is not a separate method from Bearer Token.** Both use `Authorization: Bearer <opaque-string>`. The difference is whether the opaque string is a random blob the server looks up in a DB, or a self-describing JWT the server verifies cryptographically. Same transport, different validation strategy.
- **OAuth 2.0 ≠ authentication.** OAuth 2.0 answers "is this client allowed to call this API on behalf of this user?" To also answer "who is the user?" you need OpenID Connect (OIDC). Google login uses OIDC. GitHub login uses plain OAuth 2.0 + a follow-up `GET /user` call, which is fine but is *not* what OAuth 2.0 was designed for — it's a pragmatic convention.
- **NTLM in a FastAPI app is not realistic for production.** NTLM terminates at IIS, nginx (`mod_auth_ntlm`), or a reverse proxy tied to Active Directory. Our implementation will teach the NTLMv2 challenge/response math in an educational route; it is not a deployment path.
- **Digest Auth is essentially deprecated.** Over HTTPS, Basic Auth gives the same security properties without the nonce machinery. Learn the mechanism because replay-prevention via nonce + timestamp shows up in every signing scheme that follows.

---

## 1. Tech stack

| Layer | Choice | Why |
|---|---|---|
| Python | 3.12+ | Matches FastAPI 0.115+ runtime |
| Web framework | FastAPI 0.115+ | NARRATE's stack |
| ORM | SQLAlchemy 2.0 async | NARRATE's stack |
| Models | Pydantic v2 | NARRATE's stack |
| DB | PostgreSQL 16 (via docker-compose) | NARRATE's stack |
| Migrations | Alembic (async template) | Standard |
| Password hashing | `bcrypt` (direct, not via passlib) | passlib is unmaintained; bcrypt is the primitive |
| JWT | `PyJWT` | Lean, well-audited |
| HTTP client | `httpx` (async) | For OAuth2 redemption calls |
| Hawk | `mohawk` | Canonical implementation |
| OAuth 1.0a | `authlib` client + custom server | Signing dance is painful to hand-roll; `authlib` exposes the math |
| Env | `pydantic-settings` | NARRATE's stack |

**`requirements.txt`:**
```
fastapi>=0.115
uvicorn[standard]>=0.30
sqlalchemy[asyncio]>=2.0
asyncpg>=0.29
alembic>=1.13
pydantic>=2.7
pydantic-settings>=2.4
bcrypt>=4.2
PyJWT[crypto]>=2.9
cryptography>=43
httpx>=0.27
mohawk>=1.1
authlib>=1.3
python-multipart>=0.0.9
itsdangerous>=2.2
```

---

## 2. Folder structure

```
narrate-auth-lab/
├── README.md                        # project-level overview
├── docker-compose.yml               # postgres 16
├── requirements.txt
├── .env.example
├── alembic.ini
├── alembic/
│   ├── env.py                       # async template
│   └── versions/
│
├── app/
│   ├── __init__.py
│   ├── main.py                      # FastAPI app, mounts all routers
│   ├── config.py                    # pydantic-settings
│   │
│   ├── db/
│   │   ├── __init__.py
│   │   ├── session.py               # async engine + session
│   │   └── base.py                  # DeclarativeBase
│   │
│   ├── models/
│   │   ├── __init__.py
│   │   ├── user.py
│   │   ├── api_key.py
│   │   ├── hawk_credential.py
│   │   ├── aws_credential.py
│   │   ├── edgegrid_credential.py
│   │   ├── asap_key.py
│   │   ├── oauth1_client.py
│   │   ├── oauth1_token.py
│   │   ├── oauth2_client.py
│   │   ├── oauth2_auth_code.py
│   │   ├── oauth2_token.py
│   │   ├── federated_identity.py
│   │   └── used_nonce.py            # replay protection across schemes
│   │
│   ├── schemas/                     # pydantic request/response models
│   │   ├── __init__.py
│   │   └── ...
│   │
│   ├── core/
│   │   ├── __init__.py
│   │   ├── passwords.py             # bcrypt wrapper
│   │   ├── jwt_utils.py             # encode/decode helpers
│   │   ├── hmac_utils.py            # shared canonical-request + HMAC helpers
│   │   └── nonce_store.py           # async check+insert of used nonces
│   │
│   ├── auth/                        # one file per method (the "how")
│   │   ├── __init__.py
│   │   ├── basic.py
│   │   ├── digest.py
│   │   ├── bearer_opaque.py
│   │   ├── bearer_jwt.py
│   │   ├── api_key.py
│   │   ├── hawk.py
│   │   ├── aws_sigv4.py
│   │   ├── akamai_edgegrid.py
│   │   ├── atlassian_asap.py
│   │   ├── ntlm.py                  # educational
│   │   ├── oauth1.py                # provider-side
│   │   ├── oauth2_provider.py       # all grants, provider-side
│   │   ├── oidc_google.py           # client-side
│   │   └── oauth2_github.py         # client-side
│   │
│   └── routes/                      # one router per method (the "routes showing it work")
│       ├── __init__.py
│       ├── signup.py                # shared user/credential bootstrap
│       ├── basic.py
│       ├── digest.py
│       ├── bearer_opaque.py
│       ├── bearer_jwt.py
│       ├── api_key.py
│       ├── hawk.py
│       ├── aws_sigv4.py
│       ├── akamai_edgegrid.py
│       ├── atlassian_asap.py
│       ├── ntlm.py
│       ├── oauth1.py
│       ├── oauth2_provider.py
│       ├── oidc_google.py
│       └── oauth2_github.py
│
└── docs/                            # deep-dive per method (the "why")
    ├── 00_taxonomy.md
    ├── 01_basic.md
    ├── 02_digest.md
    ├── 03_bearer_opaque.md
    ├── 04_bearer_jwt.md
    ├── 05_api_key.md
    ├── 06_hawk.md
    ├── 07_aws_sigv4.md
    ├── 08_akamai_edgegrid.md
    ├── 09_atlassian_asap.md
    ├── 10_ntlm.md
    ├── 11_oauth1.md
    ├── 12_oauth2_overview.md
    ├── 13_oauth2_authcode_pkce.md
    ├── 14_oauth2_client_credentials.md
    ├── 15_oauth2_password_grant.md
    ├── 16_oidc_google.md
    └── 17_oauth2_github.md
```

---

## 3. Execution order for Claude Code

Build in this order. Each phase is independently runnable before moving on.

1. **Phase 0** — Foundation (config, db, base user, signup, main.py, docker-compose)
2. **Phase 1** — Basic Auth
3. **Phase 2** — Digest Auth
4. **Phase 3** — Bearer (opaque)
5. **Phase 4** — Bearer (JWT)
6. **Phase 5** — API Key
7. **Phase 6** — Hawk
8. **Phase 7** — AWS SigV4
9. **Phase 8** — Akamai EdgeGrid
10. **Phase 9** — Atlassian ASAP
11. **Phase 10** — NTLM (educational)
12. **Phase 11** — OAuth 1.0a (provider)
13. **Phase 12** — OAuth 2.0 (provider, all grants)
14. **Phase 13** — Google OIDC (client)
15. **Phase 14** — GitHub OAuth 2.0 (client)
16. **Phase 15** — Write `docs/` files (after all code is in place, so code references work)

After each phase, run the server and confirm the new route works before continuing.

---

## Phase 0 — Foundation

### `.env.example`

```
DATABASE_URL=postgresql+asyncpg://narrate:narrate@localhost:5432/narrate_auth
SECRET_KEY=dev-only-change-me-please
JWT_ALGORITHM=HS256
JWT_ACCESS_TTL_SECONDS=900
JWT_REFRESH_TTL_SECONDS=2592000

# OAuth 2.0 provider keys (for signing ID tokens if we add OIDC later)
RSA_PRIVATE_KEY_PATH=./keys/rsa_private.pem
RSA_PUBLIC_KEY_PATH=./keys/rsa_public.pem

# Third-party OAuth clients
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
GOOGLE_REDIRECT_URI=http://localhost:8000/oidc/google/callback

GITHUB_CLIENT_ID=
GITHUB_CLIENT_SECRET=
GITHUB_REDIRECT_URI=http://localhost:8000/oauth/github/callback
```

### `docker-compose.yml`

```yaml
services:
  db:
    image: postgres:16
    environment:
      POSTGRES_USER: narrate
      POSTGRES_PASSWORD: narrate
      POSTGRES_DB: narrate_auth
    ports: ["5432:5432"]
    volumes: ["pgdata:/var/lib/postgresql/data"]
volumes:
  pgdata:
```

### `app/config.py`

```python
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", case_sensitive=False)

    database_url: str
    secret_key: str
    jwt_algorithm: str = "HS256"
    jwt_access_ttl_seconds: int = 900
    jwt_refresh_ttl_seconds: int = 2_592_000

    rsa_private_key_path: str | None = None
    rsa_public_key_path: str | None = None

    google_client_id: str | None = None
    google_client_secret: str | None = None
    google_redirect_uri: str | None = None

    github_client_id: str | None = None
    github_client_secret: str | None = None
    github_redirect_uri: str | None = None

settings = Settings()
```

### `app/db/base.py`

```python
from sqlalchemy.orm import DeclarativeBase

class Base(DeclarativeBase):
    pass
```

### `app/db/session.py`

```python
from collections.abc import AsyncGenerator
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from app.config import settings

engine = create_async_engine(settings.database_url, echo=False, future=True)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

# First-principles note: this is the yield-based dependency NARRATE has studied.
# The request handler receives an open session; on return (or exception) SQLAlchemy
# commits/rolls back and closes. One session per request.
async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with SessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
```

### `app/core/passwords.py`

```python
import bcrypt

# First-principles note: bcrypt produces a self-contained hash string of the form
# $2b$<cost>$<22-char-salt><31-char-hash>. The salt is embedded in the output,
# so we don't store it separately. The "cost" is log2 of the work factor.
def hash_password(plain: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(plain.encode("utf-8"), salt).decode("utf-8")

def verify_password(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
```

### `app/core/jwt_utils.py`

```python
import time, uuid
import jwt
from app.config import settings

def encode_hs256(claims: dict, ttl_seconds: int) -> str:
    now = int(time.time())
    payload = {
        "iat": now,
        "nbf": now,
        "exp": now + ttl_seconds,
        "jti": uuid.uuid4().hex,
        **claims,
    }
    return jwt.encode(payload, settings.secret_key, algorithm="HS256")

def decode_hs256(token: str) -> dict:
    # Will raise jwt.ExpiredSignatureError, jwt.InvalidTokenError, etc.
    return jwt.decode(token, settings.secret_key, algorithms=["HS256"])
```

### `app/core/hmac_utils.py`

```python
import hashlib, hmac

def hmac_sha256(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

# Constant-time comparison so attackers can't use timing to guess signatures.
def safe_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a, b)
```

### `app/core/nonce_store.py`

```python
from datetime import datetime, timedelta, UTC
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.used_nonce import UsedNonce

# First-principles note: a "nonce" is a value that must not repeat within a window.
# Several schemes (Digest, Hawk, OAuth 1.0, SigV4 has a timestamp instead) require
# replay protection. We store (context, nonce) and reject on second sight within TTL.
async def check_and_store_nonce(
    db: AsyncSession, context: str, nonce: str, ttl_seconds: int = 300
) -> bool:
    """Returns True if nonce is fresh (now stored); False if it was already used."""
    now = datetime.now(UTC)
    # Garbage-collect expired nonces opportunistically.
    await db.execute(
        UsedNonce.__table__.delete().where(UsedNonce.expires_at < now)
    )
    exists = await db.scalar(
        select(UsedNonce).where(UsedNonce.context == context, UsedNonce.nonce == nonce)
    )
    if exists:
        return False
    db.add(UsedNonce(context=context, nonce=nonce, expires_at=now + timedelta(seconds=ttl_seconds)))
    await db.flush()
    return True
```

### `app/models/user.py`

```python
from datetime import datetime
from sqlalchemy import String, DateTime, func
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base

class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    # Used by basic/digest/oauth2-password login. Nullable because social-only users
    # (Google/GitHub) may not have a local password.
    hashed_password: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
```

### `app/models/used_nonce.py`

```python
from datetime import datetime
from sqlalchemy import String, DateTime, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base

class UsedNonce(Base):
    __tablename__ = "used_nonces"
    __table_args__ = (UniqueConstraint("context", "nonce", name="uq_nonce_per_context"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    context: Mapped[str] = mapped_column(String(32), index=True)  # "digest", "hawk", "oauth1"
    nonce: Mapped[str] = mapped_column(String(128), index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
```

### `app/routes/signup.py`

```python
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.core.passwords import hash_password
from app.models.user import User

router = APIRouter(prefix="/signup", tags=["signup"])

class SignupIn(BaseModel):
    email: EmailStr
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)

class SignupOut(BaseModel):
    id: int
    email: EmailStr
    username: str

# First-principles note: one signup shared across every auth scheme that needs
# a password. Per-scheme *credentials* (API keys, Hawk creds, etc.) get minted
# via separate endpoints after this user exists.
@router.post("", response_model=SignupOut, status_code=status.HTTP_201_CREATED)
async def signup(payload: SignupIn, db: AsyncSession = Depends(get_db)) -> SignupOut:
    existing = await db.scalar(select(User).where(User.email == payload.email))
    if existing:
        raise HTTPException(status.HTTP_409_CONFLICT, "email already registered")
    user = User(
        email=payload.email,
        username=payload.username,
        hashed_password=hash_password(payload.password),
    )
    db.add(user)
    await db.flush()
    return SignupOut(id=user.id, email=user.email, username=user.username)
```

### `app/main.py`

```python
from fastapi import FastAPI
from app.routes import signup

app = FastAPI(title="NARRATE Auth Lab", version="0.1.0")

app.include_router(signup.router)

# Add each auth scheme's router here as phases complete.
# from app.routes import basic; app.include_router(basic.router)
# from app.routes import digest; app.include_router(digest.router)
# ...

@app.get("/health")
async def health():
    return {"ok": True}
```

### Alembic setup

Run `alembic init -t async alembic`, then edit `alembic/env.py` to:
- import `Base` from `app.db.base`
- import every model module so SQLAlchemy registers them
- set `target_metadata = Base.metadata`
- read `sqlalchemy.url` from `app.config.settings.database_url`

Then: `alembic revision --autogenerate -m "initial"` and `alembic upgrade head`.

---

## Phase 1 — Basic Auth

### Concept (short — docs/01 goes deep)

RFC 7617. Client base64-encodes `username:password` and sends:
```
Authorization: Basic dXNlcjpwYXNz
```
Server decodes, looks up user, compares via `bcrypt.checkpw`. If missing/bad, respond `401` with `WWW-Authenticate: Basic realm="..."`.

**Mechanical trap:** base64 is *encoding*, not encryption. On plain HTTP, the creds are plaintext. Only safe over TLS.

### `app/auth/basic.py`

```python
import base64, binascii
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.core.passwords import verify_password
from app.models.user import User

UNAUTHORIZED_HEADERS = {"WWW-Authenticate": 'Basic realm="narrate-auth-lab"'}

async def require_basic_user(
    request: Request, db: AsyncSession = Depends(get_db)
) -> User:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("basic "):
        # 401 with challenge triggers the browser's credentials prompt.
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "basic auth required",
                            headers=UNAUTHORIZED_HEADERS)

    encoded = header.split(" ", 1)[1].strip()
    try:
        decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "malformed basic auth")

    if ":" not in decoded:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "malformed basic auth")
    username, password = decoded.split(":", 1)

    user = await db.scalar(select(User).where(User.username == username))
    # Same error whether user doesn't exist or password is wrong — avoids enumeration.
    if not user or not user.hashed_password or not verify_password(password, user.hashed_password):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials",
                            headers=UNAUTHORIZED_HEADERS)
    return user
```

### `app/routes/basic.py`

```python
from fastapi import APIRouter, Depends
from app.auth.basic import require_basic_user
from app.models.user import User

router = APIRouter(prefix="/basic", tags=["1-basic"])

@router.get("/whoami")
async def whoami(user: User = Depends(require_basic_user)):
    return {"id": user.id, "username": user.username, "via": "basic"}
```

Mount in `main.py`: `from app.routes import basic; app.include_router(basic.router)`.

---

## Phase 2 — Digest Auth

### Concept

RFC 7616. Addresses Basic Auth's "password on wire" weakness by never sending the password. Server issues a nonce; client computes:
```
HA1 = MD5(username:realm:password)          # or SHA-256 per RFC 7616
HA2 = MD5(method:uri)
response = MD5(HA1:nonce:nc:cnonce:qop:HA2) # qop=auth
```
Sends `response` in the `Authorization` header. Server recomputes and compares.

**Why mostly dead:** server must know `HA1`, which means storing it in a form reversible to MD5/SHA-256 of the password (typically the password in a form it can hash again — so often plaintext-equivalent). Fundamentally incompatible with bcrypt/argon2 password storage. Use Basic over TLS instead.

We implement it anyway because (a) the nonce/nc/cnonce pattern teaches replay prevention, (b) it's on the list.

**Storage compromise for education:** we'll store an extra column `digest_ha1` on users (optional), populated at signup by a separate `/signup-digest` endpoint so NARRATE sees *why* this breaks normal password hygiene.

### Schema addition

Add to `User`:
```python
digest_ha1: Mapped[str | None] = mapped_column(String(64), nullable=True)
```
Alembic revision: `alembic revision --autogenerate -m "add digest_ha1"`.

### `app/auth/digest.py`

```python
import hashlib, secrets, time
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.core.nonce_store import check_and_store_nonce
from app.core.hmac_utils import safe_eq
from app.models.user import User

REALM = "narrate-auth-lab"
OPAQUE = "narrate-opaque"  # echoed by client unchanged; server can use for state

def _md5(s: str) -> str:
    return hashlib.md5(s.encode("utf-8")).hexdigest()

def _issue_nonce() -> str:
    # Timestamp + random; server can validate age from the prefix.
    return f"{int(time.time())}:{secrets.token_hex(16)}"

def _challenge_headers() -> dict[str, str]:
    return {
        "WWW-Authenticate": (
            f'Digest realm="{REALM}", qop="auth", algorithm=MD5, '
            f'nonce="{_issue_nonce()}", opaque="{OPAQUE}"'
        )
    }

def _parse_digest_header(h: str) -> dict[str, str]:
    # Input: 'Digest username="u", realm="r", nonce="n", uri="/x", response="...", qop=auth, nc=00000001, cnonce="..."'
    assert h.lower().startswith("digest ")
    body = h[7:]
    out: dict[str, str] = {}
    # Naive but clear parser: split on commas outside quotes.
    parts, buf, in_q = [], [], False
    for ch in body:
        if ch == '"':
            in_q = not in_q; buf.append(ch)
        elif ch == "," and not in_q:
            parts.append("".join(buf).strip()); buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf).strip())
    for p in parts:
        if "=" not in p: continue
        k, v = p.split("=", 1)
        out[k.strip()] = v.strip().strip('"')
    return out

async def require_digest_user(
    request: Request, db: AsyncSession = Depends(get_db)
) -> User:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("digest "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "digest required",
                            headers=_challenge_headers())

    parts = _parse_digest_header(header)
    try:
        username = parts["username"]; realm = parts["realm"]; nonce = parts["nonce"]
        uri = parts["uri"]; response = parts["response"]; qop = parts["qop"]
        nc = parts["nc"]; cnonce = parts["cnonce"]
    except KeyError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "missing digest fields")

    if realm != REALM:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bad realm", headers=_challenge_headers())

    # Replay prevention: (nonce, nc) must not repeat.
    fresh = await check_and_store_nonce(db, "digest", f"{nonce}:{nc}")
    if not fresh:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "replay detected",
                            headers=_challenge_headers())

    user = await db.scalar(select(User).where(User.username == username))
    if not user or not user.digest_ha1:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unknown user", headers=_challenge_headers())

    ha2 = _md5(f"{request.method}:{uri}")
    expected = _md5(f"{user.digest_ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}")
    if not safe_eq(expected, response):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bad digest", headers=_challenge_headers())

    return user
```

### `app/routes/digest.py`

```python
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
import hashlib

from app.db.session import get_db
from app.auth.digest import require_digest_user, REALM
from app.models.user import User

router = APIRouter(prefix="/digest", tags=["2-digest"])

class DigestSignupIn(BaseModel):
    username: str
    password: str

# First-principles note: this endpoint EXISTS to teach NARRATE why digest sucks:
# we have to store MD5(u:realm:p), which is plaintext-equivalent.
@router.post("/enroll")
async def enroll_digest(payload: DigestSignupIn, db: AsyncSession = Depends(get_db)):
    user = await db.scalar(select(User).where(User.username == payload.username))
    if not user:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "signup first via /signup")
    ha1 = hashlib.md5(f"{payload.username}:{REALM}:{payload.password}".encode()).hexdigest()
    user.digest_ha1 = ha1
    return {"enrolled": True, "note": "digest requires reversible-ish password storage; this is why it lost"}

@router.get("/whoami")
async def whoami(user: User = Depends(require_digest_user)):
    return {"id": user.id, "username": user.username, "via": "digest"}
```

---

## Phase 3 — Bearer (opaque)

### Concept

RFC 6750. Token is an opaque random string. Server stores a hash of it and looks up on each request. Simplest token scheme: login → mint random token → store → return → client sends `Authorization: Bearer <token>`.

Compared to JWT: slower per request (DB lookup) but trivially revocable (delete the row).

### `app/models/opaque_token.py`

```python
from datetime import datetime
from sqlalchemy import String, DateTime, ForeignKey, func
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base

class OpaqueToken(Base):
    __tablename__ = "opaque_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
```

### `app/auth/bearer_opaque.py`

```python
import secrets, hashlib
from datetime import datetime, timedelta, UTC
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models.opaque_token import OpaqueToken
from app.models.user import User

def _hash_token(raw: str) -> str:
    # SHA-256 is fine for a high-entropy random string; bcrypt would be wasted work.
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()

async def mint_opaque_token(db: AsyncSession, user_id: int, ttl_seconds: int = 3600) -> str:
    raw = secrets.token_urlsafe(32)  # ~256 bits of entropy
    db.add(OpaqueToken(
        token_hash=_hash_token(raw),
        user_id=user_id,
        expires_at=datetime.now(UTC) + timedelta(seconds=ttl_seconds),
    ))
    await db.flush()
    return raw

async def require_opaque_user(
    request: Request, db: AsyncSession = Depends(get_db)
) -> User:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bearer required",
                            headers={"WWW-Authenticate": "Bearer"})
    raw = header.split(" ", 1)[1].strip()
    row = await db.scalar(select(OpaqueToken).where(OpaqueToken.token_hash == _hash_token(raw)))
    if not row or row.revoked or row.expires_at < datetime.now(UTC):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")
    user = await db.get(User, row.user_id)
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user gone")
    return user
```

### `app/routes/bearer_opaque.py`

```python
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.core.passwords import verify_password
from app.auth.bearer_opaque import mint_opaque_token, require_opaque_user, _hash_token
from app.models.user import User
from app.models.opaque_token import OpaqueToken

router = APIRouter(prefix="/bearer-opaque", tags=["3-bearer-opaque"])

class LoginIn(BaseModel):
    username: str
    password: str

@router.post("/login")
async def login(payload: LoginIn, db: AsyncSession = Depends(get_db)):
    user = await db.scalar(select(User).where(User.username == payload.username))
    if not user or not user.hashed_password or not verify_password(payload.password, user.hashed_password):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
    token = await mint_opaque_token(db, user.id)
    return {"access_token": token, "token_type": "bearer", "expires_in": 3600}

@router.get("/whoami")
async def whoami(user: User = Depends(require_opaque_user)):
    return {"id": user.id, "username": user.username, "via": "bearer-opaque"}

@router.post("/logout")
async def logout(user: User = Depends(require_opaque_user), db: AsyncSession = Depends(get_db)):
    # Revoke ALL tokens for this user for simplicity; real systems revoke the specific jti.
    await db.execute(update(OpaqueToken).where(OpaqueToken.user_id == user.id).values(revoked=True))
    return {"revoked": True}
```

---

## Phase 4 — Bearer (JWT)

### Concept

Same transport as opaque. The difference: token = base64url(header) + "." + base64url(payload) + "." + base64url(signature). Server verifies signature, reads claims, does not need DB on the hot path.

Tradeoff NARRATE has already studied: revocation is hard. Options: short TTL + refresh token, JWT blocklist by `jti`, rotating signing key.

### `app/auth/bearer_jwt.py`

```python
import jwt
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.jwt_utils import encode_hs256, decode_hs256
from app.db.session import get_db
from app.models.user import User

def mint_access_token(user_id: int) -> str:
    return encode_hs256({"sub": str(user_id), "typ": "access"}, settings.jwt_access_ttl_seconds)

def mint_refresh_token(user_id: int) -> str:
    return encode_hs256({"sub": str(user_id), "typ": "refresh"}, settings.jwt_refresh_ttl_seconds)

async def require_jwt_user(
    request: Request, db: AsyncSession = Depends(get_db)
) -> User:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bearer jwt required")
    token = header.split(" ", 1)[1].strip()
    try:
        claims = decode_hs256(token)
    except jwt.ExpiredSignatureError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")
    if claims.get("typ") != "access":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "wrong token type")
    user = await db.get(User, int(claims["sub"]))
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user gone")
    return user
```

### `app/routes/bearer_jwt.py`

```python
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
import jwt

from app.db.session import get_db
from app.core.passwords import verify_password
from app.core.jwt_utils import decode_hs256
from app.auth.bearer_jwt import mint_access_token, mint_refresh_token, require_jwt_user
from app.models.user import User

router = APIRouter(prefix="/bearer-jwt", tags=["4-bearer-jwt"])

class LoginIn(BaseModel):
    username: str
    password: str

class RefreshIn(BaseModel):
    refresh_token: str

@router.post("/login")
async def login(payload: LoginIn, db: AsyncSession = Depends(get_db)):
    user = await db.scalar(select(User).where(User.username == payload.username))
    if not user or not user.hashed_password or not verify_password(payload.password, user.hashed_password):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
    return {
        "access_token": mint_access_token(user.id),
        "refresh_token": mint_refresh_token(user.id),
        "token_type": "bearer",
    }

@router.post("/refresh")
async def refresh(payload: RefreshIn):
    try:
        claims = decode_hs256(payload.refresh_token)
    except jwt.InvalidTokenError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid refresh")
    if claims.get("typ") != "refresh":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "wrong token type")
    return {"access_token": mint_access_token(int(claims["sub"])), "token_type": "bearer"}

@router.get("/whoami")
async def whoami(user: User = Depends(require_jwt_user)):
    return {"id": user.id, "username": user.username, "via": "bearer-jwt"}
```

---

## Phase 5 — API Key

### Concept

A pre-minted secret used for service-to-service calls. Two common forms:
1. **Single-secret key** (`Authorization: Api-Key sk_live_abc123`) — simple, only as secure as TLS.
2. **Key id + secret** (`X-Api-Key-Id: akid_123`, `X-Api-Key-Secret: sk_...`) — allows rotation, revocation per key, logical separation from user login.

We implement (2) because it's what AWS, Stripe, and real APIs use. We store `sha256(secret)` (not bcrypt — the secret is already high-entropy random).

### `app/models/api_key.py`

```python
from datetime import datetime
from sqlalchemy import String, DateTime, ForeignKey, func, Boolean
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base

class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(primary_key=True)
    key_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)  # public, e.g. "akid_..."
    secret_hash: Mapped[str] = mapped_column(String(128))                      # sha256 hex
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    name: Mapped[str] = mapped_column(String(128))
    scopes: Mapped[str] = mapped_column(String(512), default="")               # space-separated
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
```

### `app/auth/api_key.py`

```python
import secrets, hashlib
from datetime import datetime, UTC
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.hmac_utils import safe_eq
from app.db.session import get_db
from app.models.api_key import ApiKey
from app.models.user import User

def _hash_secret(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()

async def mint_api_key(db: AsyncSession, user_id: int, name: str, scopes: str = "") -> tuple[str, str]:
    key_id = "akid_" + secrets.token_urlsafe(12)
    secret = "sk_" + secrets.token_urlsafe(32)
    db.add(ApiKey(key_id=key_id, secret_hash=_hash_secret(secret), user_id=user_id, name=name, scopes=scopes))
    await db.flush()
    return key_id, secret  # secret shown ONCE

async def require_api_key_user(
    request: Request, db: AsyncSession = Depends(get_db)
) -> User:
    key_id = request.headers.get("x-api-key-id", "")
    secret = request.headers.get("x-api-key-secret", "")
    if not key_id or not secret:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing api key headers")

    row = await db.scalar(select(ApiKey).where(ApiKey.key_id == key_id))
    if not row or row.revoked:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid key")
    if row.expires_at and row.expires_at < datetime.now(UTC):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "key expired")
    if not safe_eq(_hash_secret(secret), row.secret_hash):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid key")

    user = await db.get(User, row.user_id)
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user gone")
    return user
```

### `app/routes/api_key.py`

```python
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.auth.api_key import mint_api_key, require_api_key_user
from app.auth.bearer_jwt import require_jwt_user  # reuse an existing auth for minting keys
from app.models.user import User

router = APIRouter(prefix="/api-key", tags=["5-api-key"])

class MintIn(BaseModel):
    name: str
    scopes: str = ""

@router.post("/mint")
async def mint(payload: MintIn,
               user: User = Depends(require_jwt_user),
               db: AsyncSession = Depends(get_db)):
    # Users log in via JWT to mint their API keys — common real-world pattern.
    key_id, secret = await mint_api_key(db, user.id, payload.name, payload.scopes)
    return {
        "key_id": key_id,
        "secret": secret,
        "warning": "secret shown once; store it now"
    }

@router.get("/whoami")
async def whoami(user: User = Depends(require_api_key_user)):
    return {"id": user.id, "username": user.username, "via": "api-key"}
```

---

## Phase 6 — Hawk

### Concept

Hawk (by Eran Hammer, who co-authored OAuth 1.0 and then walked away from OAuth 2.0) = HTTP authentication via HMAC over a canonical request. The client and server share `(id, key, algorithm)`. The client computes:
```
payload_hash = base64(SHA-256(body))         # optional
normalized  = "hawk.1.header\n" + ts + "\n" + nonce + "\n" +
              method + "\n" + uri + "\n" + host + "\n" + port + "\n" +
              payload_hash + "\n" + ext + "\n"
mac         = base64(HMAC-SHA256(key, normalized))
```
Sends `Authorization: Hawk id="...", ts="...", nonce="...", mac="...", hash="..."`. Server recomputes and compares.

**Why invented:** OAuth 1.0's signing was verbose and tied to OAuth's ceremony. Hawk = "just the signing part," without the delegation dance.

We use the `mohawk` library — it is canonical and maintained; hand-rolling is a good exercise but 80 lines of string concatenation that teaches nothing not already in the library's docs.

### `app/models/hawk_credential.py`

```python
from sqlalchemy import String, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base

class HawkCredential(Base):
    __tablename__ = "hawk_credentials"
    id: Mapped[int] = mapped_column(primary_key=True)
    hawk_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    hawk_key: Mapped[str] = mapped_column(String(128))           # shared secret
    algorithm: Mapped[str] = mapped_column(String(16), default="sha256")
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
```

### `app/auth/hawk.py`

```python
import secrets
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from mohawk import Receiver
from mohawk.exc import HawkFail

from app.core.nonce_store import check_and_store_nonce
from app.db.session import get_db
from app.models.hawk_credential import HawkCredential
from app.models.user import User

async def mint_hawk_creds(db: AsyncSession, user_id: int) -> tuple[str, str]:
    hid = "hawk_" + secrets.token_urlsafe(8)
    key = secrets.token_urlsafe(32)
    db.add(HawkCredential(hawk_id=hid, hawk_key=key, user_id=user_id))
    await db.flush()
    return hid, key

async def require_hawk_user(
    request: Request, db: AsyncSession = Depends(get_db)
) -> User:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("hawk "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "hawk required")

    # mohawk needs a credentials lookup callback. We parse the id first to fetch from DB.
    # The header format is: Hawk id="...", ts="...", nonce="...", mac="..."
    parts = dict(p.strip().split("=", 1) for p in header[5:].split(",") if "=" in p)
    hawk_id = parts.get("id", "").strip('"')
    row = await db.scalar(select(HawkCredential).where(HawkCredential.hawk_id == hawk_id))
    if not row:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unknown hawk id")

    body = await request.body()
    content_type = request.headers.get("content-type", "")

    def credentials_lookup(_id: str):
        return {"id": row.hawk_id, "key": row.hawk_key, "algorithm": row.algorithm}

    async def seen_nonce(sender_id: str, nonce: str, ts: str) -> bool:
        fresh = await check_and_store_nonce(db, "hawk", f"{sender_id}:{nonce}:{ts}")
        return not fresh  # mohawk expects True if already seen

    # mohawk is sync; call its seen_nonce synchronously via our own already-checked result.
    # Simplest: pre-check nonce BEFORE handing to Receiver.
    fresh = await check_and_store_nonce(db, "hawk", f"{hawk_id}:{parts.get('nonce','').strip(chr(34))}:{parts.get('ts','').strip(chr(34))}")
    if not fresh:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "replay detected")

    try:
        Receiver(
            credentials_map=credentials_lookup,
            request_header=header,
            url=str(request.url),
            method=request.method,
            content=body,
            content_type=content_type,
            seen_nonce=lambda sender_id, nonce, ts: False,  # already checked above
        )
    except HawkFail as e:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, f"hawk fail: {e}")

    user = await db.get(User, row.user_id)
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user gone")
    return user
```

### `app/routes/hawk.py`

```python
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.auth.hawk import mint_hawk_creds, require_hawk_user
from app.auth.bearer_jwt import require_jwt_user
from app.models.user import User

router = APIRouter(prefix="/hawk", tags=["6-hawk"])

@router.post("/enroll")
async def enroll(user: User = Depends(require_jwt_user), db: AsyncSession = Depends(get_db)):
    hid, key = await mint_hawk_creds(db, user.id)
    return {"hawk_id": hid, "hawk_key": key, "algorithm": "sha256"}

@router.get("/whoami")
async def whoami(user: User = Depends(require_hawk_user)):
    return {"id": user.id, "username": user.username, "via": "hawk"}
```

---

## Phase 7 — AWS Signature V4

### Concept

AWS's request-signing scheme for all its APIs. Same family as Hawk: HMAC over a canonical request. The algorithm is fully documented:

```
CanonicalRequest =
  HTTPRequestMethod + '\n' +
  CanonicalURI + '\n' +
  CanonicalQueryString + '\n' +
  CanonicalHeaders + '\n' +
  SignedHeaders + '\n' +
  HexEncode(Hash(RequestPayload))

StringToSign =
  Algorithm + '\n' +
  RequestDateTime + '\n' +
  CredentialScope + '\n' +                       # e.g. 20260418/us-east-1/narrate/aws4_request
  HexEncode(Hash(CanonicalRequest))

SigningKey = HMAC(HMAC(HMAC(HMAC("AWS4" + kSecret,Date),Region),Service),"aws4_request")
Signature = HexEncode(HMAC(SigningKey, StringToSign))
```

Reference: [AWS SigV4 spec](https://docs.aws.amazon.com/general/latest/gr/sigv4_signing.html).

**Why this design:**
- Derived signing keys (date → region → service → `aws4_request`) limit blast radius if one is leaked.
- Timestamp (+5 min window) replaces nonces — AWS doesn't want to track nonces across every edge location.
- Hashing the payload prevents tampering without requiring TLS inspection.

We implement server-side verification for a mock service `narrate` in region `us-east-1`.

### `app/models/aws_credential.py`

```python
from sqlalchemy import String, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base

class AwsCredential(Base):
    __tablename__ = "aws_credentials"
    id: Mapped[int] = mapped_column(primary_key=True)
    access_key_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)  # AKIA...
    secret_access_key: Mapped[str] = mapped_column(String(128))                       # stored plain; shared secret
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
```

### `app/auth/aws_sigv4.py`

```python
import hashlib, hmac
from datetime import datetime, timedelta, UTC
from urllib.parse import quote
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.hmac_utils import safe_eq
from app.db.session import get_db
from app.models.aws_credential import AwsCredential
from app.models.user import User

SERVICE = "narrate"
REGION = "us-east-1"
ALGORITHM = "AWS4-HMAC-SHA256"

def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

def _signing_key(secret: str, date: str, region: str, service: str) -> bytes:
    k_date    = _hmac(("AWS4" + secret).encode("utf-8"), date)
    k_region  = _hmac(k_date, region)
    k_service = _hmac(k_region, service)
    k_signing = _hmac(k_service, "aws4_request")
    return k_signing

def _canonical_request(method: str, uri: str, query: str,
                       headers: dict[str, str], signed_headers: list[str],
                       payload: bytes) -> str:
    # Canonical headers: lowercase name, trim value, sorted, each "name:value\n"
    ch_lines = []
    for name in signed_headers:
        v = headers.get(name, "").strip()
        ch_lines.append(f"{name}:{v}")
    canonical_headers = "\n".join(ch_lines) + "\n"
    return "\n".join([
        method.upper(),
        uri if uri else "/",
        query,                                # already canonicalized by caller
        canonical_headers,
        ";".join(signed_headers),
        _sha256_hex(payload),
    ])

def _canonical_query(raw_qs: str) -> str:
    if not raw_qs:
        return ""
    pairs = []
    for part in raw_qs.split("&"):
        if "=" in part:
            k, v = part.split("=", 1)
        else:
            k, v = part, ""
        pairs.append((quote(k, safe="-_.~"), quote(v, safe="-_.~")))
    pairs.sort()
    return "&".join(f"{k}={v}" for k, v in pairs)

async def require_sigv4_user(
    request: Request, db: AsyncSession = Depends(get_db)
) -> User:
    auth = request.headers.get("authorization", "")
    if not auth.startswith(ALGORITHM + " "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "sigv4 required")

    # Parse: "AWS4-HMAC-SHA256 Credential=AK.../20260418/us-east-1/narrate/aws4_request,
    #         SignedHeaders=host;x-amz-date, Signature=hex"
    body_part = auth[len(ALGORITHM) + 1:]
    fields = dict(p.strip().split("=", 1) for p in body_part.split(",") if "=" in p)
    try:
        cred = fields["Credential"]
        signed_headers = fields["SignedHeaders"].split(";")
        provided_sig = fields["Signature"]
        access_key, date, region, service, terminator = cred.split("/")
        if region != REGION or service != SERVICE or terminator != "aws4_request":
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "wrong scope")
    except (KeyError, ValueError):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "malformed authorization")

    # Timestamp must be within 5 minutes.
    amz_date = request.headers.get("x-amz-date", "")
    try:
        sig_ts = datetime.strptime(amz_date, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "bad x-amz-date")
    if abs((datetime.now(UTC) - sig_ts).total_seconds()) > 300:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "timestamp skew")

    row = await db.scalar(select(AwsCredential).where(AwsCredential.access_key_id == access_key))
    if not row:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unknown access key")

    body = await request.body()
    # Build canonical headers dict (lowercased)
    headers = {k.lower(): v for k, v in request.headers.items()}
    canonical_q = _canonical_query(request.url.query)
    cr = _canonical_request(request.method, request.url.path, canonical_q,
                            headers, signed_headers, body)
    credential_scope = f"{date}/{region}/{service}/aws4_request"
    sts = "\n".join([ALGORITHM, amz_date, credential_scope, _sha256_hex(cr.encode("utf-8"))])

    signing_key = _signing_key(row.secret_access_key, date, region, service)
    expected_sig = hmac.new(signing_key, sts.encode("utf-8"), hashlib.sha256).hexdigest()

    if not safe_eq(expected_sig, provided_sig):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bad signature")

    user = await db.get(User, row.user_id)
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user gone")
    return user
```

### `app/routes/aws_sigv4.py`

```python
import secrets
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.auth.aws_sigv4 import require_sigv4_user
from app.auth.bearer_jwt import require_jwt_user
from app.models.aws_credential import AwsCredential
from app.models.user import User

router = APIRouter(prefix="/aws-sigv4", tags=["7-aws-sigv4"])

@router.post("/enroll")
async def enroll(user: User = Depends(require_jwt_user), db: AsyncSession = Depends(get_db)):
    ak = "AKIA" + secrets.token_hex(8).upper()
    sk = secrets.token_urlsafe(30)
    db.add(AwsCredential(access_key_id=ak, secret_access_key=sk, user_id=user.id))
    await db.flush()
    return {
        "access_key_id": ak,
        "secret_access_key": sk,
        "service": "narrate", "region": "us-east-1",
        "how_to_sign": "use botocore SigV4Auth against service=narrate, region=us-east-1",
    }

@router.get("/whoami")
async def whoami(user: User = Depends(require_sigv4_user)):
    return {"id": user.id, "username": user.username, "via": "aws-sigv4"}
```

The enroll endpoint is intentionally loud: the secret is shown once.

---

## Phase 8 — Akamai EdgeGrid

### Concept

Akamai's auth for their `{OPEN} APIs`. HMAC-over-canonical-request like SigV4 and Hawk. Spec: [EdgeGrid spec](https://techdocs.akamai.com/developer/docs/set-up-authentication-credentials).

Canonical form:
```
EG1-HMAC-SHA256 client_token=...;access_token=...;timestamp=...;nonce=...;signature=...

StringToSign = method + '\t' + scheme + '\t' + host + '\t' + path?query + '\t' + canonical_headers + '\t' + content_hash + '\t' + auth_data_without_signature

SigningKey = base64(HMAC-SHA256(client_secret, timestamp))
Signature  = base64(HMAC-SHA256(SigningKey, StringToSign))
```

Three credentials per client: `client_token` (identifies the client), `access_token` (identifies the customer/resource), `client_secret` (the HMAC key). Timestamp format: `20260418T12:34:56+0000`.

### `app/models/edgegrid_credential.py`

```python
from sqlalchemy import String, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base

class EdgeGridCredential(Base):
    __tablename__ = "edgegrid_credentials"
    id: Mapped[int] = mapped_column(primary_key=True)
    client_token: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    access_token: Mapped[str] = mapped_column(String(128))
    client_secret: Mapped[str] = mapped_column(String(128))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
```

### `app/auth/akamai_edgegrid.py`

```python
import base64, hashlib, hmac, secrets
from datetime import datetime, UTC
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.hmac_utils import safe_eq
from app.db.session import get_db
from app.models.edgegrid_credential import EdgeGridCredential
from app.models.user import User

ALGO = "EG1-HMAC-SHA256"

def _b64_hmac(key: bytes, msg: bytes) -> bytes:
    return base64.b64encode(hmac.new(key, msg, hashlib.sha256).digest())

def _content_hash(body: bytes, max_body: int = 131072) -> str:
    # Only POST/PUT bodies up to max_body are hashed, per spec.
    if not body:
        return ""
    data = body[:max_body]
    return base64.b64encode(hashlib.sha256(data).digest()).decode()

async def require_edgegrid_user(
    request: Request, db: AsyncSession = Depends(get_db)
) -> User:
    auth = request.headers.get("authorization", "")
    if not auth.startswith(ALGO + " "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "edgegrid required")

    body_part = auth[len(ALGO) + 1:]
    fields = dict(p.split("=", 1) for p in body_part.split(";") if "=" in p)
    try:
        client_token = fields["client_token"]
        access_token = fields["access_token"]
        timestamp    = fields["timestamp"]
        nonce        = fields["nonce"]
        provided_sig = fields["signature"]
    except KeyError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "malformed edgegrid")

    # Reject skewed timestamps.
    try:
        sig_ts = datetime.strptime(timestamp, "%Y%m%dT%H:%M:%S+0000").replace(tzinfo=UTC)
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "bad timestamp")
    if abs((datetime.now(UTC) - sig_ts).total_seconds()) > 30:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "timestamp skew")

    row = await db.scalar(select(EdgeGridCredential).where(
        EdgeGridCredential.client_token == client_token,
        EdgeGridCredential.access_token == access_token,
    ))
    if not row:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unknown client")

    body = await request.body()
    # Auth data WITHOUT the signature field, ending with "signature="
    auth_data = (
        f"{ALGO} client_token={client_token};access_token={access_token};"
        f"timestamp={timestamp};nonce={nonce};"
    )

    scheme = request.url.scheme
    host = request.url.hostname or ""
    path_and_query = request.url.path + (("?" + request.url.query) if request.url.query else "")

    sts = "\t".join([
        request.method.upper(),
        scheme,
        host,
        path_and_query,
        "",                                     # canonical headers (none in our simplified impl)
        _content_hash(body),
        auth_data,
    ])

    signing_key = _b64_hmac(row.client_secret.encode("utf-8"), timestamp.encode("utf-8"))
    expected = _b64_hmac(signing_key, sts.encode("utf-8")).decode()

    if not safe_eq(expected, provided_sig):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bad signature")

    user = await db.get(User, row.user_id)
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user gone")
    return user
```

### `app/routes/akamai_edgegrid.py`

```python
import secrets
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.auth.akamai_edgegrid import require_edgegrid_user
from app.auth.bearer_jwt import require_jwt_user
from app.models.edgegrid_credential import EdgeGridCredential
from app.models.user import User

router = APIRouter(prefix="/edgegrid", tags=["8-akamai-edgegrid"])

@router.post("/enroll")
async def enroll(user: User = Depends(require_jwt_user), db: AsyncSession = Depends(get_db)):
    ct = secrets.token_urlsafe(24); at = secrets.token_urlsafe(24); cs = secrets.token_urlsafe(32)
    db.add(EdgeGridCredential(client_token=ct, access_token=at, client_secret=cs, user_id=user.id))
    await db.flush()
    return {"client_token": ct, "access_token": at, "client_secret": cs}

@router.get("/whoami")
async def whoami(user: User = Depends(require_edgegrid_user)):
    return {"id": user.id, "username": user.username, "via": "edgegrid"}
```

---

## Phase 9 — Atlassian ASAP

### Concept

ASAP = **A**tlassian **S**-t-**S** (service-to-service) **A**uthentication **P**rotocol. Despite the vendor label, the mechanism is simple: RS256 JWT with specific claims, keys published at a well-known URL.

```
header:  { "alg": "RS256", "kid": "<issuer>/<key-id>", "typ": "JWT" }
payload: {
  "iss": "my-service",        # who signed this
  "aud": "target-service",    # who is allowed to accept it
  "sub": "my-service",        # often = iss for S2S
  "exp": <unix>,              # short-lived, typically ≤60s
  "iat": <unix>,
  "jti": "<unique>",          # replay prevention
  "nbf": <unix>
}
signature: RS256(header.payload, issuer_private_key)
```

Receiver:
1. Parses `kid` from the header. `kid` format: `<issuer>/<rsa-key-name>`.
2. Fetches `https://<trusted-key-server>/<kid>.pem`.
3. Verifies signature with that public key.
4. Validates `iss`, `aud`, `exp`, `nbf`, `jti` (replay).

**Why this shape:** stateless (like JWT), but asymmetric — the sender proves identity without the receiver ever knowing a shared secret. Great for microservice meshes; no secret distribution problem.

In our lab: the "key server" is just another endpoint on the same app that serves public keys by `kid`.

### `app/models/asap_key.py`

```python
from sqlalchemy import String, Text
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base

class AsapKey(Base):
    __tablename__ = "asap_keys"
    id: Mapped[int] = mapped_column(primary_key=True)
    kid: Mapped[str] = mapped_column(String(255), unique=True, index=True)  # "<issuer>/<key-name>"
    issuer: Mapped[str] = mapped_column(String(128))
    public_key_pem: Mapped[str] = mapped_column(Text)
    # Private key is stored only for lab convenience so clients can sign; in reality
    # only the issuer holds it.
    private_key_pem: Mapped[str] = mapped_column(Text)
```

### `app/auth/atlassian_asap.py`

```python
import time, uuid
import jwt
from fastapi import HTTPException, Request, status, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.nonce_store import check_and_store_nonce
from app.db.session import get_db
from app.models.asap_key import AsapKey

ALLOWED_AUDIENCES = {"narrate-lab"}

def sign_asap(issuer: str, kid: str, private_pem: str, audience: str, ttl: int = 30) -> str:
    now = int(time.time())
    payload = {
        "iss": issuer, "sub": issuer, "aud": audience,
        "iat": now, "nbf": now, "exp": now + ttl, "jti": uuid.uuid4().hex,
    }
    return jwt.encode(payload, private_pem, algorithm="RS256", headers={"kid": kid})

async def require_asap(request: Request, db: AsyncSession = Depends(get_db)) -> str:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "asap bearer required")
    token = auth.split(" ", 1)[1].strip()

    # Unverified header peek to discover kid — NEVER trust payload before verification.
    try:
        unverified = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "malformed jwt")

    kid = unverified.get("kid")
    if not kid:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "kid required")

    key_row = await db.scalar(select(AsapKey).where(AsapKey.kid == kid))
    if not key_row:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unknown kid")

    try:
        claims = jwt.decode(
            token,
            key_row.public_key_pem,
            algorithms=["RS256"],
            audience=list(ALLOWED_AUDIENCES),
        )
    except jwt.InvalidTokenError as e:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, f"asap invalid: {e}")

    if claims.get("iss") != key_row.issuer:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "iss mismatch with kid")

    # jti replay prevention
    fresh = await check_and_store_nonce(db, "asap", claims["jti"], ttl_seconds=120)
    if not fresh:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "asap replay")

    return claims["iss"]
```

### `app/routes/atlassian_asap.py`

```python
from fastapi import APIRouter, Depends, HTTPException, status
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.auth.atlassian_asap import sign_asap, require_asap
from app.models.asap_key import AsapKey

router = APIRouter(prefix="/asap", tags=["9-atlassian-asap"])

class IssuerIn(BaseModel):
    issuer: str  # e.g. "narrate-worker"
    key_name: str = "key1"

@router.post("/register-issuer")
async def register_issuer(payload: IssuerIn, db: AsyncSession = Depends(get_db)):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    kid = f"{payload.issuer}/{payload.key_name}"
    db.add(AsapKey(kid=kid, issuer=payload.issuer, public_key_pem=pub_pem, private_key_pem=priv_pem))
    await db.flush()
    return {"kid": kid, "public_key": pub_pem, "private_key": priv_pem,
            "warning": "lab only — real issuers keep their private key"}

@router.post("/mint-token")
async def mint_token(payload: IssuerIn, audience: str = "narrate-lab",
                     db: AsyncSession = Depends(get_db)):
    kid = f"{payload.issuer}/{payload.key_name}"
    row = await db.scalar(select(AsapKey).where(AsapKey.kid == kid))
    if not row:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "register issuer first")
    return {"token": sign_asap(payload.issuer, kid, row.private_key_pem, audience)}

@router.get("/whoami")
async def whoami(iss: str = Depends(require_asap)):
    return {"issuer": iss, "via": "asap"}

# Fake JWKS-like endpoint so a real peer could fetch keys.
@router.get("/.well-known/asap/{issuer}/{key_name}.pem")
async def fetch_public_key(issuer: str, key_name: str, db: AsyncSession = Depends(get_db)):
    kid = f"{issuer}/{key_name}"
    row = await db.scalar(select(AsapKey).where(AsapKey.kid == kid))
    if not row:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such key")
    return {"kid": kid, "public_key_pem": row.public_key_pem}
```

---

## Phase 10 — NTLM (educational)

### Concept

NTLMv2 challenge/response over HTTP (RFC 4559 wraps it in `Authorization: NTLM <b64-msg>`). The three-message flow:

```
Client → Server:  Type 1 (negotiate — flags, workstation, domain)
Server → Client:  Type 2 (challenge — 8-byte server nonce, target info)
Client → Server:  Type 3 (authenticate — NTv2 response)
```

The NTv2 response:
```
ntlmv2_hash = HMAC-MD5(ntlm_hash, uppercase(username) + domain)
ntlm_hash   = MD4(UTF-16LE(password))
response    = HMAC-MD5(ntlmv2_hash, server_challenge + client_challenge_blob) + client_challenge_blob
```

**Reality check:** pure Python NTLM over a FastAPI app is unusual. NTLM is normally terminated at IIS or nginx (`mod_auth_gssapi` or proprietary modules), with the Kerberos/NTLM tickets validated against Active Directory. **Do not deploy this.** It exists here as a teaching exercise: NARRATE will see the handshake mechanics and why it lost to Kerberos inside domains and to SAML/OIDC on the web.

We'll implement a tiny educational endpoint: client POSTs `{username, domain, password, server_challenge}` and the server prints every intermediate value. No binary ASN.1 parsing, no SMB negotiation.

### `app/auth/ntlm.py`

```python
import hashlib, hmac, os, struct, time

def _md4(data: bytes) -> bytes:
    # md4 isn't in hashlib by default on modern builds; use pycryptodome or cryptography.
    # For education we inline a tiny MD4 implementation via `hashlib.new("md4")` which
    # still works on most OpenSSL builds with legacy provider enabled.
    try:
        return hashlib.new("md4", data).digest()
    except ValueError as e:
        raise RuntimeError("Your OpenSSL disabled MD4; see docs/10_ntlm.md for the legacy provider flag.") from e

def ntlm_hash(password: str) -> bytes:
    return _md4(password.encode("utf-16le"))

def ntlmv2_hash(username: str, domain: str, password: str) -> bytes:
    # RFC 4178 / Microsoft [MS-NLMP] §3.3.2
    h = ntlm_hash(password)
    return hmac.new(h, (username.upper() + domain).encode("utf-16le"), hashlib.md5).digest()

def build_client_challenge_blob(target_info: bytes = b"") -> bytes:
    # Simplified blob: header + timestamp + client_nonce + target info
    timestamp = struct.pack("<Q", int(time.time() * 10_000_000) + 116444736000000000)
    client_nonce = os.urandom(8)
    return b"\x01\x01" + b"\x00" * 6 + timestamp + client_nonce + b"\x00" * 4 + target_info + b"\x00" * 4

def compute_nt_proof(ntlmv2_h: bytes, server_challenge: bytes, blob: bytes) -> bytes:
    return hmac.new(ntlmv2_h, server_challenge + blob, hashlib.md5).digest()
```

### `app/routes/ntlm.py`

```python
import os, base64
from fastapi import APIRouter
from pydantic import BaseModel
from app.auth.ntlm import ntlm_hash, ntlmv2_hash, build_client_challenge_blob, compute_nt_proof

router = APIRouter(prefix="/ntlm", tags=["10-ntlm"])

class NtlmDemoIn(BaseModel):
    username: str
    domain: str = "NARRATE"
    password: str

@router.post("/demo")
def demo(payload: NtlmDemoIn):
    # Server side: pick a challenge
    server_challenge = os.urandom(8)
    # Client side: compute response
    nth = ntlm_hash(payload.password)
    nv2h = ntlmv2_hash(payload.username, payload.domain, payload.password)
    blob = build_client_challenge_blob()
    nt_proof = compute_nt_proof(nv2h, server_challenge, blob)

    # Server side verification: recompute with same inputs; should match.
    server_side_proof = compute_nt_proof(nv2h, server_challenge, blob)
    return {
        "server_challenge_b64": base64.b64encode(server_challenge).decode(),
        "ntlm_hash_hex": nth.hex(),
        "ntlmv2_hash_hex": nv2h.hex(),
        "client_blob_hex": blob.hex(),
        "nt_proof_hex": nt_proof.hex(),
        "verify_match": nt_proof == server_side_proof,
        "disclaimer": "educational only; production NTLM terminates at IIS/AD, not Python.",
    }
```

---

## Phase 11 — OAuth 1.0a (provider)

### Concept

Three-legged:
```
1. Consumer → Provider:   POST /oauth/request_token  (signed)
                          ← request_token + request_token_secret
2. User opens:            GET /oauth/authorize?oauth_token=...
                          ← on approve: redirect to consumer callback with oauth_verifier
3. Consumer → Provider:   POST /oauth/access_token   (signed, with verifier)
                          ← access_token + access_token_secret
4. Consumer → Provider:   GET /api/...              (every request signed)
```

Each request is signed with HMAC-SHA1 over a normalized request:
```
base_string = METHOD + "&" + pct(url) + "&" + pct(normalized_params)
signing_key = pct(consumer_secret) + "&" + pct(token_secret)
signature   = base64(HMAC-SHA1(signing_key, base_string))
```

Replay protection via `oauth_nonce` + `oauth_timestamp`.

**Why it lost to OAuth 2.0:** the signing ceremony was extremely hard to get right, and tooling was inconsistent across languages. OAuth 2.0 punted signing to TLS ("just use HTTPS with a bearer token"), which worked — at the cost of bearer tokens being stealable.

We use `authlib` for the math and own the HTTP surface.

### `app/models/oauth1_client.py`

```python
from sqlalchemy import String, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base

class OAuth1Client(Base):
    __tablename__ = "oauth1_clients"
    id: Mapped[int] = mapped_column(primary_key=True)
    client_key: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    client_secret: Mapped[str] = mapped_column(String(128))
    name: Mapped[str] = mapped_column(String(128))
    callback_url: Mapped[str] = mapped_column(String(512))
```

### `app/models/oauth1_token.py`

```python
from datetime import datetime
from sqlalchemy import String, DateTime, ForeignKey, Boolean, func
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base

class OAuth1RequestToken(Base):
    __tablename__ = "oauth1_request_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    token: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    token_secret: Mapped[str] = mapped_column(String(128))
    client_key: Mapped[str] = mapped_column(ForeignKey("oauth1_clients.client_key"))
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)  # after user approves
    verifier: Mapped[str | None] = mapped_column(String(64), nullable=True)
    used: Mapped[bool] = mapped_column(Boolean, default=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))

class OAuth1AccessToken(Base):
    __tablename__ = "oauth1_access_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    token: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    token_secret: Mapped[str] = mapped_column(String(128))
    client_key: Mapped[str] = mapped_column(ForeignKey("oauth1_clients.client_key"))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
```

### `app/auth/oauth1.py`

```python
from authlib.oauth1 import AuthorizationServer as OAuth1Server
# For the lab we use authlib's SQLAlchemy helpers; or implement signature check by hand.
# See authlib docs: https://docs.authlib.org/en/latest/flask/1/authorization-server.html
# Since authlib is Flask-first, in FastAPI we wrap by extracting url/method/params manually
# and invoking `authlib.oauth1.rfc5849.ClientAuth`-style verifiers.
```

**Implementation guidance for Claude Code:** `authlib` provides `authlib.oauth1.rfc5849` with `ClientAuth` (signing) and `SignatureMethod`/verification primitives. Build a small server by:
1. Parsing the `Authorization: OAuth ...` header (a comma-list of `k="v"` pairs).
2. Rebuilding the base string with `authlib.oauth1.rfc5849.signature.construct_base_string(method, url, params)`.
3. Computing the expected signature with `signature.sign_hmac_sha1(base_string, consumer_secret, token_secret)`.
4. Comparing with `hmac.compare_digest`.
5. Checking `oauth_timestamp` within 10 minutes; checking `oauth_nonce` uniqueness via `check_and_store_nonce(..., context="oauth1")`.

### `app/routes/oauth1.py`

Routes:
- `POST /oauth1/register-client` — admin registers a consumer; returns `client_key`/`client_secret`.
- `POST /oauth1/request_token` — verify consumer signature; issue request token (15-min TTL).
- `GET  /oauth1/authorize` — renders a minimal HTML form; on approve, attaches `user_id` to the request token and generates `oauth_verifier`; redirects to `callback_url?oauth_token=...&oauth_verifier=...`.
- `POST /oauth1/access_token` — verify consumer signature + verifier matches; swap for access token.
- `GET  /oauth1/whoami` — any request with a valid signed OAuth 1.0 header including access token + user-scoped session check.

The full listing is ~250 lines; write it out following the same structure as AWS SigV4 but using `authlib.oauth1.rfc5849`. Reference: [authlib OAuth1 server](https://docs.authlib.org/en/latest/specs/rfc5849.html).

---

## Phase 12 — OAuth 2.0 as a provider (all grants)

### Concept

Per RFC 6749, OAuth 2.0 defines grant types:
- **Authorization Code + PKCE** (RFC 7636) — the only recommended grant for user-facing clients. Browser/mobile redirects user to provider, gets code via redirect, swaps code for tokens at token endpoint.
- **Client Credentials** — m2m, no user involved.
- **Resource Owner Password Credentials (ROPC)** — user gives password directly to client. **Deprecated in OAuth 2.1.** We implement for educational completeness and label it as such.
- **Implicit** — deprecated. Skip.
- **Refresh Token** — swap a refresh token for a new access token.

Authorization code + PKCE mechanics:
```
1. Client generates: code_verifier = random 43-128 char string
                    code_challenge = base64url(SHA-256(code_verifier))
2. Client → /authorize?response_type=code&client_id=&redirect_uri=&scope=&state=&code_challenge=&code_challenge_method=S256
3. User logs in + consents on provider; provider redirects to redirect_uri?code=&state=
4. Client → /token  (POST form)
   grant_type=authorization_code&code=&redirect_uri=&client_id=&code_verifier=
5. Provider verifies base64url(SHA-256(code_verifier)) == stored code_challenge
6. Provider returns {access_token, refresh_token, token_type: "Bearer", expires_in, scope}
```

PKCE prevents authorization code interception: without `code_verifier`, a stolen code is useless.

### Models

```python
# app/models/oauth2_client.py
from sqlalchemy import String, Text
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base

class OAuth2Client(Base):
    __tablename__ = "oauth2_clients"
    id: Mapped[int] = mapped_column(primary_key=True)
    client_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    client_secret_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)  # None for public clients
    name: Mapped[str] = mapped_column(String(128))
    redirect_uris: Mapped[str] = mapped_column(Text)       # JSON list
    allowed_grant_types: Mapped[str] = mapped_column(Text) # comma list
    allowed_scopes: Mapped[str] = mapped_column(Text)      # space list
    is_confidential: Mapped[bool] = mapped_column(default=True)
```

```python
# app/models/oauth2_auth_code.py
from datetime import datetime
from sqlalchemy import String, DateTime, ForeignKey, Boolean
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base

class OAuth2AuthCode(Base):
    __tablename__ = "oauth2_auth_codes"
    id: Mapped[int] = mapped_column(primary_key=True)
    code: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    client_id: Mapped[str] = mapped_column(String(64), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    redirect_uri: Mapped[str] = mapped_column(String(512))
    scope: Mapped[str] = mapped_column(String(512))
    code_challenge: Mapped[str] = mapped_column(String(128))
    code_challenge_method: Mapped[str] = mapped_column(String(8), default="S256")
    used: Mapped[bool] = mapped_column(Boolean, default=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
```

```python
# app/models/oauth2_token.py
from datetime import datetime
from sqlalchemy import String, DateTime, ForeignKey, Boolean, func
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base

class OAuth2Token(Base):
    __tablename__ = "oauth2_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    access_token_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    refresh_token_hash: Mapped[str | None] = mapped_column(String(128), unique=True, index=True, nullable=True)
    client_id: Mapped[str] = mapped_column(String(64), index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)  # None for client_credentials
    scope: Mapped[str] = mapped_column(String(512))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
```

### `app/auth/oauth2_provider.py`

```python
import base64, hashlib, secrets, json
from datetime import datetime, timedelta, UTC
from fastapi import HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.hmac_utils import safe_eq
from app.core.passwords import hash_password, verify_password
from app.models.oauth2_client import OAuth2Client
from app.models.oauth2_auth_code import OAuth2AuthCode
from app.models.oauth2_token import OAuth2Token
from app.models.user import User

def _sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()

def _pkce_verify(verifier: str, challenge: str, method: str) -> bool:
    if method == "plain":
        return safe_eq(verifier, challenge)
    if method == "S256":
        computed = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        return safe_eq(computed, challenge)
    return False

async def authenticate_client(db: AsyncSession, client_id: str, client_secret: str | None) -> OAuth2Client:
    client = await db.scalar(select(OAuth2Client).where(OAuth2Client.client_id == client_id))
    if not client:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid client")
    if client.is_confidential:
        if not client_secret or not client.client_secret_hash or not verify_password(client_secret, client.client_secret_hash):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid client secret")
    return client

async def issue_tokens(db: AsyncSession, client_id: str, user_id: int | None, scope: str, with_refresh: bool = True) -> dict:
    access = "at_" + secrets.token_urlsafe(32)
    refresh = "rt_" + secrets.token_urlsafe(32) if with_refresh else None
    db.add(OAuth2Token(
        access_token_hash=_sha256_hex(access),
        refresh_token_hash=_sha256_hex(refresh) if refresh else None,
        client_id=client_id, user_id=user_id, scope=scope,
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    ))
    await db.flush()
    out = {"access_token": access, "token_type": "Bearer", "expires_in": 3600, "scope": scope}
    if refresh:
        out["refresh_token"] = refresh
    return out

async def require_oauth2_access(request: Request, db: AsyncSession) -> OAuth2Token:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bearer required")
    raw = auth.split(" ", 1)[1].strip()
    row = await db.scalar(select(OAuth2Token).where(OAuth2Token.access_token_hash == _sha256_hex(raw)))
    if not row or row.revoked or row.expires_at < datetime.now(UTC):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")
    return row
```

### `app/routes/oauth2_provider.py`

```python
import json, secrets
from datetime import datetime, timedelta, UTC
from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.passwords import hash_password, verify_password
from app.db.session import get_db
from app.auth.bearer_jwt import require_jwt_user   # reuse for user login during /authorize
from app.auth.oauth2_provider import (
    authenticate_client, issue_tokens, _pkce_verify, _sha256_hex, require_oauth2_access
)
from app.models.oauth2_client import OAuth2Client
from app.models.oauth2_auth_code import OAuth2AuthCode
from app.models.oauth2_token import OAuth2Token
from app.models.user import User

router = APIRouter(prefix="/oauth2", tags=["12-oauth2-provider"])

# --- client registration --------------------------------------------------
class ClientIn(BaseModel):
    name: str
    redirect_uris: list[str]
    allowed_grant_types: list[str]  # ["authorization_code", "client_credentials", "password", "refresh_token"]
    allowed_scopes: list[str]
    is_confidential: bool = True

@router.post("/clients")
async def register_client(payload: ClientIn, db: AsyncSession = Depends(get_db)):
    cid = "cid_" + secrets.token_urlsafe(12)
    secret_raw = None
    secret_hash = None
    if payload.is_confidential:
        secret_raw = "csec_" + secrets.token_urlsafe(24)
        secret_hash = hash_password(secret_raw)
    db.add(OAuth2Client(
        client_id=cid,
        client_secret_hash=secret_hash,
        name=payload.name,
        redirect_uris=json.dumps(payload.redirect_uris),
        allowed_grant_types=",".join(payload.allowed_grant_types),
        allowed_scopes=" ".join(payload.allowed_scopes),
        is_confidential=payload.is_confidential,
    ))
    await db.flush()
    return {"client_id": cid, "client_secret": secret_raw}

# --- authorize endpoint (user-facing) -------------------------------------
@router.get("/authorize", response_class=HTMLResponse)
async def authorize_page(
    response_type: str, client_id: str, redirect_uri: str, scope: str = "",
    state: str = "", code_challenge: str = "", code_challenge_method: str = "S256",
    db: AsyncSession = Depends(get_db),
):
    if response_type != "code":
        raise HTTPException(400, "only response_type=code supported")
    client = await db.scalar(select(OAuth2Client).where(OAuth2Client.client_id == client_id))
    if not client or redirect_uri not in json.loads(client.redirect_uris):
        raise HTTPException(400, "invalid client or redirect_uri")
    if "authorization_code" not in client.allowed_grant_types.split(","):
        raise HTTPException(400, "grant not allowed")

    # Minimal HTML login+consent — in production this would render a real login page.
    return f"""<!doctype html><form method=post action=/oauth2/authorize>
      <input name=username placeholder=username><br>
      <input name=password type=password placeholder=password><br>
      <input type=hidden name=client_id value="{client_id}">
      <input type=hidden name=redirect_uri value="{redirect_uri}">
      <input type=hidden name=scope value="{scope}">
      <input type=hidden name=state value="{state}">
      <input type=hidden name=code_challenge value="{code_challenge}">
      <input type=hidden name=code_challenge_method value="{code_challenge_method}">
      <button>Approve</button>
    </form>"""

@router.post("/authorize")
async def authorize_submit(
    username: str = Form(...), password: str = Form(...),
    client_id: str = Form(...), redirect_uri: str = Form(...), scope: str = Form(""),
    state: str = Form(""), code_challenge: str = Form(""), code_challenge_method: str = Form("S256"),
    db: AsyncSession = Depends(get_db),
):
    user = await db.scalar(select(User).where(User.username == username))
    if not user or not user.hashed_password or not verify_password(password, user.hashed_password):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bad user creds")

    code = "ac_" + secrets.token_urlsafe(24)
    db.add(OAuth2AuthCode(
        code=code, client_id=client_id, user_id=user.id,
        redirect_uri=redirect_uri, scope=scope,
        code_challenge=code_challenge, code_challenge_method=code_challenge_method,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    ))
    await db.flush()
    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(f"{redirect_uri}{sep}code={code}&state={state}", status_code=302)

# --- token endpoint (all grants) ------------------------------------------
@router.post("/token")
async def token(
    grant_type: str = Form(...),
    code: str | None = Form(None),
    redirect_uri: str | None = Form(None),
    code_verifier: str | None = Form(None),
    client_id: str = Form(...),
    client_secret: str | None = Form(None),
    refresh_token: str | None = Form(None),
    username: str | None = Form(None),
    password: str | None = Form(None),
    scope: str | None = Form(None),
    db: AsyncSession = Depends(get_db),
):
    client = await authenticate_client(db, client_id, client_secret)
    allowed = client.allowed_grant_types.split(",")
    if grant_type not in allowed:
        raise HTTPException(400, "unsupported_grant_type")

    if grant_type == "authorization_code":
        ac = await db.scalar(select(OAuth2AuthCode).where(OAuth2AuthCode.code == code))
        if not ac or ac.used or ac.expires_at < datetime.now(UTC):
            raise HTTPException(400, "invalid code")
        if ac.client_id != client_id or ac.redirect_uri != redirect_uri:
            raise HTTPException(400, "code mismatch")
        if not _pkce_verify(code_verifier or "", ac.code_challenge, ac.code_challenge_method):
            raise HTTPException(400, "pkce failure")
        ac.used = True
        return await issue_tokens(db, client_id, ac.user_id, ac.scope)

    if grant_type == "client_credentials":
        granted_scope = scope or ""
        return await issue_tokens(db, client_id, None, granted_scope, with_refresh=False)

    if grant_type == "password":
        user = await db.scalar(select(User).where(User.username == username))
        if not user or not user.hashed_password or not verify_password(password or "", user.hashed_password):
            raise HTTPException(400, "invalid_grant")
        return await issue_tokens(db, client_id, user.id, scope or "")

    if grant_type == "refresh_token":
        row = await db.scalar(select(OAuth2Token).where(OAuth2Token.refresh_token_hash == _sha256_hex(refresh_token or "")))
        if not row or row.revoked:
            raise HTTPException(400, "invalid refresh")
        row.revoked = True  # rotate
        return await issue_tokens(db, client_id, row.user_id, row.scope)

    raise HTTPException(400, "unsupported grant")

# --- resource endpoint ----------------------------------------------------
@router.get("/me")
async def me(request: Request, db: AsyncSession = Depends(get_db)):
    tok = await require_oauth2_access(request, db)
    if tok.user_id:
        user = await db.get(User, tok.user_id)
        return {"via": "oauth2", "user_id": user.id, "username": user.username, "scope": tok.scope}
    return {"via": "oauth2", "client_only": True, "client_id": tok.client_id, "scope": tok.scope}
```

---

## Phase 13 — Google OIDC (client side)

### Concept

Google's login uses OpenID Connect (OIDC) — OAuth 2.0 Authorization Code + an **ID token** (signed JWT) that tells us who the user is.

Flow:
```
1. Redirect user to:
   https://accounts.google.com/o/oauth2/v2/auth?
     response_type=code
     &client_id=<your>
     &redirect_uri=<your-callback>
     &scope=openid email profile
     &state=<random>
     &nonce=<random>
     &code_challenge=<b64url sha256(verifier)>
     &code_challenge_method=S256
2. Google redirects to callback?code=&state=
3. POST https://oauth2.googleapis.com/token with {code, client_id, client_secret, redirect_uri, grant_type=authorization_code, code_verifier}
   → { access_token, refresh_token, id_token, expires_in, scope, token_type }
4. Verify id_token: fetch JWKS from https://www.googleapis.com/oauth2/v3/certs,
   pick key by `kid`, verify RS256 signature, check iss=https://accounts.google.com,
   aud=<your client_id>, exp, nonce matches what we sent.
5. id_token claims include sub (stable user id), email, name, picture.
```

State + nonce together defeat CSRF and ID-token replay.

### Model

```python
# app/models/federated_identity.py
from sqlalchemy import String, ForeignKey, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base

class FederatedIdentity(Base):
    __tablename__ = "federated_identities"
    __table_args__ = (UniqueConstraint("provider", "provider_user_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    provider: Mapped[str] = mapped_column(String(32))           # "google" | "github"
    provider_user_id: Mapped[str] = mapped_column(String(128))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    access_token: Mapped[str] = mapped_column(String(2048))
    refresh_token: Mapped[str | None] = mapped_column(String(2048), nullable=True)
```

### `app/auth/oidc_google.py`

```python
import secrets, hashlib, base64, json
import httpx, jwt
from jwt.algorithms import RSAAlgorithm
from fastapi import HTTPException, status
from app.config import settings

GOOGLE_AUTHZ = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN = "https://oauth2.googleapis.com/token"
GOOGLE_JWKS  = "https://www.googleapis.com/oauth2/v3/certs"
GOOGLE_ISS   = "https://accounts.google.com"

def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge

def build_authz_url(redirect_uri: str, state: str, nonce: str, code_challenge: str) -> str:
    params = {
        "response_type": "code",
        "client_id": settings.google_client_id,
        "redirect_uri": redirect_uri,
        "scope": "openid email profile",
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "access_type": "offline",  # request refresh token
        "prompt": "consent",
    }
    from urllib.parse import urlencode
    return f"{GOOGLE_AUTHZ}?{urlencode(params)}"

async def exchange_code(code: str, redirect_uri: str, code_verifier: str) -> dict:
    async with httpx.AsyncClient(timeout=10) as c:
        r = await c.post(GOOGLE_TOKEN, data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": settings.google_client_id,
            "client_secret": settings.google_client_secret,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
        })
    if r.status_code != 200:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, f"google token exchange failed: {r.text}")
    return r.json()

async def verify_id_token(id_token: str, expected_nonce: str) -> dict:
    # Fetch JWKS, find kid, verify.
    async with httpx.AsyncClient(timeout=10) as c:
        jwks = (await c.get(GOOGLE_JWKS)).json()
    header = jwt.get_unverified_header(id_token)
    kid = header.get("kid")
    jwk = next((k for k in jwks["keys"] if k["kid"] == kid), None)
    if not jwk:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unknown google kid")
    public_key = RSAAlgorithm.from_jwk(json.dumps(jwk))
    claims = jwt.decode(
        id_token, public_key, algorithms=["RS256"],
        audience=settings.google_client_id, issuer=GOOGLE_ISS,
    )
    if claims.get("nonce") != expected_nonce:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "nonce mismatch")
    return claims
```

### `app/routes/oidc_google.py`

```python
import secrets
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db.session import get_db
from app.auth.oidc_google import pkce_pair, build_authz_url, exchange_code, verify_id_token
from app.auth.bearer_jwt import mint_access_token
from app.models.user import User
from app.models.federated_identity import FederatedIdentity

router = APIRouter(prefix="/oidc/google", tags=["13-oidc-google"])

# NOTE: for simplicity we keep state/nonce/verifier in a signed cookie (itsdangerous)
# or in a short-lived DB table. Here we stash into a dict keyed by `state` in memory
# as a lab simplification — replace with Redis or Postgres in production.
_pending: dict[str, dict] = {}

@router.get("/login")
async def login():
    if not settings.google_client_id:
        raise HTTPException(500, "GOOGLE_CLIENT_ID not configured")
    state = secrets.token_urlsafe(16); nonce = secrets.token_urlsafe(16)
    verifier, challenge = pkce_pair()
    _pending[state] = {"nonce": nonce, "verifier": verifier}
    url = build_authz_url(settings.google_redirect_uri, state, nonce, challenge)
    return RedirectResponse(url, status_code=302)

@router.get("/callback")
async def callback(code: str, state: str, db: AsyncSession = Depends(get_db)):
    pending = _pending.pop(state, None)
    if not pending:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "unknown or reused state")

    tokens = await exchange_code(code, settings.google_redirect_uri, pending["verifier"])
    claims = await verify_id_token(tokens["id_token"], pending["nonce"])

    # Link-or-create user by google `sub`.
    link = await db.scalar(select(FederatedIdentity).where(
        FederatedIdentity.provider == "google",
        FederatedIdentity.provider_user_id == claims["sub"],
    ))
    if link:
        user = await db.get(User, link.user_id)
    else:
        # Match by email if a local user already exists, else create.
        user = await db.scalar(select(User).where(User.email == claims["email"]))
        if not user:
            user = User(email=claims["email"], username=claims.get("name") or claims["email"].split("@")[0])
            db.add(user); await db.flush()
        db.add(FederatedIdentity(
            provider="google", provider_user_id=claims["sub"], user_id=user.id,
            access_token=tokens["access_token"], refresh_token=tokens.get("refresh_token"),
        ))

    # Issue our own app JWT — the app doesn't keep reusing google's tokens.
    app_token = mint_access_token(user.id)
    return {"user": {"id": user.id, "email": user.email}, "app_access_token": app_token, "id_claims": claims}
```

---

## Phase 14 — GitHub OAuth 2.0 (client side)

### Concept

GitHub does **not** issue ID tokens. It's plain OAuth 2.0 + a `GET /user` call to fetch identity. Security-wise: the access token itself proves the user has the account (because only that user could complete the authorize step), but unlike OIDC there's no cryptographic signature over identity claims — you must fetch and trust.

```
1. Redirect to:
   https://github.com/login/oauth/authorize?
     client_id=&redirect_uri=&scope=read:user user:email&state=
2. GitHub redirects to callback?code=&state=
3. POST https://github.com/login/oauth/access_token  (Accept: application/json)
   { client_id, client_secret, code, redirect_uri }
   → { access_token, token_type, scope }
4. GET https://api.github.com/user  with Authorization: Bearer <access_token>
   → { id, login, email, name, ... }
5. GET https://api.github.com/user/emails (if email is null — often is, depending on privacy)
```

Note: GitHub doesn't support PKCE in the public flow historically, though they've begun adding it for device/app flows. For web server flow, client_secret is used. **Do not expose client_secret in browser/mobile code** — only server-side.

### `app/auth/oauth2_github.py`

```python
import httpx
from fastapi import HTTPException, status
from urllib.parse import urlencode
from app.config import settings

GH_AUTHZ = "https://github.com/login/oauth/authorize"
GH_TOKEN = "https://github.com/login/oauth/access_token"
GH_USER  = "https://api.github.com/user"
GH_EMAIL = "https://api.github.com/user/emails"

def build_authz_url(redirect_uri: str, state: str) -> str:
    params = {
        "client_id": settings.github_client_id,
        "redirect_uri": redirect_uri,
        "scope": "read:user user:email",
        "state": state,
    }
    return f"{GH_AUTHZ}?{urlencode(params)}"

async def exchange_code(code: str, redirect_uri: str) -> dict:
    async with httpx.AsyncClient(timeout=10) as c:
        r = await c.post(GH_TOKEN, headers={"Accept": "application/json"}, data={
            "client_id": settings.github_client_id,
            "client_secret": settings.github_client_secret,
            "code": code,
            "redirect_uri": redirect_uri,
        })
    if r.status_code != 200:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, f"github token exchange failed: {r.text}")
    body = r.json()
    if "access_token" not in body:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, f"github error: {body}")
    return body

async def fetch_profile(access_token: str) -> dict:
    h = {"Authorization": f"Bearer {access_token}", "Accept": "application/vnd.github+json"}
    async with httpx.AsyncClient(timeout=10) as c:
        user = (await c.get(GH_USER, headers=h)).json()
        if not user.get("email"):
            emails = (await c.get(GH_EMAIL, headers=h)).json()
            primary = next((e["email"] for e in emails if e.get("primary") and e.get("verified")), None)
            user["email"] = primary
    return user
```

### `app/routes/oauth2_github.py`

```python
import secrets
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db.session import get_db
from app.auth.oauth2_github import build_authz_url, exchange_code, fetch_profile
from app.auth.bearer_jwt import mint_access_token
from app.models.user import User
from app.models.federated_identity import FederatedIdentity

router = APIRouter(prefix="/oauth/github", tags=["14-oauth-github"])

_pending: dict[str, dict] = {}

@router.get("/login")
async def login():
    if not settings.github_client_id:
        raise HTTPException(500, "GITHUB_CLIENT_ID not configured")
    state = secrets.token_urlsafe(16)
    _pending[state] = {}
    return RedirectResponse(build_authz_url(settings.github_redirect_uri, state))

@router.get("/callback")
async def callback(code: str, state: str, db: AsyncSession = Depends(get_db)):
    if state not in _pending:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "bad state")
    _pending.pop(state)

    tokens = await exchange_code(code, settings.github_redirect_uri)
    profile = await fetch_profile(tokens["access_token"])
    gh_id = str(profile["id"])

    link = await db.scalar(select(FederatedIdentity).where(
        FederatedIdentity.provider == "github",
        FederatedIdentity.provider_user_id == gh_id,
    ))
    if link:
        user = await db.get(User, link.user_id)
    else:
        user = await db.scalar(select(User).where(User.email == profile.get("email"))) if profile.get("email") else None
        if not user:
            user = User(email=profile.get("email") or f"{profile['login']}@users.noreply.github.com",
                        username=profile["login"])
            db.add(user); await db.flush()
        db.add(FederatedIdentity(
            provider="github", provider_user_id=gh_id, user_id=user.id,
            access_token=tokens["access_token"], refresh_token=None,
        ))

    return {
        "user": {"id": user.id, "email": user.email, "username": user.username},
        "app_access_token": mint_access_token(user.id),
        "github_profile": {k: profile.get(k) for k in ("login", "id", "name", "email")},
    }
```

---

## Phase 15 — Docs

Create `docs/00_taxonomy.md` through `docs/17_oauth2_github.md`. Every per-method doc follows this skeleton (adjusted for the method):

```
# <Method name>

## 1. Problem it solves
Plain-English statement: what auth problem existed before this existed, and what its author set out to fix.

## 2. Mental model in 60 seconds
One ASCII sequence diagram showing the happy path, no prose.

## 3. History (why this exists when it does)
- When it was standardized (RFC/vendor doc link)
- What it replaced
- The specific weakness of the predecessor it fixes

## 4. How it works — first principles
Broken into numbered steps. Each step: what the client does, what goes on the wire, what the server does. Include the exact byte-level format (headers, encodings, canonical strings).

## 5. Code walkthrough
Point at the file paths in this repo (`app/auth/<x>.py`, `app/routes/<x>.py`). For each interesting block: 2–3 sentences explaining the "why," not the "what."

## 6. Drawbacks and attack surface
Enumerate the known weaknesses:
- Transport concerns (what breaks without TLS)
- Storage concerns (can the server store anything less sensitive than the verifier?)
- Replay, MITM, CSRF, XSS exposure
- Revocation story
- Operational overhead (clock skew, nonce storage, key rotation)

## 7. What came next
What method(s) replaced or complemented this, and why.

## 8. When would you still use it in 2026?
Short honest answer. For some methods the answer is "never outside legacy."

## 9. Exercises
2–3 things NARRATE can try in the local server to cement the concept (e.g., send a tampered signature and watch it fail).
```

### Content guidance per doc

**`docs/00_taxonomy.md`** — the corrected taxonomy table from the top of this file, expanded. Include a single overview ASCII diagram:

```
                     Who's authenticating whom?
                              |
            ,-----------------+-----------------,
            |                 |                 |
         A user            A service         A specific
       with password     with a key         request
            |                 |                 |
   ,--------+-----,       ,---+---,        ,----+-----,
   |              |       |       |        |          |
 Basic         Form/    API key  OAuth2  Hawk       AWS
 Digest       Session           client_  ASAP     SigV4
 NTLM(AD)     cookies           creds            EdgeGrid

                     On whose behalf?
                              |
                         (delegated)
                              |
                  ,-----------+-----------,
                  |                       |
              OAuth 1.0a              OAuth 2.0
              (signed)                (bearer + TLS)
                                          |
                                   +------+------+
                                   |             |
                              plain OAuth2    OIDC
                              (GitHub)     (Google)
```

**`docs/01_basic.md`** — history back to HTTP/1.0, RFC 7617 update; why base64 ≠ encryption; why realm matters for browser credential caching; why TLS is non-negotiable.

**`docs/02_digest.md`** — RFC 2069 → 2617 → 7616 evolution (MD5 → SHA-256 family, mandatory `qop`, `userhash`). Explain HA1, HA2 derivation; why server needs reversible-ish password storage; why this fundamentally conflicts with modern password hashing (bcrypt/argon2). Include failure case: try it with wrong `nc` → 401. End with "use Basic+TLS or bearer instead."

**`docs/03_bearer_opaque.md`** — RFC 6750; trace `Authorization: Bearer` syntax; storage strategies (sha256 vs plaintext vs nothing if JWT); revocation is the main advantage over JWT.

**`docs/04_bearer_jwt.md`** — cross-ref NARRATE's prior JWT deep-dives. Focus here on: JWT ≠ Bearer; alg=none historical exploit (CVE-2015-2951); key confusion RS256/HS256 attack; short TTL + refresh token pattern; why revocation is hard.

**`docs/05_api_key.md`** — compare single-secret vs key-id+secret; why rotation matters; compare to HTTP Basic (they're mechanically similar over TLS — the distinction is "represents a service integration, not a logged-in human"); why we sha256 instead of bcrypt (high entropy → no dictionary-attack surface).

**`docs/06_hawk.md`** — Eran Hammer's history; post-OAuth-2.0 departure; how it reuses ideas from OAuth 1.0 signing without the delegation ceremony. Walk through canonical request construction. Replay prevention via `ts`+`nonce`.

**`docs/07_aws_sigv4.md`** — link AWS spec. Derived-key design ("kSecret → kDate → kRegion → kService → kSigning"). Why timestamp instead of nonce (global edge locations can't sync a nonce store). Failure modes: clock skew beyond 5 min, wrong scope in `Credential`, unsigned headers tampered.

**`docs/08_akamai_edgegrid.md`** — the three-token design (client_token, access_token, client_secret) and why: `access_token` scopes the credential to a customer's resource set, so revoking a single customer's delegation doesn't invalidate every developer's key.

**`docs/09_atlassian_asap.md`** — pure asymmetric S2S JWT. Why asymmetric beats shared-secret for microservice meshes (no secret distribution to N services). Downside: key publication infra.

**`docs/10_ntlm.md`** — history back to LM (Lan Manager, very broken), NTLMv1 (broken), NTLMv2 (current). Pass-the-hash attacks. Why Kerberos superseded it inside AD. Why you never see NTLM on modern web APIs.

**`docs/11_oauth1.md`** — Twitter's use, Eran Hammer's co-authorship, signing ceremony pain. The value OAuth 1.0 did bring: no secret on the wire. Contrast with OAuth 2.0's "TLS is good enough."

**`docs/12_oauth2_overview.md`** — RFC 6749 + follow-ups (7636 PKCE, 8252 native apps, 9068 JWT profile for ATs, 8414 discovery). Roles: Resource Owner, Client, Authorization Server, Resource Server. Grant types survey.

**`docs/13_oauth2_authcode_pkce.md`** — step-through with diagram. Why PKCE matters even for confidential clients (defense-in-depth). The "authorization code interception" attack it prevents.

**`docs/14_oauth2_client_credentials.md`** — no user, service identity only. When it's appropriate; when it's abused (handing user-scoped perms to a client-creds client is a common bug).

**`docs/15_oauth2_password_grant.md`** — why it's deprecated in OAuth 2.1: the client sees the user's password, defeating the whole point of OAuth. Only remains in legacy migrations.

**`docs/16_oidc_google.md`** — OIDC adds `id_token`, `nonce`, `userinfo` endpoint, discovery document. Why `id_token` is for the client, `access_token` is for the API. Verification steps: JWKS, `iss`, `aud`, `nonce`, `exp`.

**`docs/17_oauth2_github.md`** — GitHub is pragmatic OAuth2-for-login without OIDC. Security implication: the `/user` call's trust relies on token provenance (from GitHub's token endpoint over TLS), not on signed identity claims. Explicitly mark this as "works, but if you're designing a new provider, do OIDC."

Each doc should be 300–600 lines including ASCII diagrams, code excerpts (quoted from the repo), and exercises.

---

## Testing checklist

Run `uvicorn app.main:app --reload`. For each phase, confirm:

| # | Phase | Verify with |
|---|---|---|
| 0 | Foundation | `POST /signup` creates user; `GET /health` returns ok |
| 1 | Basic | `curl -u alice:pw /basic/whoami` returns user |
| 2 | Digest | `/digest/enroll` then `curl --digest -u alice:pw /digest/whoami` |
| 3 | Bearer opaque | `POST /bearer-opaque/login` → token; `GET /bearer-opaque/whoami` with header |
| 4 | JWT | same pattern, decode token at jwt.io to confirm HS256 |
| 5 | API key | login via JWT, mint key, hit `/api-key/whoami` |
| 6 | Hawk | enroll, sign with `mohawk.Sender` client |
| 7 | SigV4 | enroll, sign with `botocore.auth.SigV4Auth` targeting service=narrate region=us-east-1 |
| 8 | EdgeGrid | enroll, sign with `akamai-edgegrid-auth` package |
| 9 | ASAP | register-issuer, mint-token, `Authorization: Bearer <asap>` |
| 10 | NTLM | `POST /ntlm/demo` and read the printed handshake values |
| 11 | OAuth1 | register-client, run 3-leg flow with `authlib.oauth1.OAuth1` client |
| 12 | OAuth2 | register client, full authz_code+PKCE flow in a browser, plus client_credentials from curl |
| 13 | Google | set env, hit `/oidc/google/login`, complete flow, verify id_token claims |
| 14 | GitHub | set env, hit `/oauth/github/login`, complete flow, verify `/user` profile |

---

## Implementation notes for Claude Code

1. **Generate all model files first**, then a single Alembic migration — faster than one per phase.
2. **`_pending` dict-in-memory for Google/GitHub state is a lab shortcut.** Flag this in docs but keep code simple for NARRATE. In a second pass, replace with a `pending_oauth_states` Postgres table.
3. **MD4 for NTLM** requires `hashlib.new("md4")` which on recent OpenSSL needs the legacy provider. If unavailable, fall back to `cryptography`'s legacy MD4 or `pycryptodome`'s `Crypto.Hash.MD4`. Document this in `docs/10_ntlm.md`.
4. **For OAuth 1.0**, if hand-rolling the signature verifier takes more than 150 lines, call `authlib.oauth1.rfc5849.signature.verify_hmac_sha1`. Spec compliance > teaching string concatenation.
5. **Don't add rate limiting, email verification, CAPTCHA, or refresh-token rotation beyond one step** in Phase 12. Those are separate concerns and would explode scope. Mention them as "further reading" in the relevant doc.
6. **Every response across methods should include `"via": "<method>"`** in the JSON. That one key makes it obvious at a glance which auth path a request traveled.
7. **Do not write tests in this phase.** NARRATE can add pytest suites in a follow-up; the goal here is readable teaching code.

---

## Closing note for NARRATE

A deliberate pedagogical choice in this repo: every method has a `whoami` endpoint and a `via` key. As you add methods, running the same user through different auth schemes and watching the headers change on each request is the fastest way to internalize that authentication is just "prove you are allowed to ask"— and that the twelve methods here differ only in *what kind of proof*, and *how the proof is encoded*. Everything else (DB lookups, session state, user records) is identical.
