"""HTTP Digest Auth verifier — RFC 7616 (this impl targets MD5 + qop=auth).

Flow on a protected route:

1. Request arrives without ``Authorization`` → server returns ``401`` with
   ``WWW-Authenticate: Digest realm=..., nonce=..., qop="auth", ...``.
2. Client computes ``HA1 = MD5(user:realm:password)``,
   ``HA2 = MD5(method:uri)``,
   ``response = MD5(HA1:nonce:nc:cnonce:qop:HA2)`` and retries with a
   ``Digest ...`` header.
3. Server recomputes and compares.

Why mostly dead: the server must know ``HA1``, which is effectively the
plaintext password in a form it can hash again. Incompatible with bcrypt/argon2.
Learn the nonce mechanics here, use Basic-over-TLS in production.
"""

import hashlib
import secrets
import time

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.hmac_utils import safe_eq
from app.core.nonce_store import check_and_store_nonce
from app.db.session import get_db
from app.models.user import User

REALM = "narrate-auth-lab"
OPAQUE = "narrate-opaque"  # echoed back by the client unchanged


def _md5(s: str) -> str:
    # usedforsecurity=False signals to FIPS/hardened OpenSSL that MD5 here is
    # spec-mandated, not a security primitive (the protocol itself does the
    # heavy lifting via the nonce).
    return hashlib.md5(s.encode("utf-8"), usedforsecurity=False).hexdigest()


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
    """Parse ``Digest k="v", k2=v2, ...`` into a dict.

    Naive-but-clear: split on commas *outside* quotes, then on the first ``=``.
    """
    assert h.lower().startswith("digest ")
    body = h[7:]
    parts: list[str] = []
    buf: list[str] = []
    in_q = False
    for ch in body:
        if ch == '"':
            in_q = not in_q
            buf.append(ch)
        elif ch == "," and not in_q:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf).strip())
    out: dict[str, str] = {}
    for p in parts:
        if "=" not in p:
            continue
        k, v = p.split("=", 1)
        out[k.strip()] = v.strip().strip('"')
    return out


async def require_digest_user(
    request: Request, db: AsyncSession = Depends(get_db)
) -> User:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("digest "):
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "digest required", headers=_challenge_headers()
        )

    parts = _parse_digest_header(header)
    try:
        username = parts["username"]
        realm = parts["realm"]
        nonce = parts["nonce"]
        uri = parts["uri"]
        response = parts["response"]
        qop = parts["qop"]
        nc = parts["nc"]
        cnonce = parts["cnonce"]
    except KeyError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "missing digest fields")

    if realm != REALM:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "bad realm", headers=_challenge_headers()
        )

    # Replay prevention: (nonce, nc) must not repeat.
    fresh = await check_and_store_nonce(db, "digest", f"{nonce}:{nc}")
    if not fresh:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "replay detected",
            headers=_challenge_headers(),
        )

    user = await db.scalar(select(User).where(User.username == username))
    if not user or not user.digest_ha1:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "unknown user",
            headers=_challenge_headers(),
        )

    ha2 = _md5(f"{request.method}:{uri}")
    expected = _md5(f"{user.digest_ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}")
    if not safe_eq(expected, response):
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "bad digest", headers=_challenge_headers()
        )

    return user
