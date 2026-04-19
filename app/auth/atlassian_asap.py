"""Atlassian ASAP — asymmetric S2S JWT.

Despite the vendor label, the mechanism is clean: a short-lived RS256 JWT with
a ``kid`` header that tells the receiver which public key to look up. No shared
secrets between services — scales well inside a microservice mesh.

Claims:

::

    { iss, sub, aud, iat, nbf, exp, jti }

Verification:

1. Peek at unverified header to find ``kid`` (never trust payload first).
2. Look up public key by ``kid`` from a key service / DB.
3. Verify RS256 signature with that key.
4. Check ``iss`` matches the kid's issuer binding, ``aud`` is us, ``exp``/``nbf``
   are valid, and ``jti`` has not been seen before (replay prevention).
"""

import time
import uuid

import jwt
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.nonce_store import check_and_store_nonce
from app.db.session import get_db
from app.models.asap_key import AsapKey

ALLOWED_AUDIENCES = {"narrate-lab"}


def sign_asap(
    issuer: str, kid: str, private_pem: str, audience: str, ttl: int = 30
) -> str:
    now = int(time.time())
    payload = {
        "iss": issuer,
        "sub": issuer,
        "aud": audience,
        "iat": now,
        "nbf": now,
        "exp": now + ttl,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(payload, private_pem, algorithm="RS256", headers={"kid": kid})


async def require_asap(
    request: Request, db: AsyncSession = Depends(get_db)
) -> str:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "asap bearer required")
    token = auth.split(" ", 1)[1].strip()

    # Unverified header peek to discover kid — NEVER trust payload before
    # verification.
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

    fresh = await check_and_store_nonce(
        db, "asap", claims["jti"], ttl_seconds=120
    )
    if not fresh:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "asap replay")

    return claims["iss"]
