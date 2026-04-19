"""JWT bearer tokens — same wire format as opaque bearer, different validation.

The token itself carries the claims: ``base64url(header).base64url(payload).
base64url(signature)``. The server verifies the signature with the signing key
and reads ``sub`` from the payload — no DB hit on the hot path.

Tradeoff vs opaque: fast (stateless) but revocation is hard. Options:
short TTL + refresh token, a ``jti`` blocklist, or rotating keys.
"""

import jwt
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.jwt_utils import decode_hs256, encode_hs256
from app.db.session import get_db
from app.models.user import User


def mint_access_token(user_id: int) -> str:
    return encode_hs256(
        {"sub": str(user_id), "typ": "access"}, settings.jwt_access_ttl_seconds
    )


def mint_refresh_token(user_id: int) -> str:
    return encode_hs256(
        {"sub": str(user_id), "typ": "refresh"}, settings.jwt_refresh_ttl_seconds
    )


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
    # Defence-in-depth: the access-token-only routes must reject refresh tokens
    # even though they'd otherwise decode successfully.
    if claims.get("typ") != "access":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "wrong token type")
    user = await db.get(User, int(claims["sub"]))
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user gone")
    return user
