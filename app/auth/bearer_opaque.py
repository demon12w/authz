"""Opaque bearer tokens — RFC 6750.

The token on the wire is an opaque, high-entropy random string. We only ever
store ``sha256(token)`` in the DB, so a DB leak doesn't let an attacker forge
sessions. Lookup is O(1) by token hash.

Tradeoff vs JWT: slower (one DB hit per request) but trivially revocable —
delete the row or flip ``revoked``.
"""

import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models.opaque_token import OpaqueToken
from app.models.user import User


def _hash_token(raw: str) -> str:
    # sha256 is fine for a high-entropy random string; bcrypt would waste CPU
    # here because there's no dictionary-attack surface on a 256-bit random.
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


async def mint_opaque_token(
    db: AsyncSession, user_id: int, ttl_seconds: int = 3600
) -> str:
    raw = secrets.token_urlsafe(32)  # ~256 bits of entropy
    db.add(
        OpaqueToken(
            token_hash=_hash_token(raw),
            user_id=user_id,
            expires_at=datetime.now(UTC) + timedelta(seconds=ttl_seconds),
        )
    )
    await db.flush()
    return raw


async def require_opaque_user(
    request: Request, db: AsyncSession = Depends(get_db)
) -> User:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "bearer required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    raw = header.split(" ", 1)[1].strip()
    row = await db.scalar(
        select(OpaqueToken).where(OpaqueToken.token_hash == _hash_token(raw))
    )
    if not row or row.revoked or row.expires_at < datetime.now(UTC):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")
    user = await db.get(User, row.user_id)
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user gone")
    return user
