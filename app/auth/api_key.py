"""API key auth — key-id + secret pair, sent as separate headers.

We use the two-part (id + secret) form because it's what real APIs use (AWS,
Stripe, etc.): the public id identifies the credential for logging and
revocation, while the secret is the only thing that must stay private. We
store ``sha256(secret)`` — the secret is high-entropy random, so sha256 is
sufficient; bcrypt would waste cycles.
"""

import hashlib
import secrets
from datetime import UTC, datetime

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.hmac_utils import safe_eq
from app.db.session import get_db
from app.models.api_key import ApiKey
from app.models.user import User


def _hash_secret(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


async def mint_api_key(
    db: AsyncSession, user_id: int, name: str, scopes: str = ""
) -> tuple[str, str]:
    key_id = "akid_" + secrets.token_urlsafe(12)
    secret = "sk_" + secrets.token_urlsafe(32)
    db.add(
        ApiKey(
            key_id=key_id,
            secret_hash=_hash_secret(secret),
            user_id=user_id,
            name=name,
            scopes=scopes,
        )
    )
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
