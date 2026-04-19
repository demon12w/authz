from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.used_nonce import UsedNonce


# First-principles note: a "nonce" is a value that must not repeat within a
# window. Several schemes (Digest, Hawk, OAuth 1.0; SigV4 uses a timestamp
# instead) require replay protection. We store (context, nonce) and reject on
# second sight within TTL.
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
    db.add(
        UsedNonce(
            context=context,
            nonce=nonce,
            expires_at=now + timedelta(seconds=ttl_seconds),
        )
    )
    await db.flush()
    return True
