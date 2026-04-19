"""OAuth 2.0 provider primitives — RFC 6749 + RFC 7636 (PKCE).

We implement the grants that matter:

* ``authorization_code`` with mandatory PKCE (S256 or plain).
* ``client_credentials`` for service-to-service.
* ``password`` grant, flagged as deprecated (OAuth 2.1 drops it).
* ``refresh_token`` with rotation (old refresh is revoked as we issue a new one).

Tokens are opaque random strings; only ``sha256(token)`` is stored. Refresh
rotation is defence against token theft: if an attacker replays a stolen
refresh, the legitimate client's next refresh will fail, alerting them.
"""

import base64
import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.hmac_utils import safe_eq
from app.core.passwords import verify_password
from app.models.oauth2_client import OAuth2Client
from app.models.oauth2_token import OAuth2Token


def _sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def pkce_verify(verifier: str, challenge: str, method: str) -> bool:
    """Verify a PKCE verifier against the stored challenge.

    ``S256`` is the only method clients should use in 2026. ``plain`` exists
    in the spec for legacy reasons and is accepted here to match RFC 7636.
    """
    if method == "plain":
        return safe_eq(verifier, challenge)
    if method == "S256":
        computed = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        return safe_eq(computed, challenge)
    return False


async def authenticate_client(
    db: AsyncSession, client_id: str, client_secret: str | None
) -> OAuth2Client:
    client = await db.scalar(
        select(OAuth2Client).where(OAuth2Client.client_id == client_id)
    )
    if not client:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid client")
    if client.is_confidential:
        if (
            not client_secret
            or not client.client_secret_hash
            or not verify_password(client_secret, client.client_secret_hash)
        ):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid client secret")
    return client


async def issue_tokens(
    db: AsyncSession,
    client_id: str,
    user_id: int | None,
    scope: str,
    with_refresh: bool = True,
) -> dict:
    access = "at_" + secrets.token_urlsafe(32)
    refresh = "rt_" + secrets.token_urlsafe(32) if with_refresh else None
    db.add(
        OAuth2Token(
            access_token_hash=_sha256_hex(access),
            refresh_token_hash=_sha256_hex(refresh) if refresh else None,
            client_id=client_id,
            user_id=user_id,
            scope=scope,
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
    )
    await db.flush()
    out: dict = {
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": 3600,
        "scope": scope,
    }
    if refresh:
        out["refresh_token"] = refresh
    return out


async def require_oauth2_access(
    request: Request, db: AsyncSession
) -> OAuth2Token:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bearer required")
    raw = auth.split(" ", 1)[1].strip()
    row = await db.scalar(
        select(OAuth2Token).where(OAuth2Token.access_token_hash == _sha256_hex(raw))
    )
    if not row or row.revoked or row.expires_at < datetime.now(UTC):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")
    return row
