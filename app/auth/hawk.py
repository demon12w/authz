"""Hawk — HMAC-over-canonical-request scheme.

Hawk = the signing bits of OAuth 1.0 without the three-legged delegation
ceremony. Shared ``(id, key, algorithm)``. The sender builds a canonical
string:

::

    hawk.1.header\\n
    ts\\n
    nonce\\n
    METHOD\\n
    uri\\n
    host\\n
    port\\n
    payload_hash\\n
    ext\\n

then sends ``base64(HMAC-SHA256(key, normalized))`` in an
``Authorization: Hawk ...`` header. Replay prevention by ``ts`` + ``nonce``.

We use ``mohawk`` for the math. Hand-rolling teaches nothing not already in the
library's docs, and mohawk is the canonical implementation (ex-Hapi project).
"""

import secrets

from fastapi import Depends, HTTPException, Request, status
from mohawk import Receiver
from mohawk.exc import HawkFail
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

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


def _parse_hawk_fields(header: str) -> dict[str, str]:
    # Header body: Hawk id="...", ts="...", nonce="...", mac="...", hash="...", ext="..."
    body = header[5:]
    out: dict[str, str] = {}
    for part in body.split(","):
        if "=" not in part:
            continue
        k, v = part.strip().split("=", 1)
        out[k.strip()] = v.strip().strip('"')
    return out


async def require_hawk_user(
    request: Request, db: AsyncSession = Depends(get_db)
) -> User:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("hawk "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "hawk required")

    fields = _parse_hawk_fields(header)
    hawk_id = fields.get("id", "")
    if not hawk_id:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing hawk id")

    row = await db.scalar(
        select(HawkCredential).where(HawkCredential.hawk_id == hawk_id)
    )
    if not row:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unknown hawk id")

    body = await request.body()
    content_type = request.headers.get("content-type", "")

    # Pre-check nonce BEFORE handing to Receiver. mohawk's seen_nonce callback
    # is synchronous; our nonce store is async. Checking here keeps both paths
    # clean and gives replay-detection its own HTTP response.
    fresh = await check_and_store_nonce(
        db, "hawk", f"{hawk_id}:{fields.get('nonce', '')}:{fields.get('ts', '')}"
    )
    if not fresh:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "replay detected")

    def credentials_lookup(_id: str) -> dict:
        return {"id": row.hawk_id, "key": row.hawk_key, "algorithm": row.algorithm}

    try:
        Receiver(
            credentials_map=credentials_lookup,
            request_header=header,
            url=str(request.url),
            method=request.method,
            content=body,
            content_type=content_type,
            # Nonce already checked above; mohawk mustn't double-store.
            seen_nonce=lambda sender_id, nonce, ts: False,
        )
    except HawkFail as e:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, f"hawk fail: {e}")

    user = await db.get(User, row.user_id)
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user gone")
    return user
