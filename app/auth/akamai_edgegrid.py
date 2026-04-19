"""Akamai EdgeGrid (EG1-HMAC-SHA256) verifier.

Three credentials per client: ``client_token`` identifies the developer,
``access_token`` identifies the customer's resource set, ``client_secret`` is
the HMAC key. Timestamp-based replay window (typically 30 seconds).

Canonical layout (tab-separated, with the signature stripped off the auth data
for the computation):

::

    method \\t scheme \\t host \\t path?query \\t canonical_headers \\t content_hash \\t auth_data_without_signature

    signing_key = base64(HMAC-SHA256(client_secret, timestamp))
    signature   = base64(HMAC-SHA256(signing_key, StringToSign))

Spec: https://techdocs.akamai.com/developer/docs/set-up-authentication-credentials
"""

import base64
import hashlib
import hmac
from datetime import UTC, datetime

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.hmac_utils import safe_eq
from app.db.session import get_db
from app.models.edgegrid_credential import EdgeGridCredential
from app.models.user import User

ALGO = "EG1-HMAC-SHA256"
MAX_BODY = 131072  # per spec, only the first 128 KiB is hashed


def _b64_hmac(key: bytes, msg: bytes) -> bytes:
    return base64.b64encode(hmac.new(key, msg, hashlib.sha256).digest())


def _content_hash(body: bytes) -> str:
    if not body:
        return ""
    return base64.b64encode(hashlib.sha256(body[:MAX_BODY]).digest()).decode()


async def require_edgegrid_user(
    request: Request, db: AsyncSession = Depends(get_db)
) -> User:
    auth = request.headers.get("authorization", "")
    if not auth.startswith(ALGO + " "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "edgegrid required")

    body_part = auth[len(ALGO) + 1 :]
    fields = {
        p.split("=", 1)[0].strip(): p.split("=", 1)[1]
        for p in body_part.split(";")
        if "=" in p
    }
    try:
        client_token = fields["client_token"]
        access_token = fields["access_token"]
        timestamp = fields["timestamp"]
        nonce = fields["nonce"]
        provided_sig = fields["signature"]
    except KeyError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "malformed edgegrid")

    try:
        sig_ts = datetime.strptime(timestamp, "%Y%m%dT%H:%M:%S+0000").replace(
            tzinfo=UTC
        )
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "bad timestamp")
    if abs((datetime.now(UTC) - sig_ts).total_seconds()) > 30:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "timestamp skew")

    row = await db.scalar(
        select(EdgeGridCredential).where(
            EdgeGridCredential.client_token == client_token,
            EdgeGridCredential.access_token == access_token,
        )
    )
    if not row:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unknown client")

    body = await request.body()
    # Auth data WITHOUT the signature field, ending with "signature=".
    auth_data = (
        f"{ALGO} client_token={client_token};access_token={access_token};"
        f"timestamp={timestamp};nonce={nonce};signature="
    )

    scheme = request.url.scheme
    host = request.url.hostname or ""
    path_and_query = request.url.path + (
        ("?" + request.url.query) if request.url.query else ""
    )

    sts = "\t".join(
        [
            request.method.upper(),
            scheme,
            host,
            path_and_query,
            "",  # canonical headers (we do not sign any in this simplified impl)
            _content_hash(body),
            auth_data,
        ]
    )

    signing_key = _b64_hmac(row.client_secret.encode("utf-8"), timestamp.encode("utf-8"))
    expected = _b64_hmac(signing_key, sts.encode("utf-8")).decode()

    if not safe_eq(expected, provided_sig):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bad signature")

    user = await db.get(User, row.user_id)
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user gone")
    return user
