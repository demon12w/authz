"""HTTP Basic Auth verifier — RFC 7617.

Client base64-encodes ``username:password`` and sends it on every request:
``Authorization: Basic dXNlcjpwYXNz``. The server decodes, looks up the user,
and bcrypt-compares. A ``401`` response MUST include ``WWW-Authenticate: Basic``
so browsers know to pop up a credentials prompt.

Trap: base64 is encoding, not encryption. On plain HTTP the credentials are
effectively plaintext on the wire. Only safe over TLS.
"""

import base64
import binascii

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.passwords import verify_password
from app.db.session import get_db
from app.models.user import User

UNAUTHORIZED_HEADERS = {"WWW-Authenticate": 'Basic realm="narrate-auth-lab"'}


async def require_basic_user(
    request: Request, db: AsyncSession = Depends(get_db)
) -> User:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("basic "):
        # 401 with challenge triggers the browser's credentials prompt.
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "basic auth required",
            headers=UNAUTHORIZED_HEADERS,
        )

    encoded = header.split(" ", 1)[1].strip()
    try:
        decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "malformed basic auth")

    if ":" not in decoded:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "malformed basic auth")
    username, password = decoded.split(":", 1)

    user = await db.scalar(select(User).where(User.username == username))
    # Same error whether user is missing or password is wrong — avoids account
    # enumeration via timing or response body.
    if (
        not user
        or not user.hashed_password
        or not verify_password(password, user.hashed_password)
    ):
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "invalid credentials",
            headers=UNAUTHORIZED_HEADERS,
        )
    return user
