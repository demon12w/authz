"""OAuth 1.0a provider endpoints — three-leg flow.

1. ``POST /oauth1/register-client`` — admin registers a consumer.
2. ``POST /oauth1/request_token`` — consumer-signed; issues request token.
3. ``GET  /oauth1/authorize`` — renders a tiny HTML login/consent form. On
   submit, binds the user to the request token and redirects to the consumer's
   callback with ``oauth_verifier``.
4. ``POST /oauth1/access_token`` — consumer-signed + verifier; swaps request
   token for access token.
5. ``GET  /oauth1/whoami`` — any request signed with the access token.
"""

import secrets
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.oauth1 import require_oauth1_consumer, require_oauth1_user
from app.core.passwords import verify_password
from app.db.session import get_db
from app.models.oauth1_client import OAuth1Client
from app.models.oauth1_token import OAuth1AccessToken, OAuth1RequestToken
from app.models.user import User

router = APIRouter(prefix="/oauth1", tags=["11-oauth1"])


class ClientIn(BaseModel):
    name: str
    callback_url: str


@router.post("/register-client")
async def register_client(
    payload: ClientIn, db: AsyncSession = Depends(get_db)
) -> dict:
    client_key = "ock_" + secrets.token_urlsafe(12)
    client_secret = secrets.token_urlsafe(32)
    db.add(
        OAuth1Client(
            client_key=client_key,
            client_secret=client_secret,
            name=payload.name,
            callback_url=payload.callback_url,
        )
    )
    await db.flush()
    return {
        "client_key": client_key,
        "client_secret": client_secret,
        "warning": "secret shown once; store it now",
    }


# Returns form-urlencoded per RFC 5849 §2.1.
def _form_url_response(pairs: dict) -> HTMLResponse:
    body = urlencode(pairs)
    return HTMLResponse(content=body, media_type="application/x-www-form-urlencoded")


@router.post("/request_token")
async def request_token(
    client: OAuth1Client = Depends(require_oauth1_consumer),
    db: AsyncSession = Depends(get_db),
) -> HTMLResponse:
    tok = "rt_" + secrets.token_urlsafe(16)
    sec = secrets.token_urlsafe(32)
    db.add(
        OAuth1RequestToken(
            token=tok,
            token_secret=sec,
            client_key=client.client_key,
            expires_at=datetime.now(UTC) + timedelta(minutes=15),
        )
    )
    await db.flush()
    return _form_url_response(
        {"oauth_token": tok, "oauth_token_secret": sec, "oauth_callback_confirmed": "true"}
    )


@router.get("/authorize", response_class=HTMLResponse)
async def authorize_page(oauth_token: str, db: AsyncSession = Depends(get_db)) -> str:
    rt = await db.scalar(
        select(OAuth1RequestToken).where(OAuth1RequestToken.token == oauth_token)
    )
    if not rt or rt.used or rt.expires_at < datetime.now(UTC):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid request token")
    return f"""<!doctype html><html><body>
    <h3>OAuth 1.0a consent</h3>
    <form method=post action=/oauth1/authorize>
      <input type=hidden name=oauth_token value="{oauth_token}">
      <input name=username placeholder=username><br>
      <input name=password type=password placeholder=password><br>
      <button>Approve</button>
    </form></body></html>"""


@router.post("/authorize")
async def authorize_submit(
    oauth_token: str = Form(...),
    username: str = Form(...),
    password: str = Form(...),
    db: AsyncSession = Depends(get_db),
) -> RedirectResponse:
    rt = await db.scalar(
        select(OAuth1RequestToken).where(OAuth1RequestToken.token == oauth_token)
    )
    if not rt or rt.used or rt.expires_at < datetime.now(UTC):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid request token")
    user = await db.scalar(select(User).where(User.username == username))
    if (
        not user
        or not user.hashed_password
        or not verify_password(password, user.hashed_password)
    ):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bad user creds")

    rt.user_id = user.id
    rt.verifier = secrets.token_urlsafe(16)

    client = await db.scalar(
        select(OAuth1Client).where(OAuth1Client.client_key == rt.client_key)
    )
    assert client is not None
    sep = "&" if "?" in client.callback_url else "?"
    return RedirectResponse(
        f"{client.callback_url}{sep}oauth_token={rt.token}&oauth_verifier={rt.verifier}",
        status_code=302,
    )


@router.post("/access_token")
async def access_token(
    request: Request,
    client: OAuth1Client = Depends(require_oauth1_consumer),
    db: AsyncSession = Depends(get_db),
) -> HTMLResponse:
    # Consumer-signed + (since RFC 5849) oauth_verifier must match. The
    # consumer dependency has already verified the base signature using just
    # consumer_secret; now we additionally require the request-token secret
    # and verifier.
    from app.auth.oauth1 import _parse_auth_header, _verify_signature  # lazy import

    auth = _parse_auth_header(request.headers.get("authorization", ""))
    rt_token = auth.get("oauth_token", "")
    verifier = auth.get("oauth_verifier", "")
    if not rt_token or not verifier:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "oauth_token and oauth_verifier required")

    rt = await db.scalar(
        select(OAuth1RequestToken).where(OAuth1RequestToken.token == rt_token)
    )
    if (
        not rt
        or rt.used
        or rt.verifier != verifier
        or rt.expires_at < datetime.now(UTC)
        or rt.user_id is None
    ):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid request token/verifier")

    # Re-verify with the request-token secret now that we know it.
    await _verify_signature(
        request, db, consumer_secret=client.client_secret, token_secret=rt.token_secret
    )

    at = "at_" + secrets.token_urlsafe(16)
    secret = secrets.token_urlsafe(32)
    db.add(
        OAuth1AccessToken(
            token=at,
            token_secret=secret,
            client_key=client.client_key,
            user_id=rt.user_id,
        )
    )
    rt.used = True
    await db.flush()
    return _form_url_response({"oauth_token": at, "oauth_token_secret": secret})


@router.get("/whoami")
async def whoami(user: User = Depends(require_oauth1_user)) -> dict:
    return {"id": user.id, "username": user.username, "via": "oauth1"}
