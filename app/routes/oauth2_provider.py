"""OAuth 2.0 provider — authorize, token, and a protected resource endpoint."""

import json
import secrets
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.oauth2_provider import (
    _sha256_hex,
    authenticate_client,
    issue_tokens,
    pkce_verify,
    require_oauth2_access,
)
from app.core.passwords import hash_password, verify_password
from app.db.session import get_db
from app.models.oauth2_auth_code import OAuth2AuthCode
from app.models.oauth2_client import OAuth2Client
from app.models.oauth2_token import OAuth2Token
from app.models.user import User

router = APIRouter(prefix="/oauth2", tags=["12-oauth2-provider"])


# --- client registration --------------------------------------------------
class ClientIn(BaseModel):
    name: str
    redirect_uris: list[str]
    allowed_grant_types: list[str]  # e.g. ["authorization_code", "client_credentials"]
    allowed_scopes: list[str]
    is_confidential: bool = True


@router.post("/clients")
async def register_client(
    payload: ClientIn, db: AsyncSession = Depends(get_db)
) -> dict:
    cid = "cid_" + secrets.token_urlsafe(12)
    secret_raw = None
    secret_hash = None
    if payload.is_confidential:
        secret_raw = "csec_" + secrets.token_urlsafe(24)
        secret_hash = hash_password(secret_raw)
    db.add(
        OAuth2Client(
            client_id=cid,
            client_secret_hash=secret_hash,
            name=payload.name,
            redirect_uris=json.dumps(payload.redirect_uris),
            allowed_grant_types=",".join(payload.allowed_grant_types),
            allowed_scopes=" ".join(payload.allowed_scopes),
            is_confidential=payload.is_confidential,
        )
    )
    await db.flush()
    return {"client_id": cid, "client_secret": secret_raw}


# --- authorize endpoint (user-facing) -------------------------------------
@router.get("/authorize", response_class=HTMLResponse)
async def authorize_page(
    response_type: str,
    client_id: str,
    redirect_uri: str,
    scope: str = "",
    state: str = "",
    code_challenge: str = "",
    code_challenge_method: str = "S256",
    db: AsyncSession = Depends(get_db),
) -> str:
    if response_type != "code":
        raise HTTPException(400, "only response_type=code supported")
    client = await db.scalar(
        select(OAuth2Client).where(OAuth2Client.client_id == client_id)
    )
    if not client or redirect_uri not in json.loads(client.redirect_uris):
        raise HTTPException(400, "invalid client or redirect_uri")
    if "authorization_code" not in client.allowed_grant_types.split(","):
        raise HTTPException(400, "grant not allowed")

    # Minimal HTML login+consent — production would render a real login page.
    return f"""<!doctype html><html><body>
    <h3>Authorize {client.name}?</h3>
    <p>Requested scope: <code>{scope or '(none)'}</code></p>
    <form method=post action=/oauth2/authorize>
      <input name=username placeholder=username><br>
      <input name=password type=password placeholder=password><br>
      <input type=hidden name=client_id value="{client_id}">
      <input type=hidden name=redirect_uri value="{redirect_uri}">
      <input type=hidden name=scope value="{scope}">
      <input type=hidden name=state value="{state}">
      <input type=hidden name=code_challenge value="{code_challenge}">
      <input type=hidden name=code_challenge_method value="{code_challenge_method}">
      <button>Approve</button>
    </form></body></html>"""


@router.post("/authorize")
async def authorize_submit(
    username: str = Form(...),
    password: str = Form(...),
    client_id: str = Form(...),
    redirect_uri: str = Form(...),
    scope: str = Form(""),
    state: str = Form(""),
    code_challenge: str = Form(""),
    code_challenge_method: str = Form("S256"),
    db: AsyncSession = Depends(get_db),
) -> RedirectResponse:
    user = await db.scalar(select(User).where(User.username == username))
    if (
        not user
        or not user.hashed_password
        or not verify_password(password, user.hashed_password)
    ):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bad user creds")

    code = "ac_" + secrets.token_urlsafe(24)
    db.add(
        OAuth2AuthCode(
            code=code,
            client_id=client_id,
            user_id=user.id,
            redirect_uri=redirect_uri,
            scope=scope,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )
    )
    await db.flush()
    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(
        f"{redirect_uri}{sep}code={code}&state={state}", status_code=302
    )


# --- token endpoint (all grants) ------------------------------------------
@router.post("/token")
async def token(
    grant_type: str = Form(...),
    code: str | None = Form(None),
    redirect_uri: str | None = Form(None),
    code_verifier: str | None = Form(None),
    client_id: str = Form(...),
    client_secret: str | None = Form(None),
    refresh_token: str | None = Form(None),
    username: str | None = Form(None),
    password: str | None = Form(None),
    scope: str | None = Form(None),
    db: AsyncSession = Depends(get_db),
) -> dict:
    client = await authenticate_client(db, client_id, client_secret)
    allowed = client.allowed_grant_types.split(",")
    if grant_type not in allowed:
        raise HTTPException(400, "unsupported_grant_type")

    if grant_type == "authorization_code":
        ac = await db.scalar(select(OAuth2AuthCode).where(OAuth2AuthCode.code == code))
        if not ac or ac.used or ac.expires_at < datetime.now(UTC):
            raise HTTPException(400, "invalid code")
        if ac.client_id != client_id or ac.redirect_uri != redirect_uri:
            raise HTTPException(400, "code mismatch")
        if not pkce_verify(code_verifier or "", ac.code_challenge, ac.code_challenge_method):
            raise HTTPException(400, "pkce failure")
        ac.used = True
        return await issue_tokens(db, client_id, ac.user_id, ac.scope)

    if grant_type == "client_credentials":
        return await issue_tokens(db, client_id, None, scope or "", with_refresh=False)

    if grant_type == "password":
        # Deprecated in OAuth 2.1. Retained for legacy migrations.
        user = await db.scalar(select(User).where(User.username == username))
        if (
            not user
            or not user.hashed_password
            or not verify_password(password or "", user.hashed_password)
        ):
            raise HTTPException(400, "invalid_grant")
        return await issue_tokens(db, client_id, user.id, scope or "")

    if grant_type == "refresh_token":
        row = await db.scalar(
            select(OAuth2Token).where(
                OAuth2Token.refresh_token_hash == _sha256_hex(refresh_token or "")
            )
        )
        if not row or row.revoked:
            raise HTTPException(400, "invalid refresh")
        row.revoked = True  # rotate: the old refresh is dead the moment we mint a new one
        return await issue_tokens(db, client_id, row.user_id, row.scope)

    raise HTTPException(400, "unsupported grant")


# --- resource endpoint ----------------------------------------------------
@router.get("/me")
async def me(request: Request, db: AsyncSession = Depends(get_db)) -> dict:
    tok = await require_oauth2_access(request, db)
    if tok.user_id is not None:
        user = await db.get(User, tok.user_id)
        assert user is not None
        return {
            "via": "oauth2",
            "user_id": user.id,
            "username": user.username,
            "scope": tok.scope,
        }
    return {
        "via": "oauth2",
        "client_only": True,
        "client_id": tok.client_id,
        "scope": tok.scope,
    }
