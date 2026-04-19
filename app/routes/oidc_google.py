import secrets

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.bearer_jwt import mint_access_token
from app.auth.oidc_google import (
    build_authz_url,
    exchange_code,
    pkce_pair,
    verify_id_token,
)
from app.config import settings
from app.db.session import get_db
from app.models.federated_identity import FederatedIdentity
from app.models.user import User

router = APIRouter(prefix="/oidc/google", tags=["13-oidc-google"])

# NOTE: in-process dict is a lab shortcut; replace with Redis or a Postgres
# `pending_oauth_states` table for any multi-worker deployment. See docs.
_pending: dict[str, dict] = {}


@router.get("/login")
async def login() -> RedirectResponse:
    if not settings.google_client_id:
        raise HTTPException(500, "GOOGLE_CLIENT_ID not configured")
    state = secrets.token_urlsafe(16)
    nonce = secrets.token_urlsafe(16)
    verifier, challenge = pkce_pair()
    _pending[state] = {"nonce": nonce, "verifier": verifier}
    url = build_authz_url(settings.google_redirect_uri or "", state, nonce, challenge)
    return RedirectResponse(url, status_code=302)


@router.get("/callback")
async def callback(
    code: str, state: str, db: AsyncSession = Depends(get_db)
) -> dict:
    pending = _pending.pop(state, None)
    if not pending:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "unknown or reused state")

    tokens = await exchange_code(
        code, settings.google_redirect_uri or "", pending["verifier"]
    )
    claims = await verify_id_token(tokens["id_token"], pending["nonce"])

    # Link-or-create user by google `sub`.
    link = await db.scalar(
        select(FederatedIdentity).where(
            FederatedIdentity.provider == "google",
            FederatedIdentity.provider_user_id == claims["sub"],
        )
    )
    if link:
        user = await db.get(User, link.user_id)
    else:
        user = await db.scalar(select(User).where(User.email == claims["email"]))
        if not user:
            user = User(
                email=claims["email"],
                username=claims.get("name") or claims["email"].split("@")[0],
            )
            db.add(user)
            await db.flush()
        db.add(
            FederatedIdentity(
                provider="google",
                provider_user_id=claims["sub"],
                user_id=user.id,
                access_token=tokens["access_token"],
                refresh_token=tokens.get("refresh_token"),
            )
        )

    assert user is not None
    # Issue our own app JWT — the app doesn't keep reusing google's tokens.
    app_token = mint_access_token(user.id)
    return {
        "user": {"id": user.id, "email": user.email},
        "app_access_token": app_token,
        "id_claims": claims,
        "via": "oidc-google",
    }
