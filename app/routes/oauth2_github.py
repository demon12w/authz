import secrets

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.bearer_jwt import mint_access_token
from app.auth.oauth2_github import build_authz_url, exchange_code, fetch_profile
from app.config import settings
from app.db.session import get_db
from app.models.federated_identity import FederatedIdentity
from app.models.user import User

router = APIRouter(prefix="/oauth/github", tags=["14-oauth-github"])

_pending: dict[str, dict] = {}


@router.get("/login")
async def login() -> RedirectResponse:
    if not settings.github_client_id:
        raise HTTPException(500, "GITHUB_CLIENT_ID not configured")
    state = secrets.token_urlsafe(16)
    _pending[state] = {}
    return RedirectResponse(
        build_authz_url(settings.github_redirect_uri or "", state)
    )


@router.get("/callback")
async def callback(
    code: str, state: str, db: AsyncSession = Depends(get_db)
) -> dict:
    if state not in _pending:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "bad state")
    _pending.pop(state)

    tokens = await exchange_code(code, settings.github_redirect_uri or "")
    profile = await fetch_profile(tokens["access_token"])
    gh_id = str(profile["id"])

    link = await db.scalar(
        select(FederatedIdentity).where(
            FederatedIdentity.provider == "github",
            FederatedIdentity.provider_user_id == gh_id,
        )
    )
    if link:
        user = await db.get(User, link.user_id)
    else:
        user = None
        if profile.get("email"):
            user = await db.scalar(
                select(User).where(User.email == profile["email"])
            )
        if not user:
            user = User(
                email=profile.get("email")
                or f"{profile['login']}@users.noreply.github.com",
                username=profile["login"],
            )
            db.add(user)
            await db.flush()
        db.add(
            FederatedIdentity(
                provider="github",
                provider_user_id=gh_id,
                user_id=user.id,
                access_token=tokens["access_token"],
                refresh_token=None,
            )
        )

    assert user is not None
    return {
        "user": {"id": user.id, "email": user.email, "username": user.username},
        "app_access_token": mint_access_token(user.id),
        "github_profile": {k: profile.get(k) for k in ("login", "id", "name", "email")},
        "via": "oauth-github",
    }
