import jwt
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.bearer_jwt import mint_access_token, mint_refresh_token, require_jwt_user
from app.core.jwt_utils import decode_hs256
from app.core.passwords import verify_password
from app.db.session import get_db
from app.models.user import User

router = APIRouter(prefix="/bearer-jwt", tags=["4-bearer-jwt"])


class LoginIn(BaseModel):
    username: str
    password: str


class RefreshIn(BaseModel):
    refresh_token: str


@router.post("/login")
async def login(payload: LoginIn, db: AsyncSession = Depends(get_db)) -> dict:
    user = await db.scalar(select(User).where(User.username == payload.username))
    if (
        not user
        or not user.hashed_password
        or not verify_password(payload.password, user.hashed_password)
    ):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
    return {
        "access_token": mint_access_token(user.id),
        "refresh_token": mint_refresh_token(user.id),
        "token_type": "bearer",
    }


@router.post("/refresh")
async def refresh(payload: RefreshIn) -> dict:
    try:
        claims = decode_hs256(payload.refresh_token)
    except jwt.InvalidTokenError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid refresh")
    if claims.get("typ") != "refresh":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "wrong token type")
    return {
        "access_token": mint_access_token(int(claims["sub"])),
        "token_type": "bearer",
    }


@router.get("/whoami")
async def whoami(user: User = Depends(require_jwt_user)) -> dict:
    return {"id": user.id, "username": user.username, "via": "bearer-jwt"}
