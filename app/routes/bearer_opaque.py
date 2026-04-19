from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.bearer_opaque import mint_opaque_token, require_opaque_user
from app.core.passwords import verify_password
from app.db.session import get_db
from app.models.opaque_token import OpaqueToken
from app.models.user import User

router = APIRouter(prefix="/bearer-opaque", tags=["3-bearer-opaque"])


class LoginIn(BaseModel):
    username: str
    password: str


@router.post("/login")
async def login(payload: LoginIn, db: AsyncSession = Depends(get_db)) -> dict:
    user = await db.scalar(select(User).where(User.username == payload.username))
    if (
        not user
        or not user.hashed_password
        or not verify_password(payload.password, user.hashed_password)
    ):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
    token = await mint_opaque_token(db, user.id)
    return {"access_token": token, "token_type": "bearer", "expires_in": 3600}


@router.get("/whoami")
async def whoami(user: User = Depends(require_opaque_user)) -> dict:
    return {"id": user.id, "username": user.username, "via": "bearer-opaque"}


@router.post("/logout")
async def logout(
    user: User = Depends(require_opaque_user), db: AsyncSession = Depends(get_db)
) -> dict:
    # Revoke ALL tokens for this user for simplicity; real systems revoke the
    # specific row by its id or jti.
    await db.execute(
        update(OpaqueToken)
        .where(OpaqueToken.user_id == user.id)
        .values(revoked=True)
    )
    return {"revoked": True}
