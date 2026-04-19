import hashlib

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.digest import REALM, require_digest_user
from app.db.session import get_db
from app.models.user import User

router = APIRouter(prefix="/digest", tags=["2-digest"])


class DigestSignupIn(BaseModel):
    username: str
    password: str


# First-principles note: this endpoint EXISTS to teach NARRATE why digest
# sucks — we have to store md5(u:realm:p), which is plaintext-equivalent and
# pins us to an unsalted MD5 of the password.
@router.post("/enroll")
async def enroll_digest(
    payload: DigestSignupIn, db: AsyncSession = Depends(get_db)
) -> dict:
    user = await db.scalar(select(User).where(User.username == payload.username))
    if not user:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "signup first via /signup")
    ha1 = hashlib.md5(
        f"{payload.username}:{REALM}:{payload.password}".encode("utf-8"),
        usedforsecurity=False,
    ).hexdigest()
    user.digest_ha1 = ha1
    return {
        "enrolled": True,
        "note": "digest requires reversible-ish password storage; this is why it lost",
    }


@router.get("/whoami")
async def whoami(user: User = Depends(require_digest_user)) -> dict:
    return {"id": user.id, "username": user.username, "via": "digest"}
