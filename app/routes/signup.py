from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.passwords import hash_password
from app.db.session import get_db
from app.models.user import User

router = APIRouter(prefix="/signup", tags=["0-signup"])


class SignupIn(BaseModel):
    email: EmailStr
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)


class SignupOut(BaseModel):
    id: int
    email: EmailStr
    username: str


# First-principles note: one signup shared across every auth scheme that needs
# a password. Per-scheme credentials (API keys, Hawk creds, etc.) get minted
# via separate endpoints after this user exists.
@router.post("", response_model=SignupOut, status_code=status.HTTP_201_CREATED)
async def signup(payload: SignupIn, db: AsyncSession = Depends(get_db)) -> SignupOut:
    existing = await db.scalar(select(User).where(User.email == payload.email))
    if existing:
        raise HTTPException(status.HTTP_409_CONFLICT, "email already registered")
    existing = await db.scalar(select(User).where(User.username == payload.username))
    if existing:
        raise HTTPException(status.HTTP_409_CONFLICT, "username already taken")
    user = User(
        email=payload.email,
        username=payload.username,
        hashed_password=hash_password(payload.password),
    )
    db.add(user)
    await db.flush()
    return SignupOut(id=user.id, email=user.email, username=user.username)
