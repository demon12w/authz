from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.api_key import mint_api_key, require_api_key_user
from app.auth.bearer_jwt import require_jwt_user  # reuse existing auth for minting
from app.db.session import get_db
from app.models.user import User

router = APIRouter(prefix="/api-key", tags=["5-api-key"])


class MintIn(BaseModel):
    name: str
    scopes: str = ""


@router.post("/mint")
async def mint(
    payload: MintIn,
    user: User = Depends(require_jwt_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    # Users log in via JWT to mint their API keys — a common real-world
    # pattern: strong interactive auth to manage long-lived service creds.
    key_id, secret = await mint_api_key(db, user.id, payload.name, payload.scopes)
    return {
        "key_id": key_id,
        "secret": secret,
        "warning": "secret shown once; store it now",
    }


@router.get("/whoami")
async def whoami(user: User = Depends(require_api_key_user)) -> dict:
    return {"id": user.id, "username": user.username, "via": "api-key"}
