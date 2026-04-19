from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.bearer_jwt import require_jwt_user
from app.auth.hawk import mint_hawk_creds, require_hawk_user
from app.db.session import get_db
from app.models.user import User

router = APIRouter(prefix="/hawk", tags=["6-hawk"])


@router.post("/enroll")
async def enroll(
    user: User = Depends(require_jwt_user), db: AsyncSession = Depends(get_db)
) -> dict:
    hid, key = await mint_hawk_creds(db, user.id)
    return {"hawk_id": hid, "hawk_key": key, "algorithm": "sha256"}


@router.get("/whoami")
async def whoami(user: User = Depends(require_hawk_user)) -> dict:
    return {"id": user.id, "username": user.username, "via": "hawk"}
