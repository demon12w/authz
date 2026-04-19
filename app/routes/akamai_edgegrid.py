import secrets

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.akamai_edgegrid import require_edgegrid_user
from app.auth.bearer_jwt import require_jwt_user
from app.db.session import get_db
from app.models.edgegrid_credential import EdgeGridCredential
from app.models.user import User

router = APIRouter(prefix="/edgegrid", tags=["8-akamai-edgegrid"])


@router.post("/enroll")
async def enroll(
    user: User = Depends(require_jwt_user), db: AsyncSession = Depends(get_db)
) -> dict:
    ct = secrets.token_urlsafe(24)
    at = secrets.token_urlsafe(24)
    cs = secrets.token_urlsafe(32)
    db.add(
        EdgeGridCredential(
            client_token=ct, access_token=at, client_secret=cs, user_id=user.id
        )
    )
    await db.flush()
    return {
        "client_token": ct,
        "access_token": at,
        "client_secret": cs,
        "warning": "secrets shown once; store them now",
    }


@router.get("/whoami")
async def whoami(user: User = Depends(require_edgegrid_user)) -> dict:
    return {"id": user.id, "username": user.username, "via": "edgegrid"}
