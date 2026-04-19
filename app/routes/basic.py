from fastapi import APIRouter, Depends

from app.auth.basic import require_basic_user
from app.models.user import User

router = APIRouter(prefix="/basic", tags=["1-basic"])


@router.get("/whoami")
async def whoami(user: User = Depends(require_basic_user)) -> dict:
    return {"id": user.id, "username": user.username, "via": "basic"}
