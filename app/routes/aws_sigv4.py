import secrets

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.aws_sigv4 import require_sigv4_user
from app.auth.bearer_jwt import require_jwt_user
from app.db.session import get_db
from app.models.aws_credential import AwsCredential
from app.models.user import User

router = APIRouter(prefix="/aws-sigv4", tags=["7-aws-sigv4"])


@router.post("/enroll")
async def enroll(
    user: User = Depends(require_jwt_user), db: AsyncSession = Depends(get_db)
) -> dict:
    ak = "AKIA" + secrets.token_hex(8).upper()
    sk = secrets.token_urlsafe(30)
    db.add(AwsCredential(access_key_id=ak, secret_access_key=sk, user_id=user.id))
    await db.flush()
    return {
        "access_key_id": ak,
        "secret_access_key": sk,
        "service": "narrate",
        "region": "us-east-1",
        "how_to_sign": "use botocore SigV4Auth against service=narrate, region=us-east-1",
        "warning": "secret shown once; store it now",
    }


@router.get("/whoami")
async def whoami(user: User = Depends(require_sigv4_user)) -> dict:
    return {"id": user.id, "username": user.username, "via": "aws-sigv4"}
