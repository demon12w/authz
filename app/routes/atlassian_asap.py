from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.atlassian_asap import require_asap, sign_asap
from app.db.session import get_db
from app.models.asap_key import AsapKey

router = APIRouter(prefix="/asap", tags=["9-atlassian-asap"])


class IssuerIn(BaseModel):
    issuer: str  # e.g. "narrate-worker"
    key_name: str = "key1"


class MintIn(IssuerIn):
    audience: str = "narrate-lab"


@router.post("/register-issuer")
async def register_issuer(
    payload: IssuerIn, db: AsyncSession = Depends(get_db)
) -> dict:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    pub_pem = (
        priv.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    kid = f"{payload.issuer}/{payload.key_name}"
    db.add(
        AsapKey(
            kid=kid,
            issuer=payload.issuer,
            public_key_pem=pub_pem,
            private_key_pem=priv_pem,
        )
    )
    await db.flush()
    return {
        "kid": kid,
        "public_key": pub_pem,
        "private_key": priv_pem,
        "warning": "lab only — real issuers keep their private key",
    }


@router.post("/mint-token")
async def mint_token(
    payload: MintIn, db: AsyncSession = Depends(get_db)
) -> dict:
    kid = f"{payload.issuer}/{payload.key_name}"
    row = await db.scalar(select(AsapKey).where(AsapKey.kid == kid))
    if not row:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "register issuer first")
    return {
        "token": sign_asap(payload.issuer, kid, row.private_key_pem, payload.audience)
    }


@router.get("/whoami")
async def whoami(iss: str = Depends(require_asap)) -> dict:
    return {"issuer": iss, "via": "asap"}


# Fake JWKS-like endpoint so a real peer could fetch keys.
@router.get("/.well-known/asap/{issuer}/{key_name}.pem")
async def fetch_public_key(
    issuer: str, key_name: str, db: AsyncSession = Depends(get_db)
) -> dict:
    kid = f"{issuer}/{key_name}"
    row = await db.scalar(select(AsapKey).where(AsapKey.kid == kid))
    if not row:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such key")
    return {"kid": kid, "public_key_pem": row.public_key_pem}
