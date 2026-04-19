from sqlalchemy import String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class AsapKey(Base):
    __tablename__ = "asap_keys"

    id: Mapped[int] = mapped_column(primary_key=True)
    # "<issuer>/<key-name>" — matches the ASAP `kid` header convention.
    kid: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    issuer: Mapped[str] = mapped_column(String(128))
    public_key_pem: Mapped[str] = mapped_column(Text)
    # Private key is kept only for lab convenience so clients can sign in-process.
    # In reality, only the issuing service holds its own private key.
    private_key_pem: Mapped[str] = mapped_column(Text)
