from datetime import datetime

from sqlalchemy import DateTime, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class UsedNonce(Base):
    __tablename__ = "used_nonces"
    __table_args__ = (
        UniqueConstraint("context", "nonce", name="uq_nonce_per_context"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    # "digest" | "hawk" | "oauth1" | "asap" — scoped so the same nonce can
    # legitimately appear under different schemes.
    context: Mapped[str] = mapped_column(String(32), index=True)
    nonce: Mapped[str] = mapped_column(String(256), index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
