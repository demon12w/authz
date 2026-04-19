from sqlalchemy import ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class HawkCredential(Base):
    __tablename__ = "hawk_credentials"

    id: Mapped[int] = mapped_column(primary_key=True)
    hawk_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    # Shared HMAC key. Stored plaintext because it's a symmetric secret the
    # server MUST have in order to recompute the MAC. This is an inherent
    # tradeoff of every HMAC-based scheme (Hawk, SigV4, EdgeGrid).
    hawk_key: Mapped[str] = mapped_column(String(128))
    algorithm: Mapped[str] = mapped_column(String(16), default="sha256")
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
