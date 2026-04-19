from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class OAuth1RequestToken(Base):
    __tablename__ = "oauth1_request_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    token: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    token_secret: Mapped[str] = mapped_column(String(128))
    client_key: Mapped[str] = mapped_column(ForeignKey("oauth1_clients.client_key"))
    # Populated when the user approves the authorize step.
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    verifier: Mapped[str | None] = mapped_column(String(64), nullable=True)
    used: Mapped[bool] = mapped_column(Boolean, default=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class OAuth1AccessToken(Base):
    __tablename__ = "oauth1_access_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    token: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    token_secret: Mapped[str] = mapped_column(String(128))
    client_key: Mapped[str] = mapped_column(ForeignKey("oauth1_clients.client_key"))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
