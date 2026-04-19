from sqlalchemy import Boolean, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class OAuth2Client(Base):
    __tablename__ = "oauth2_clients"

    id: Mapped[int] = mapped_column(primary_key=True)
    client_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    # None for public clients (mobile/SPA) that can't keep a secret.
    client_secret_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    name: Mapped[str] = mapped_column(String(128))
    redirect_uris: Mapped[str] = mapped_column(Text)        # JSON list
    allowed_grant_types: Mapped[str] = mapped_column(Text)  # comma list
    allowed_scopes: Mapped[str] = mapped_column(Text)       # space list
    is_confidential: Mapped[bool] = mapped_column(Boolean, default=True)
