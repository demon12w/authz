from datetime import datetime

from sqlalchemy import DateTime, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    # Used by basic/digest/oauth2-password login. Nullable because social-only
    # users (Google/GitHub) may not have a local password.
    hashed_password: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Digest-Auth HA1 = md5(username:realm:password). Populated only if the user
    # opts into digest via /digest/enroll. Nullable because this is a separate
    # credential material from the bcrypt password.
    digest_ha1: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
