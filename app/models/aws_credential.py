from sqlalchemy import ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class AwsCredential(Base):
    __tablename__ = "aws_credentials"

    id: Mapped[int] = mapped_column(primary_key=True)
    access_key_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)  # AKIA...
    # SigV4 requires the server to recompute HMAC from the raw secret, so it
    # must be stored retrievable. Same limitation as every shared-secret scheme.
    secret_access_key: Mapped[str] = mapped_column(String(128))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
