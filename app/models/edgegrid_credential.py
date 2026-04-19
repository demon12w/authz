from sqlalchemy import ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class EdgeGridCredential(Base):
    __tablename__ = "edgegrid_credentials"

    id: Mapped[int] = mapped_column(primary_key=True)
    client_token: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    access_token: Mapped[str] = mapped_column(String(128))
    client_secret: Mapped[str] = mapped_column(String(128))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
