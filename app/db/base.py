from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """SQLAlchemy 2.0 declarative base. All models inherit from this so
    Alembic's autogenerate sees them in one metadata registry."""
    pass
