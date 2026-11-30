"""Schema/role bootstrap helpers (tests and local development; production uses Alembic)."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.db import Base
from app.models import Role
from config import ORGANIZATIONAL_ROLES


def create_schema(engine) -> None:
    import app.models  # noqa: F401
    Base.metadata.create_all(engine)


def seed_roles(session: Session) -> None:
    have = {r.name for r in session.query(Role).all()}
    for name in ORGANIZATIONAL_ROLES:
        if name not in have:
            session.add(Role(name=name, description=name.title()))
    session.commit()
