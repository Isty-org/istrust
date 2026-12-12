


from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    pass


def _connect_args(database_url: str) -> dict[str, object]:
    if database_url.startswith("sqlite"):
        return {"check_same_thread": False}
    # Existing model timestamps are naive UTC. PostgreSQL must interpret them
    # consistently, independently of the host or provider reset timezone.
    if database_url.startswith(("postgresql://", "postgresql+psycopg://")):
        return {"options": "-c timezone=UTC"}
    return {}


settings = get_settings()
if settings.database_url.startswith("sqlite"):
    db_path = settings.database_url.replace("sqlite:///", "")
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)

engine = create_engine(
    settings.database_url,
    connect_args=_connect_args(settings.database_url),
    pool_pre_ping=True,
    future=True,
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    path = Path("alembic.ini")
    if not path.is_file():
        raise RuntimeError("Missing installed migration graph (alembic.ini).")
    command.upgrade(Config(str(path)), "head")
