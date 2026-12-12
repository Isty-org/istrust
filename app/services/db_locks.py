
"""Small transaction lock primitives; callers own business rules and commit."""
import sqlite3

from sqlalchemy import text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session


def advisory_transaction_lock(db: Session, key: int, *, shared: bool = False) -> None:
    if db.get_bind().dialect.name == "postgresql":
        with db.no_autoflush:
            statement = "SELECT pg_advisory_xact_lock_shared(:key)" if shared else "SELECT pg_advisory_xact_lock(:key)"
            db.execute(text(statement), {"key": key})


def sqlite_write_lock(db: Session) -> bool:
    if db.get_bind().dialect.name != "sqlite":
        return True
    try:
        with db.no_autoflush:
            db.execute(text("UPDATE users SET id=id WHERE 0"))
    except OperationalError as exc:
        code = getattr(exc.orig, "sqlite_errorcode", 0)
        if code & 0xFF in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            db.rollback()
            return False
        raise
    return True
