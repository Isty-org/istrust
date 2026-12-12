
"""Side-effect-free identity and UTC defaults shared by mapped models."""

from datetime import datetime
from uuid import uuid4


def uuid4str() -> str:
    return str(uuid4())


def utcnow() -> datetime:
    """Naive UTC preserves the existing SQLite/PostgreSQL model contract."""
    return datetime.utcnow()
