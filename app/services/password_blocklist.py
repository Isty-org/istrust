"""Offline, release-pinned membership data for password establishment and change."""

from functools import lru_cache
import hashlib
from pathlib import Path
import unicodedata

VERSION = "django-6.0-v1"
SOURCE_COMMIT = "36b5f39d9372147f0e758f590e35ee2b2bc317dd"
SOURCE_SHA256 = "3c1baed62596de36860824eb3f436d5932d37ca8b06e59df78f5a44ec175afe4"
SOURCE_SIZE = 80_228
ENTRY_COUNT = 19_640
DIGEST_SIZE = 32
ARTIFACT_SHA256 = "6881187668ff9c19f9b87b394c5d1703bea75966fae6669c1972717129d0818f"
ARTIFACT = Path(__file__).resolve().parents[1] / "data" / (VERSION + ".sha256bin")


class BlocklistUnavailable(RuntimeError):
    """No trusted membership data is available to the verifier."""


def lookup_key(value: str) -> bytes:
    folded = unicodedata.normalize("NFC", value).casefold()
    return hashlib.sha256(folded.encode("utf-8")).digest()


def check_artifact(data: bytes) -> None:
    if len(data) != ENTRY_COUNT * DIGEST_SIZE or hashlib.sha256(data).hexdigest() != ARTIFACT_SHA256:
        raise BlocklistUnavailable("Invalid password blocklist")


@lru_cache(maxsize=1)
def entries() -> frozenset[bytes]:
    try:
        with ARTIFACT.open("rb") as source:
            data = source.read(ENTRY_COUNT * DIGEST_SIZE + 1)
    except OSError as exc:
        raise BlocklistUnavailable("Password blocklist unavailable") from exc
    check_artifact(data)
    return frozenset(data[offset:offset + DIGEST_SIZE] for offset in range(0, len(data), DIGEST_SIZE))
