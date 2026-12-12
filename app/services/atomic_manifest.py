"""Durable replacement and process-wide serialization for local operator manifests."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import sys
import tempfile

from app.services.jwt_keys import checked_directory


def flush_directory(directory: Path) -> None:
    if os.name != "nt":
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


@contextmanager
def manifest_writer(path: Path):
    # Keep the lock file on disk. Kernel locks are released on exit, including crashes.
    lock = path.with_name("." + path.name + ".lock")
    checked_directory(path.parent)
    if path.is_symlink() or lock.is_symlink() or not path.parent.is_dir():
        raise ValueError("Unsafe manifest location")
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "r+b") as handle:
        if sys.platform == "win32":
            import msvcrt
            if os.fstat(fd).st_size == 0:
                handle.write(b"0")
                handle.flush()
            handle.seek(0)
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield


def store_document(path: Path, document: dict) -> None:
    fd, name = tempfile.mkstemp(prefix="." + path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as output:
            json.dump(document, output, ensure_ascii=True, sort_keys=True, indent=2)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(name, path)
        flush_directory(path.parent)
    finally:
        Path(name).unlink(missing_ok=True)
