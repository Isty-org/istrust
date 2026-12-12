"""Verify the bundled artifact or rebuild it from the pinned upstream file, offline."""

import argparse
import gzip
import hashlib
import io
import os
from pathlib import Path
import tempfile

from app.services import password_blocklist as blocklist


def install(source: Path, target: Path) -> None:
    with source.open("rb") as stream:
        upstream = stream.read(blocklist.SOURCE_SIZE + 1)
    if len(upstream) != blocklist.SOURCE_SIZE or hashlib.sha256(upstream).hexdigest() != blocklist.SOURCE_SHA256:
        raise ValueError("Upstream file differs from the reviewed release.")
    with gzip.GzipFile(fileobj=io.BytesIO(upstream)) as compressed:
        plain = compressed.read(4 * 1024 * 1024 + 1)
    if len(plain) > 4 * 1024 * 1024:
        raise ValueError("Upstream data exceeds its size limit.")
    encoded = b"".join(sorted({blocklist.lookup_key(line) for line in plain.decode("utf-8").splitlines() if line}))
    blocklist.check_artifact(encoded)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as out:
            tmp = Path(out.name)
            out.write(encoded)
            out.flush()
            os.fsync(out.fileno())
        tmp.chmod(0o644)
        os.replace(tmp, target)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="Read the reviewed upstream gzip from a local path.")
    args = parser.parse_args()
    try:
        if args.source is not None:
            install(args.source, blocklist.ARTIFACT)
        blocklist.entries()
    except (OSError, ValueError, blocklist.BlocklistUnavailable) as exc:
        parser.exit(1, f"Blocklist verification failed ({type(exc).__name__}).\n")
    print(f"{blocklist.VERSION}: {blocklist.ENTRY_COUNT} entries, SHA-256 verified.")


if __name__ == "__main__":
    main()
