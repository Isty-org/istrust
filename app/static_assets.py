"""The resources served by the runtime, independent of Python installation location."""

from pathlib import Path

STATIC_ROOT = Path("app/static").resolve()
