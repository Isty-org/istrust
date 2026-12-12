from __future__ import annotations



import os
from pathlib import Path

from fastapi import HTTPException, status

from app.security import decrypt_secret


def resolve_secret(*, secret_ref: str | None = None, secret_ciphertext: str | None = None, purpose: str = "generic") -> str | None:
    ref = (secret_ref or "").strip()
    if ref:
        return _resolve_secret_ref(ref)
    if secret_ciphertext:
        return decrypt_secret(secret_ciphertext, purpose=purpose)
    return None


def _resolve_secret_ref(ref: str) -> str:
    if ref.startswith("env:"):
        name = ref.removeprefix("env:").strip()
        if not name:
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="secret_ref env: без имени переменной")
        value = os.getenv(name)
        if value is None:
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Секрет {name} не найден в окружении")
        return value
    if ref.startswith("file:"):
        path = ref.removeprefix("file:").strip()
        if not path:
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="secret_ref file: без пути")
        try:
            return Path(path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Секретный файл недоступен: {path}") from exc
    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="Поддерживаются только secret_ref вида env:NAME или file:/path/to/secret",
    )
