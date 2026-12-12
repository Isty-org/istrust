from __future__ import annotations



import ipaddress
import json
import math
import re
from collections.abc import Mapping
from datetime import date, datetime
from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import AuditEvent


settings = get_settings()

# Ограничения применяются до записи события и повторно перед выдачей наружу.
# Они не являются заменой политике хранения: внешний immutable storage и срок
# хранения остаются эксплуатационными решениями оператора.
MAX_METADATA_DEPTH = 5
MAX_METADATA_ITEMS = 64
MAX_METADATA_STRING_LENGTH = 512
MAX_METADATA_KEY_LENGTH = 128
MAX_METADATA_BYTES = 8 * 1024
MAX_REQUEST_ID_LENGTH = 128
REDACTED = "[REDACTED]"
TRUNCATED = "[TRUNCATED]"

_REQUEST_ID_HEADER = "x-request-id"
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_JWT_RE = re.compile(r"^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$")
_SECRET_PREFIX_RE = re.compile(
    r"^(?:bearer\s+|basic\s+|sk[-_]|rk[-_]|gh[pousr]_|xox[baprs]-|akia|vault://)",
    re.IGNORECASE,
)
_INLINE_SECRET_RE = re.compile(
    r"(?P<name>authorization|bearer|password|passwd|passcode|secret|token|"
    r"access_token|refresh_token|id_token|client_secret|api[_-]?key|"
    r"secret[_-]?ref|key[_-]?ref|session(?:_?id)?|cookie|set[-_]?cookie|"
    r"csrf(?:_?token)?|otp|totp|pin|private[_-]?key|credential|signature)"
    r"\s*(?::|=)\s*(?P<value>[^\s,;&]+)",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"(?P<prefix>\bbearer)\s+(?P<value>[A-Za-z0-9._~+/=-]+)", re.IGNORECASE)

_SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "passcode",
        "secret",
        "token",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "authorization",
        "cookie",
        "session",
        "sessionid",
        "csrf",
        "csrftoken",
        "otp",
        "totp",
        "pin",
        "privatekey",
        "keyref",
        "secretref",
        "clientsecret",
        "apikey",
        "credential",
        "credentials",
        "assertion",
        "signature",
        "signedpayload",
        "ciphertext",
        "setcookie",
    }
)


def _normalized_key(value: object) -> str:
    text = str(value).strip()
    return re.sub(r"[^a-z0-9]", "", text.casefold())


def _is_sensitive_key(value: object) -> bool:
    normalized = _normalized_key(value)
    if normalized in _SENSITIVE_KEYS:
        return True
    return normalized.endswith(("password", "passwd", "secret", "token", "credential")) or any(
        marker in normalized for marker in ("apikey", "privatekey", "secretref", "keyref")
    )


def _looks_like_secret(value: str) -> bool:
    candidate = value.strip()
    return bool(_JWT_RE.fullmatch(candidate) or _SECRET_PREFIX_RE.match(candidate))


def _redact_string(value: str) -> str:
    if _looks_like_secret(value):
        return REDACTED

    value = _BEARER_RE.sub(lambda match: f"{match.group('prefix')} {REDACTED}", value)
    value = _INLINE_SECRET_RE.sub(lambda match: f"{match.group('name')}={REDACTED}", value)
    if len(value) > MAX_METADATA_STRING_LENGTH:
        return value[: MAX_METADATA_STRING_LENGTH - 1] + "…"
    return value


def _json_bytes(value: object) -> int:
    try:
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError):
        return MAX_METADATA_BYTES + 1
    return len(encoded.encode("utf-8"))


def _normalize_value(value: object, *, depth: int, seen: set[int]) -> object:
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return _redact_string(value)
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Mapping):
        if depth >= MAX_METADATA_DEPTH:
            return TRUNCATED
        marker = id(value)
        if marker in seen:
            return "[CYCLE]"
        seen.add(marker)
        normalized: dict[str, object] = {}
        item_count = 0
        for index, (raw_key, raw_value) in enumerate(value.items()):
            if index >= MAX_METADATA_ITEMS:
                break
            key = str(raw_key).strip()[:MAX_METADATA_KEY_LENGTH]
            if not key:
                key = "_empty_key"
            normalized[key] = (
                REDACTED
                if _is_sensitive_key(raw_key)
                else _normalize_value(raw_value, depth=depth + 1, seen=seen)
            )
            item_count = index + 1
        try:
            omitted_items = max(len(value) - item_count, 0)
        except (TypeError, AttributeError):
            omitted_items = 1 if item_count >= MAX_METADATA_ITEMS else 0
        if omitted_items:
            normalized["_truncated_items"] = omitted_items
        seen.remove(marker)
        return normalized
    if isinstance(value, (list, tuple)):
        if depth >= MAX_METADATA_DEPTH:
            return TRUNCATED
        marker = id(value)
        if marker in seen:
            return "[CYCLE]"
        seen.add(marker)
        normalized_list = [_normalize_value(item, depth=depth + 1, seen=seen) for item in value[:MAX_METADATA_ITEMS]]
        if len(value) > MAX_METADATA_ITEMS:
            normalized_list.append(f"[TRUNCATED_ITEMS:{len(value) - MAX_METADATA_ITEMS}]")
        seen.remove(marker)
        return normalized_list
    if isinstance(value, (bytes, bytearray, memoryview)):
        return "[BINARY]"
    return "[UNSUPPORTED]"


def _fit_value(value: object, budget: int) -> object:
    """Сжать уже безопасное значение так, чтобы JSON оставался ограниченным."""
    if _json_bytes(value) <= budget:
        return value
    if isinstance(value, str):
        if budget <= 16:
            return TRUNCATED
        # Бинарный поиск сохраняет максимально возможный безопасный префикс.
        low, high = 0, len(value)
        while low < high:
            middle = (low + high + 1) // 2
            candidate = value[:middle] + "…"
            if _json_bytes(candidate) <= budget:
                low = middle
            else:
                high = middle - 1
        return value[:low] + "…" if low else TRUNCATED
    if isinstance(value, list):
        fitted: list[object] = []
        for item in value:
            fitted_item = _fit_value(item, budget)
            tentative_list = fitted + [fitted_item]
            if _json_bytes(tentative_list) > budget:
                break
            fitted.append(fitted_item)
        if len(fitted) < len(value):
            fitted.append(TRUNCATED)
        return fitted
    if isinstance(value, dict):
        fitted_dict: dict[str, object] = {}
        for key, item in value.items():
            fitted_item = _fit_value(item, budget)
            tentative_dict = {**fitted_dict, key: fitted_item}
            if _json_bytes(tentative_dict) > budget:
                break
            fitted_dict[key] = fitted_item
        if len(fitted_dict) < len(value):
            fitted_dict["_truncated"] = True
        if _json_bytes(fitted_dict) <= budget:
            return fitted_dict
        # Небольшой фиксированный marker лучше, чем невалидный частичный JSON.
        return {"_truncated": True}
    return TRUNCATED


def normalize_metadata(metadata: Mapping[str, Any] | None) -> dict[str, Any]:
    """Нормализовать metadata перед записью: JSON, redaction и bounded size."""
    raw: Mapping[str, Any] = metadata or {}
    normalized = _normalize_value(raw, depth=0, seen=set())
    result = normalized if isinstance(normalized, dict) else {"value": normalized}
    fitted = _fit_value(result, MAX_METADATA_BYTES)
    return fitted if isinstance(fitted, dict) else {"value": fitted}


def _ip_in_trusted_proxy_list(ip: str, trusted_entries: list[str]) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for entry in trusted_entries:
        try:
            if "/" in entry:
                if address in ipaddress.ip_network(entry, strict=False):
                    return True
            elif address == ipaddress.ip_address(entry):
                return True
        except ValueError:
            continue
    return False


def request_id(request: Request | None) -> str | None:
    """Вернуть корреляционный ID только из заголовка доверенного proxy.

    Прямой клиент может прислать такой заголовок сам, поэтому без доверенного
    peer он намеренно игнорируется. Формат ограничен безопасным набором
    символов и исключает JWT/типичные bearer-секреты.
    """
    if request is None:
        return None
    peer = request.client.host if request.client else None
    if not peer or not _ip_in_trusted_proxy_list(peer, settings.trusted_proxy_list):
        return None
    value = request.headers.get(_REQUEST_ID_HEADER)
    if not value:
        return None
    candidate = value.strip()
    if len(candidate) > MAX_REQUEST_ID_LENGTH or not _REQUEST_ID_RE.fullmatch(candidate):
        return None
    if _looks_like_secret(candidate):
        return None
    return candidate


def client_ip(request: Request | None) -> str | None:
    if request is None:
        return None
    peer = request.client.host if request.client else None
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded and peer and _ip_in_trusted_proxy_list(peer, settings.trusted_proxy_list):
        first_ip = forwarded.split(",", 1)[0].strip()
        return first_ip or peer
    return peer


def user_agent(request: Request | None) -> str | None:
    if request is None:
        return None
    value = request.headers.get("user-agent")
    return value[:512] if value else None


def record_audit(
    db: Session,
    *,
    action: str,
    status: str,
    request: Request | None = None,
    actor_user_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    db.add(
        AuditEvent(
            action=action,
            status=status,
            actor_user_id=actor_user_id,
            request_id=request_id(request),
            ip_address=client_ip(request),
            user_agent=user_agent(request),
            metadata_json=normalize_metadata(metadata),
        )
    )
