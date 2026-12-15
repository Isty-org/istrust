"""Project trusted, installation-local observations into bounded console labels."""


from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
import json
import os
import re
import stat

from app.operator_runtime import enabled
from app.settings_model import Settings


@dataclass(frozen=True)
class Observation:
    label: str
    tone: str
    source: str | None = None
    checked_at: datetime | None = None


_SOURCE = {
    "client": "Клиент HTTPS",
    "operator": "Оператор установки",
    "restore": "Узел восстановления",
    "issuer": "Издатель токена",
    "device": "Устройство",
}
_RESULT = {
    "hybrid": ("Гибридный обмен", "info"),
    "classic": ("Классический алгоритм", "off"),
    "post_quantum": ("Постквантовая подпись", "info"),
    "verified": ("Копия восстановлена", "ok"),
    "failed": ("Проверка не пройдена", "err"),
}
_AGREEMENT = {"classic", "hybrid", "failed"}
_SIGNATURE = {"classic", "post_quantum", "failed"}
_ALLOWED = {
    "tls": ({"client", "operator"}, _AGREEMENT),
    "certificate": ({"client", "operator"}, _SIGNATURE),
    "backup": ({"restore", "operator"}, _AGREEMENT),
    "manifest": ({"restore", "operator"}, _SIGNATURE),
    "restore": ({"restore"}, {"verified", "failed"}),
    "jwt": ({"issuer"}, _SIGNATURE),
    "passkey": ({"device"}, _SIGNATURE),
}
_UNKNOWN = Observation("Не проверено", "off")
_CONFLICT = Observation("Данные расходятся", "warn")
_UNAVAILABLE = Observation("Отчёт недоступен", "warn")
_MAX_BYTES = 8192
_FRESHNESS = timedelta(hours=24)


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError
    return fields


def _read_snapshot(path: str, region: str) -> list[dict[str, str]]:
    """Accept only a small local regular file. Never send its raw contents to templates."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError
        raw = stream.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        raise ValueError
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
    if (not isinstance(doc, dict) or set(doc) != {"version", "region", "observations"}
            or type(doc["version"]) is not int or doc["version"] != 1 or doc["region"] != region):
        raise ValueError
    entries = doc["observations"]
    if not isinstance(entries, list) or len(entries) > len(_ALLOWED):
        raise ValueError
    for entry in entries:
        if (not isinstance(entry, dict) or set(entry) != {"component", "source", "result", "checked_at"}
                or not all(isinstance(v, str) for v in entry.values()) or entry["component"] not in _ALLOWED):
            raise ValueError
    return entries


def _observation(entry: dict[str, str], now: datetime, mldsa_configured: bool) -> Observation:
    component, source, result = entry["component"], entry["source"], entry["result"]
    sources, results = _ALLOWED[component]
    if source not in sources or result not in results:
        return _CONFLICT
    timestamp = entry["checked_at"]
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", timestamp):
        return _CONFLICT
    try:
        checked = datetime.fromisoformat(timestamp)
    except ValueError:
        return _CONFLICT
    if checked > now:
        return _CONFLICT
    label, tone = _RESULT[result]
    if result == "post_quantum":
        if component == "jwt" and not mldsa_configured:
            return _CONFLICT
        # The managed backup service signs its manifests with Ed25519.
        if component == "manifest" and enabled("console"):
            return _CONFLICT
    if component == "backup" and result == "hybrid":
        label = "Гибридное шифрование"
    if now - checked >= _FRESHNESS:
        label, tone = "Проверка устарела", "warn"
    return Observation(label, tone, _SOURCE[source], checked)


def crypto_observations(settings: Settings, *, now: datetime | None = None) -> dict[str, Observation]:
    rows = dict.fromkeys(_ALLOWED, _UNKNOWN)
    if not settings.crypto_observations_file:
        return rows
    try:
        entries = _read_snapshot(settings.crypto_observations_file, settings.account_region)
    except OSError:
        return dict.fromkeys(_ALLOWED, _UNAVAILABLE)
    except (ValueError, RecursionError):
        return dict.fromkeys(_ALLOWED, _CONFLICT)
    instant = now or datetime.now(UTC)
    for entry in entries:
        key = entry["component"]
        if rows[key] is _UNKNOWN:
            rows[key] = _observation(entry, instant, bool(
                settings.jwt_mldsa_profile_file or settings.jwt_user_mldsa_profile_file
            ))
        else:
            rows[key] = _CONFLICT
    return rows
