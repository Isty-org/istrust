"""Разбор повторяющихся полей административных форм."""

from __future__ import annotations



from collections.abc import Mapping
from datetime import datetime

from fastapi import HTTPException

from app.document_templates import merge_document_profile
from app.external_http import ExternalHttpPolicy
from app.settings_store import DEFAULT_SETTINGS


_DOCUMENT_LIST_FIELDS = frozenset(
    {
        "purposes",
        "subject_categories",
        "personal_data_categories",
        "legal_bases",
        "processing_actions",
        "retention_rules",
        "processors",
        "cross_border_transfers",
        "security_measures",
    }
)


def document_profile_from_form(form: Mapping[str, object]) -> dict[str, object]:
    """Собрать профиль организационных документов из полей формы."""
    profile: dict[str, object] = {}
    for key in DEFAULT_SETTINGS["organizational_document_profile"]:
        value = form.get(key)
        profile[key] = text_list(value) if key in _DOCUMENT_LIST_FIELDS else str(value or "").strip()
    return merge_document_profile(profile)


def hosts_from_text(value: str) -> list[str]:
    """Разобрать список разрешённых хостов из строк или CSV."""
    return [item.strip().lower().rstrip(".") for item in value.replace(",", "\n").splitlines() if item.strip()]


def preview_policy(*, allowed_endpoint_hosts: str) -> ExternalHttpPolicy:
    """Сформировать политику внешнего HTTP-предпросмотра."""
    hosts = set(hosts_from_text(allowed_endpoint_hosts))
    return ExternalHttpPolicy(timeout_seconds=10, max_response_bytes=1024 * 1024, max_redirects=2, allowed_hosts=frozenset(hosts))


def claim_candidates(*sources: object) -> list[str]:
    """Вернуть стабильный порядок ключей claims для выбора в мастере."""
    keys: set[str] = set()
    for source in sources:
        if isinstance(source, list):
            keys.update(str(item) for item in source if str(item))
        elif isinstance(source, dict):
            keys.update(str(key) for key in source.keys())
    preferred = [
        "sub",
        "id",
        "uid",
        "psuid",
        "email",
        "email_verified",
        "default_email",
        "phone_number",
        "phone_number_verified",
        "phone",
        "preferred_username",
        "login",
        "username",
        "name",
    ]
    ordered = [key for key in preferred if key in keys]
    ordered.extend(sorted(keys - set(ordered)))
    return ordered


def text_lines(value: str) -> list[str]:
    """Разобрать многострочное/CSV-значение в очищенный список."""
    return [item.strip() for item in value.replace(",", "\n").splitlines() if item.strip()]


def optional_datetime(value: str | None) -> datetime | None:
    """Разобрать ISO-дату формы с единым сообщением об ошибке."""
    stripped = (value or "").strip()
    if not stripped:
        return None
    try:
        return datetime.fromisoformat(stripped)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Дата должна быть в ISO-формате") from exc


def text_list(value: object) -> list[str]:
    """Разобрать произвольное значение формы в список строк."""
    return [item.strip() for item in str(value or "").replace(",", "\n").splitlines() if item.strip()]
