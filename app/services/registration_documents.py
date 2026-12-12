"""Versioned regional disclosures and the atomic account-creation receipt."""


import hashlib
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

from fastapi import HTTPException
from pydantic import EmailStr, TypeAdapter
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import RegistrationReceipt
from app.operator_runtime import component, enabled
from app.operator_trust import origin
from app.settings_store import get_setting

UNAVAILABLE = "Документы оператора ожидают утверждения"
STALE = "Документы изменились. Ознакомьтесь с показанной версией и повторите регистрацию."
EXPLICIT_REGISTRATION = "Для создания аккаунта откройте форму регистрации."
MAX_BYTES = 256 * 1024
_EMAIL = TypeAdapter(EmailStr)


def _local_demo() -> bool:
    settings = get_settings()
    if settings.environment.lower() not in {"local", "development", "test", "testing"}:
        return False
    try:
        local_origin = origin(settings.public_base_url, allow_local_http=True)
    except ValueError:
        return False
    return urlsplit(local_origin).hostname in {"localhost", "127.0.0.1", "::1"}


def _demo_documents() -> dict:
    return {
        "region": get_settings().account_region, "approved": False, "demo": True,
        "operator": "Локальная демонстрация", "policy_revision": "demo-1", "terms_revision": "demo-1",
        "consent_revision": "demo-1", "policy": "Локальный пример. Используйте вымышленные данные.",
        "terms": "Демонстрационная установка для проверки входа с тестовой учётной записью.",
        "consent": "Согласен использовать тестовые данные в локальной демонстрации.",
        "processing_basis": "Локальное тестирование с вымышленными данными.",
    }


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _approved_url(value: str) -> None:
    parsed = urlsplit(value)
    if (not parsed.netloc or parsed.username is not None or parsed.password is not None
            or "\\" in value or any(ord(c) <= 32 or ord(c) == 127 for c in value)):
        raise ValueError
    cfg = get_settings()
    local = _local_demo()
    permitted = {origin(value, allow_local_http=local)
                 for value in [cfg.public_base_url, *cfg.registration_document_origins]}
    if origin(f"{parsed.scheme}://{parsed.netloc}", allow_local_http=local) not in permitted:
        raise ValueError


def _validate(doc: Any) -> dict:
    cfg = get_settings()
    if not isinstance(doc, dict) or type(doc.get("approved")) is not bool:
        raise ValueError
    if doc.get("region", cfg.account_region) != cfg.account_region or (not doc["approved"] and not _local_demo()):
        raise ValueError
    result: dict = {"region": cfg.account_region, "approved": doc["approved"]}
    limits = {"operator": 256, "policy_revision": 80, "terms_revision": 80, "consent_revision": 80,
              "registration": 1024, "address": 2048, "database_country": 256, "backup_country": 256,
              "contact": 320, "language": 8, "policy_url": 2048, "terms_url": 2048}
    for key in (*limits, "policy", "terms", "consent", "processing_basis"):
        if key not in doc:
            continue
        value = doc[key]
        if (not isinstance(value, str) or not value.strip() or len(value) > limits.get(key, MAX_BYTES)
                or "\x00" in value or key in limits and any(ord(c) < 32 or ord(c) == 127 for c in value)):
            raise ValueError
        result[key] = value
    if (not all(result.get(k) for k in ("operator", "policy_revision", "terms_revision"))
            or not (result.get("policy") or result.get("policy_url"))
            or not (result.get("terms") or result.get("terms_url"))):
        raise ValueError
    for key in ("policy_url", "terms_url"):
        if key in result:
            _approved_url(result[key])
    if "contact" in result:
        result["contact"] = str(_EMAIL.validate_python(result["contact"]))
    if doc["approved"] and doc.get("demo") is True:
        raise ValueError
    if not doc["approved"]:
        result["demo"] = True
    return result


def document_links(language: str, *, origin: str = "", context: str | None = None,
                   attempt: str | None = None) -> dict[str, str]:
    """Keep document navigation on its issuer and the existing browser-bound snapshot."""

    reference = {"attempt": attempt} if attempt else {"context": context} if context else {}
    suffix = "?" + urlencode(reference) if reference else ""
    return {kind: origin + "/locale?" + urlencode({"lang": language, "next": f"/ui/{kind}{suffix}"})
            for kind in ("privacy", "terms")}


def current_documents() -> dict:
    cfg = get_settings()
    try:
        if cfg.registration_documents_file:
            with Path(cfg.registration_documents_file).open("rb") as source:
                raw = source.read(MAX_BYTES + 1)
        elif legal := component("legal"):
            raw = legal.published_documents(cfg.account_region)
        elif _local_demo():
            return _demo_documents()
        else:
            raise ValueError
        if len(raw) > MAX_BYTES:
            raise ValueError
        return _validate(json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields))
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        raise HTTPException(503, UNAVAILABLE) from None


def version(documents: dict) -> str:
    content = json.dumps(documents, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(content.encode()).hexdigest()


def snapshot(value: object) -> dict:
    """Stored attempts can predate validation of operator-supplied link destinations."""
    try:
        return _validate(value)
    except (ValueError, TypeError, KeyError):
        raise HTTPException(503, UNAVAILABLE) from None


def for_registration(db: Session, captured: dict | None = None) -> dict:
    current = current_documents()
    documents = snapshot(captured) if captured is not None else current
    consent = get_setting(db, "require_personal_data_consent", True)
    if consent and not (documents.get("consent") and documents.get("consent_revision")):
        raise HTTPException(503, UNAVAILABLE)
    if not consent and not enabled("legal") and not documents.get("processing_basis"):
        raise HTTPException(503, UNAVAILABLE)
    return documents


def available_for_registration(db: Session) -> dict | None:
    try:
        return for_registration(db)
    except HTTPException as exc:
        if exc.status_code != 503:
            raise
        return None


def automatic_registration(db: Session) -> dict | None:
    """An implicit first login cannot supply consent on the person's behalf."""
    documents = available_for_registration(db)
    if documents and (enabled("legal") or not get_setting(db, "require_personal_data_consent", True)):
        return documents
    return None


def submitted_documents(db: Session, presented: str | None) -> dict:
    documents = for_registration(db)
    check_version(db, documents, presented)
    return documents


def check_version(db: Session, documents: dict, presented: str | None) -> None:
    if presented is not None or (not enabled("legal") and not documents.get("demo")
                                 and get_setting(db, "require_personal_data_consent", True)):
        if presented != version(documents):
            raise HTTPException(409, STALE)


def add_registration_receipt(db: Session, user_id: str, documents: dict, *, language: str,
                             consent: bool) -> None:
    db.add(RegistrationReceipt(
        user_id=user_id, region=documents["region"], operator=documents["operator"],
        policy_revision=documents["policy_revision"], terms_revision=documents["terms_revision"],
        language=language, consent_revision=documents.get("consent_revision") if consent else None,
        documents=documents,
    ))
