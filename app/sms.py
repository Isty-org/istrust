from __future__ import annotations




import base64
import re
from dataclasses import dataclass
from datetime import timedelta
from typing import Any
from urllib.parse import urlencode

from fastapi import HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit import client_ip
from app.config import get_settings
from app.external_http import ExternalHttpPolicy, json_request, validate_external_url
from app.localization import current_locale, translate
from app.models import PhoneDenylist, SmsDeliveryEvent, SmsProvider
from app.rate_limit import build_rate_limiter
from app.secrets import resolve_secret
from app.security import hash_token, random_token, utcnow

settings = get_settings()
_sms_limiter = build_rate_limiter(
    backend=settings.rate_limit_backend,
    redis_url=settings.redis_url,
    default_limit=settings.rate_limit_per_minute,
    allow_memory_fallback=not settings.is_production,
)

SMS_ALLOWED_ADAPTERS = {"json_post", "form_post"}
SMS_AUTH_METHODS = {"none", "api_key_header", "bearer", "basic", "form_field"}
SMS_TEMPLATE = "Код {app_name}: {code}. Никому не сообщайте."
SMS_COOLDOWN_SECONDS = 60
SMS_PHONE_10M_LIMIT = 3
SMS_PHONE_DAY_LIMIT = 10
SMS_IP_10M_LIMIT = 10
SMS_IP_PHONE_10M_LIMIT = 3


@dataclass(frozen=True)
class SmsSendResult:
    sent: bool
    status: str
    correlation_id: str
    provider_id: str | None = None
    provider_message_id: str | None = None
    error_code: str | None = None


def normalize_sms_phone(phone: str) -> str:
    raw = re.sub(r"[^\d+]", "", phone.strip())
    if raw.startswith("8") and len(raw) == 11:
        raw = "+7" + raw[1:]
    if raw.startswith("7") and len(raw) == 11:
        raw = "+" + raw
    if not raw.startswith("+") or not raw[1:].isdigit() or not 8 <= len(raw) <= 16:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Телефон должен быть в формате E.164")
    return raw


def sms_destination_hash(phone: str) -> str:
    return hash_token(phone)


def mask_phone(phone: str) -> str:
    digits = re.sub(r"\D", "", phone)
    if len(digits) <= 4:
        return "***"
    return f"+{digits[:1]}***{digits[-4:]}"


def sms_text_for_code(code: str, *, language: str | None = None) -> str:
    return translate(SMS_TEMPLATE, language or current_locale(None), app_name=settings.app_name, code=code)


def validate_sms_provider(provider: SmsProvider) -> None:
    if not provider.name.strip():
        raise HTTPException(status_code=400, detail="Нужно название SMS-провайдера")
    if provider.adapter_type not in SMS_ALLOWED_ADAPTERS:
        raise HTTPException(status_code=400, detail="Некорректный тип SMS-адаптера")
    if provider.auth_method not in SMS_AUTH_METHODS:
        raise HTTPException(status_code=400, detail="Некорректный способ авторизации SMS-провайдера")
    if provider.environment not in {"test", "production", "development"}:
        raise HTTPException(status_code=400, detail="Некорректный контур SMS-провайдера")
    policy = _provider_http_policy(provider)
    validate_external_url(provider.api_base_url, policy)
    if provider.published and not provider.enabled:
        raise HTTPException(status_code=400, detail="Нельзя публиковать выключенный SMS-провайдер")
    if provider.published and provider.environment != "production":
        raise HTTPException(status_code=400, detail="Публиковать можно только production SMS-провайдер")
    if provider.per_message_cost_limit is not None and provider.per_message_cost_limit < 0:
        raise HTTPException(status_code=400, detail="Лимит стоимости SMS не может быть отрицательным")
    if provider.daily_budget_limit is not None and provider.daily_budget_limit < 0:
        raise HTTPException(status_code=400, detail="Дневной бюджет SMS не может быть отрицательным")


def send_sms_otp(
    *,
    db: Session,
    phone: str,
    code: str,
    request: Request | None,
    purpose: str = "otp_login",
) -> SmsSendResult:
    normalized = normalize_sms_phone(phone)
    _ensure_not_denied(db, normalized)
    _check_sms_limits(normalized, request)
    text = sms_text_for_code(code, language=current_locale(request))
    correlation_id = random_token(18)
    providers = _published_providers(db, normalized)
    if not providers:
        _record_delivery(
            db,
            provider=None,
            phone=normalized,
            purpose=purpose,
            status_value="provider_unavailable",
            correlation_id=correlation_id,
            error_code="provider_unavailable",
        )
        return SmsSendResult(sent=False, status="provider_unavailable", correlation_id=correlation_id)
    last_error = "provider_failed"
    for provider in providers:
        try:
            result = _send_with_provider(
                db=db,
                provider=provider,
                phone=normalized,
                text=text,
                purpose=purpose,
                correlation_id=correlation_id,
            )
            if result.sent:
                return result
            last_error = result.error_code or result.status
        except HTTPException as exc:
            last_error = str(exc.detail)
            _record_delivery(
                db,
                provider=provider,
                phone=normalized,
                purpose=purpose,
                status_value="failed",
                correlation_id=correlation_id,
                error_code=last_error[:128],
            )
    return SmsSendResult(sent=False, status="failed", correlation_id=correlation_id, error_code=last_error)


def test_sms_provider(db: Session, provider: SmsProvider, phone: str, text: str) -> SmsSendResult:
    normalized = normalize_sms_phone(phone)
    validate_sms_provider(provider)
    return _send_with_provider(
        db=db,
        provider=provider,
        phone=normalized,
        text=text,
        purpose="admin_test",
        correlation_id=random_token(18),
    )


def _published_providers(db: Session, phone: str) -> list[SmsProvider]:
    return [
        provider
        for provider in db.execute(
            select(SmsProvider)
            .where(SmsProvider.enabled.is_(True), SmsProvider.published.is_(True))
            .order_by(SmsProvider.priority.asc(), SmsProvider.created_at.asc())
        ).scalars()
        if _phone_allowed_for_provider(phone, provider)
    ]


def _phone_allowed_for_provider(phone: str, provider: SmsProvider) -> bool:
    regions = {str(item).upper() for item in provider.allowed_regions or []}
    if not regions:
        return True
    if phone.startswith("+7"):
        return "RU" in regions or "KZ" in regions
    return "ANY" in regions


def _ensure_not_denied(db: Session, phone: str) -> None:
    row = db.execute(
        select(PhoneDenylist).where(
            PhoneDenylist.phone_hash == sms_destination_hash(phone),
            (PhoneDenylist.expires_at.is_(None)) | (PhoneDenylist.expires_at > utcnow()),
        )
    ).scalar_one_or_none()
    if row:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Телефон временно заблокирован")


def _check_sms_limits(phone: str, request: Request | None) -> None:
    ip = client_ip(request) or "unknown"
    phone_hash = sms_destination_hash(phone)
    checks = [
        (f"sms:cooldown:{phone_hash}", 1, SMS_COOLDOWN_SECONDS),
        (f"sms:phone10m:{phone_hash}", SMS_PHONE_10M_LIMIT, 600),
        (f"sms:phone24h:{phone_hash}", SMS_PHONE_DAY_LIMIT, 24 * 3600),
        (f"sms:ip10m:{ip}", SMS_IP_10M_LIMIT, 600),
        (f"sms:ipphone10m:{ip}:{phone_hash}", SMS_IP_PHONE_10M_LIMIT, 600),
    ]
    for key, limit, period in checks:
        _sms_limiter.check_or_429(key, limit=limit, period_seconds=period)


def _send_with_provider(
    *,
    db: Session,
    provider: SmsProvider,
    phone: str,
    text: str,
    purpose: str,
    correlation_id: str,
) -> SmsSendResult:
    validate_sms_provider(provider)
    _ensure_budget(db, provider)
    response = _call_provider(provider, phone=phone, text=text, correlation_id=correlation_id)
    message_id = _response_value(response, provider.config.get("message_id_field"), "message_id", "id", "sms_id")
    cost = _response_int(response, provider.config.get("cost_field"), "cost")
    if provider.per_message_cost_limit is not None and cost is not None and cost > provider.per_message_cost_limit:
        _record_delivery(
            db,
            provider=provider,
            phone=phone,
            purpose=purpose,
            status_value="failed",
            correlation_id=correlation_id,
            cost=cost,
            error_code="cost_limit",
        )
        return SmsSendResult(False, "failed", correlation_id, provider.id, message_id, "cost_limit")
    event = _record_delivery(
        db,
        provider=provider,
        phone=phone,
        purpose=purpose,
        status_value="sent",
        correlation_id=correlation_id,
        provider_message_id=message_id,
        cost=cost,
        metadata={"response_keys": sorted(response.keys())[:20]},
    )
    provider.last_success_at = event.created_at
    return SmsSendResult(True, "sent", correlation_id, provider.id, message_id)


def _ensure_budget(db: Session, provider: SmsProvider) -> None:
    if provider.daily_budget_limit is None:
        return
    since = utcnow() - timedelta(days=1)
    total = db.scalar(
        select(func.coalesce(func.sum(SmsDeliveryEvent.cost), 0)).where(
            SmsDeliveryEvent.provider_id == provider.id,
            SmsDeliveryEvent.created_at >= since,
            SmsDeliveryEvent.status == "sent",
        )
    )
    if int(total or 0) >= provider.daily_budget_limit:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Дневной бюджет SMS исчерпан")


def _call_provider(provider: SmsProvider, *, phone: str, text: str, correlation_id: str) -> dict[str, Any]:
    headers = {"X-Correlation-ID": correlation_id}
    body: bytes | None
    if provider.adapter_type == "form_post":
        form = _provider_payload(provider, phone=phone, text=text, correlation_id=correlation_id)
        _apply_auth(provider, headers, form)
        body = urlencode(form).encode("utf-8")
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    else:
        import json

        payload = _provider_payload(provider, phone=phone, text=text, correlation_id=correlation_id)
        _apply_auth(provider, headers, payload)
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers.setdefault("Content-Type", "application/json")
    return json_request(
        provider.api_base_url,
        method="POST",
        headers=headers,
        body=body,
        policy=_provider_http_policy(provider),
    )


def _provider_payload(provider: SmsProvider, *, phone: str, text: str, correlation_id: str) -> dict[str, str]:
    config = provider.config or {}
    fields = dict(config.get("request_fields") or {})
    if not fields:
        fields = (
            {"number": "sender_id", "destination": "phone_digits", "text": "text"}
            if provider.adapter_type == "json_post"
            else {"phones": "phone_digits", "mes": "text", "sender": "sender_id"}
        )
    values = {
        "phone": phone,
        "phone_digits": phone.lstrip("+"),
        "text": text,
        "sender_id": provider.sender_id or "",
        "template_id": provider.template_id or "",
        "correlation_id": correlation_id,
    }
    payload = {
        str(out_key): str(values.get(str(source_key), source_key))
        for out_key, source_key in fields.items()
        if str(values.get(str(source_key), source_key)) != ""
    }
    static_fields = config.get("static_fields")
    if isinstance(static_fields, dict):
        payload.update({str(key): str(value) for key, value in static_fields.items()})
    return payload


def _apply_auth(provider: SmsProvider, headers: dict[str, str], payload: dict[str, str]) -> None:
    secret = _provider_secret(provider)
    config = provider.config or {}
    if provider.auth_method == "none":
        return
    if not secret:
        raise HTTPException(status_code=400, detail="У SMS-провайдера не задан секрет")
    if provider.auth_method == "bearer":
        headers["Authorization"] = f"Bearer {secret}"
    elif provider.auth_method == "api_key_header":
        headers[str(config.get("api_key_header") or "X-API-Key")] = secret
    elif provider.auth_method == "basic":
        username = str(config.get("basic_username") or "")
        headers["Authorization"] = "Basic " + base64.b64encode(f"{username}:{secret}".encode()).decode("ascii")
    elif provider.auth_method == "form_field":
        payload[str(config.get("secret_field") or "api_id")] = secret
        login = config.get("login")
        if login:
            payload[str(config.get("login_field") or "login")] = str(login)


def _provider_secret(provider: SmsProvider) -> str | None:
    return resolve_secret(secret_ref=provider.secret_ref, secret_ciphertext=provider.secret_ciphertext,
                          purpose="sms-provider")


def _provider_http_policy(provider: SmsProvider) -> ExternalHttpPolicy:
    config = provider.config or {}
    hosts = {
        str(item).lower().rstrip(".")
        for item in config.get("allowed_endpoint_hosts", [])
        if str(item).strip()
    }
    return ExternalHttpPolicy(
        timeout_seconds=max(1, int(provider.timeout_seconds or 10)),
        max_response_bytes=max(4096, int(config.get("max_response_bytes") or 128 * 1024)),
        max_redirects=max(0, int(config.get("max_redirects") or 1)),
        allowed_hosts=frozenset(hosts),
    )


def _record_delivery(
    db: Session,
    *,
    provider: SmsProvider | None,
    phone: str,
    purpose: str,
    status_value: str,
    correlation_id: str,
    provider_message_id: str | None = None,
    cost: int | None = None,
    error_code: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> SmsDeliveryEvent:
    event = SmsDeliveryEvent(
        provider_id=provider.id if provider else None,
        destination_hash=sms_destination_hash(phone),
        destination_masked=mask_phone(phone),
        purpose=purpose,
        status=status_value,
        provider_message_id=provider_message_id,
        correlation_id=correlation_id,
        cost=cost,
        error_code=error_code,
        metadata_json=metadata or {},
    )
    db.add(event)
    return event


def _response_value(response: dict[str, Any], configured: object, *fallbacks: str) -> str | None:
    for key in [configured, *fallbacks]:
        if key and str(key) in response and response[str(key)] is not None:
            return str(response[str(key)])
    return None


def _response_int(response: dict[str, Any], configured: object, *fallbacks: str) -> int | None:
    value = _response_value(response, configured, *fallbacks)
    if value is None:
        return None
    try:
        return int(float(value))
    except ValueError:
        return None
