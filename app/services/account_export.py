
"""A complete, explicit projection of the owner's non-secret account data."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
from math import ceil
from tempfile import SpooledTemporaryFile
from typing import Any

from fastapi import HTTPException, Request
from sqlalchemy import Select, case, func, select
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.models import (
    ApplicationUser, AuditEvent, BackupCode, ClientAdminAssignment, ClientApplication,
    ExternalIdentity, IdentityProvider, MfaFactor, OneTimeToken, RefreshToken, User,
    UserConsent, UserSession, UserSessionClient,
)
from app.security import utcnow
from app.operator_runtime import setting_default
from app.services.account_locks import confirmed_account_owner

BATCH_SIZE = 200
MEMORY_SPOOL_BYTES = 1024 * 1024
MAX_EXPORT_BYTES = 50 * 1024 * 1024
COOLDOWN_SECONDS = 60


@dataclass(frozen=True)
class PreparedExport:
    content: SpooledTemporaryFile[bytes]
    filename: str
    size: int


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _json_default(value: object) -> str:
    if isinstance(value, datetime):
        return _as_utc(value).isoformat().replace("+00:00", "Z")
    raise TypeError(f"Unsupported account export value: {type(value).__name__}")


def _check_cooldown(db: Session, owner: User) -> None:
    recent = db.scalar(select(func.max(AuditEvent.created_at)).where(AuditEvent.actor_user_id == owner.id,
        AuditEvent.action == "ui.account.export", AuditEvent.status == "success"))
    if recent:
        seconds = ceil((_as_utc(recent) + timedelta(seconds=COOLDOWN_SECONDS) - _as_utc(utcnow())).total_seconds())
        if seconds > 0:
            raise HTTPException(429, "Выгрузку можно подготовить раз в минуту.", headers={"Retry-After": str(seconds)})


def _own_query(model: Any, fields: tuple[str, ...], identity: str, *, owner="user_id", order="id") -> Select[Any]:
    return select(*(getattr(model, field) for field in fields)).where(
        getattr(model, owner) == identity).order_by(getattr(model, order))


def _sections(identity: str) -> list[tuple[str, Select[Any]]]:
    return [
        ("services", select(ClientApplication.id.label("client_application_id"), ClientApplication.client_id,
            ClientApplication.name, ApplicationUser.first_seen_at, ApplicationUser.source).join(ApplicationUser,
            ApplicationUser.client_application_id == ClientApplication.id).where(ApplicationUser.user_id == identity)
            .order_by(ClientApplication.id)),
        ("consents", _own_query(UserConsent, ("client_application_id", "scopes", "granted_at", "revoked_at"),
            identity, order="client_application_id")),
        ("sessions", _own_query(UserSession, ("id", "kind", "user_agent", "ip_address", "created_at", "last_login_at",
            "last_seen_at", "ui_expires_at", "access_expires_at", "revoked_at"), identity)),
        ("service_sessions", select(UserSessionClient.user_session_id, UserSessionClient.client_application_id,
            UserSessionClient.first_seen_at, UserSessionClient.last_login_at,
            UserSession.last_seen_at.label("device_last_seen_at")).join(UserSession,
            UserSession.id == UserSessionClient.user_session_id).where(UserSession.user_id == identity)
            .order_by(UserSessionClient.user_session_id, UserSessionClient.client_application_id)),
        ("refresh_sessions", _own_query(RefreshToken, ("id", "client_id", "scopes", "created_at", "updated_at",
            "expires_at", "revoked_at", "user_session_id"), identity)),
        ("factors", _own_query(MfaFactor, ("id", "factor_type", "name", "confirmed", "created_at", "updated_at", "last_used_at"), identity)),
        ("backup_codes", _own_query(BackupCode, ("id", "set_id", "created_at", "used_at", "revoked_at", "expires_at"), identity)),
        ("external_identities", select(ExternalIdentity.id, ExternalIdentity.provider_id,
            IdentityProvider.name.label("provider_name"), ExternalIdentity.provider_subject, ExternalIdentity.created_at,
            ExternalIdentity.updated_at, ExternalIdentity.last_login_at).join(IdentityProvider,
            IdentityProvider.id == ExternalIdentity.provider_id).where(ExternalIdentity.user_id == identity).order_by(ExternalIdentity.id)),
        ("console_access", _own_query(ClientAdminAssignment, ("client_application_id", "created_at"), identity, order="client_application_id")),
        ("pending_contacts", select(OneTimeToken.id,
            case((OneTimeToken.purpose == "ui_profile_email", "email"), else_="phone").label("field"),
            OneTimeToken.destination, OneTimeToken.created_at, OneTimeToken.expires_at, OneTimeToken.consumed_at)
            .where(OneTimeToken.user_id == identity, OneTimeToken.purpose.in_(["ui_profile_email", "ui_profile_phone"]))
            .order_by(OneTimeToken.id)),
        ("audit", _own_query(AuditEvent, ("id", "action", "status", "request_id", "ip_address", "user_agent", "created_at"),
            identity, owner="actor_user_id")),
    ]


class _JsonWriter:
    def __init__(self, content: SpooledTemporaryFile[bytes]):
        self.content = content
        self.size = 0
        self.encoder = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"), default=_json_default)

    def emit(self, text: str) -> None:
        value = text.encode("utf-8")
        if self.size + len(value) > MAX_EXPORT_BYTES:
            raise HTTPException(413, "Объём данных превышает лимит выгрузки.")
        self.content.write(value)
        self.size += len(value)

    def json(self, value: object) -> None:
        for part in self.encoder.iterencode(value):
            self.emit(part)

    def array(self, db: Session, statement: Select[Any]) -> int:
        self.emit("[")
        count = 0
        rows = db.execute(statement.execution_options(yield_per=BATCH_SIZE)).mappings()
        try:
            for row in rows:
                if count:
                    self.emit(",")
                self.json(dict(row))
                count += 1
        finally:
            rows.close()
        self.emit("]")
        return count


def prepare_account_export(db: Session, request: Request, user: User) -> PreparedExport:
    owner = confirmed_account_owner(db, request, user)
    _check_cooldown(db, owner)
    content = SpooledTemporaryFile(max_size=MEMORY_SPOOL_BYTES, mode="w+b")
    try:
        writer = _JsonWriter(content)
        generated_at = utcnow()
        fields = ("id", "username", "display_name", "email", "normalized_email", "phone", "email_verified", "phone_verified",
            "role", "is_superuser", "is_active", "mfa_required", "must_change_password", "created_at", "updated_at", "last_login_at")
        writer.emit('{"schema_version":1,"generated_at":')
        writer.json(generated_at)
        writer.emit(',"account":')
        writer.json({field: getattr(owner, field) for field in fields})
        counts = {"account": 1}
        for name, statement in _sections(owner.id):
            writer.emit(",")
            writer.json(name)
            writer.emit(":")
            counts[name] = writer.array(db, statement)
        writer.emit(',"counts":')
        writer.json(counts)
        writer.emit("}")
        content.seek(0)
        record_audit(db, action="ui.account.export", status="success", request=request, actor_user_id=owner.id,
            metadata={"schema_version": 1, "bytes": writer.size, "counts": counts})
        prefix = setting_default("download_prefix", "account")
        return PreparedExport(content, f"{prefix}-data-{generated_at:%Y-%m-%d}.json", writer.size)
    except BaseException:
        content.close()
        raise
