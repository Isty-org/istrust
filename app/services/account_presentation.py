
"""Read-only account views over canonical identities, factors and memberships."""

from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

from fastapi import HTTPException
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.backup_codes import backup_code_policy, backup_code_status
from app.models import ApplicationUser, ClientApplication, MfaFactor, RefreshToken, User, UserConsent, UserSession, UserSessionClient
from app.security import utcnow
from app.services.client_login_branding import validate_display_domain
from app.settings_store import get_setting


@dataclass(frozen=True)
class AccountMethod:
    name: str
    icon: str
    href: str
    ready: bool
    available: bool = True


def account_security(db: Session, user: User) -> dict[str, object]:
    enabled = set(get_setting(db, "enabled_auth_methods", []))
    factors = db.scalars(select(MfaFactor).where(MfaFactor.user_id == user.id, MfaFactor.confirmed.is_(True))).all()
    kinds = {factor.factor_type for factor in factors}
    backup = backup_code_status(db, user.id)
    methods = []
    if "email_otp" in enabled or user.email:
        methods.append(AccountMethod("Код на почту", "mail", "/ui/profile", bool(user.email and user.email_verified), "email_otp" in enabled))
    if "webauthn_passkeys_adapter" in enabled or "webauthn" in kinds:
        methods.append(AccountMethod("Passkey", "passkey", "/ui/security/passkeys", "webauthn" in kinds, "webauthn_passkeys_adapter" in enabled))
    if "password" in enabled or user.password_hash:
        methods.append(AccountMethod("Пароль", "password", "/ui/security/password", bool(user.password_hash), "password" in enabled))
    if "totp" in enabled or "totp" in kinds:
        methods.append(AccountMethod("Код из приложения", "totp", "/ui/security/totp", "totp" in kinds, "totp" in enabled))
    if backup_code_policy(db).enabled or backup.total_count:
        methods.append(AccountMethod("Резервные коды", "backup", "/ui/security/backup-codes", backup.remaining_count > 0, backup_code_policy(db).enabled))
    # Password remains a supported alternative; the ring counts recommended setup tasks.
    checks = [method for method in methods if method.icon != "password" and method.available]
    return {"account_methods": methods, "setup_count": sum(method.ready for method in checks),
            "setup_total": len(checks), "next_setup": next((method for method in checks if not method.ready), None)}


def service_origin(client: ClientApplication) -> str | None:
    if not client.is_active or not client.display_domain:
        return None
    # Revalidate stored branding against current callbacks before emitting a link.
    try:
        domain = validate_display_domain(client.display_domain, client.redirect_uris)
    except HTTPException:
        return None
    for uri in client.redirect_uris:
        parsed = urlsplit(uri)
        if parsed.hostname and parsed.hostname.encode("idna").decode("ascii").lower() == domain:
            secure = parsed.scheme == "https" or (parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"})
            if secure and not parsed.username and not parsed.password:
                return f"{parsed.scheme}://{parsed.netloc}/"
    return None


def _utc_timestamp(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)



def _service_logins(db: Session, user: User, service: ClientApplication | None = None) -> dict[str, datetime | None]:
    query = select(UserSessionClient.client_application_id, func.max(UserSessionClient.last_login_at)).join(
        UserSession, UserSession.id == UserSessionClient.user_session_id,
    ).where(UserSession.user_id == user.id)
    if service is not None:
        query = query.where(UserSessionClient.client_application_id == service.id)
    rows = db.execute(query.group_by(UserSessionClient.client_application_id))
    return {service_id: at for service_id, at in rows}


def _service_history(consent: UserConsent | None, first_seen_at: datetime | None, last_login_at: datetime | None) -> dict:
    last_login_at = _utc_timestamp(last_login_at)
    revoked_at = _utc_timestamp(consent.revoked_at) if consent else None
    return {
        "consent": consent,
        "first_seen_at": _utc_timestamp(first_seen_at),
        "last_login_at": last_login_at,
        "granted_at": _utc_timestamp(consent.granted_at) if consent and not revoked_at else None,
        "revoked_at": revoked_at,
        "login_after_revoke": bool(last_login_at and revoked_at and last_login_at > revoked_at),
    }



def _has_access_evidence(db: Session, user: User, service: ClientApplication, revoked_at: datetime | None) -> bool:
    # Direct sign-in can leave revocable access without a saved consent, even after a previous withdrawal.
    now = utcnow()
    renewal = select(RefreshToken.id).where(
        RefreshToken.user_id == user.id, RefreshToken.client_id == service.client_id,
        RefreshToken.revoked_at.is_(None), RefreshToken.expires_at > now,
    )
    access = select(UserSession.id).join(UserSessionClient, UserSessionClient.user_session_id == UserSession.id).where(
        UserSession.user_id == user.id, UserSessionClient.client_application_id == service.id,
        UserSession.revoked_at.is_(None), UserSession.access_expires_at > now,
    )
    if revoked_at:
        access = access.where(UserSessionClient.last_login_at > revoked_at)
    return bool(db.scalar(select(or_(renewal.exists(), access.exists()))))



def service_access_details(db: Session, user: User, service: ClientApplication) -> dict:
    membership = db.get(ApplicationUser, (service.id, user.id))
    consent = db.get(UserConsent, (user.id, service.id))
    history = _service_history(
        consent, membership.first_seen_at if membership else None,
        _service_logins(db, user, service).get(service.id),
    )
    can_revoke = bool(history["granted_at"]) or _has_access_evidence(db, user, service, history["revoked_at"])
    return {**history, "can_revoke": can_revoke}



def account_services(db: Session, user: User) -> list[dict[str, object]]:
    consents = {row.client_application_id: row for row in db.scalars(select(UserConsent).where(UserConsent.user_id == user.id))}
    memberships = {client_id: first_seen_at for client_id, first_seen_at in db.execute(select(ApplicationUser.client_application_id, ApplicationUser.first_seen_at).where(ApplicationUser.user_id == user.id)).all()}
    last_logins = _service_logins(db, user)
    clients = db.scalars(select(ClientApplication).where(or_(
        ClientApplication.id.in_(set(memberships) | set(consents)),
        ClientApplication.is_active.is_(True) & ClientApplication.show_on_login.is_(True),
    )).order_by(ClientApplication.login_order, ClientApplication.client_id)).all()
    return [
        {"client": client, "url": service_origin(client),
         **_service_history(consents.get(client.id), memberships.get(client.id), last_logins.get(client.id))}
        for client in clients
    ]


def browser_description(raw: str | None) -> str:
    if not raw:
        return ""
    browser = next((label for token, label in [("Edg/", "Edge"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("Safari/", "Safari")] if token in raw), None)
    if not browser:
        return raw[:120]
    platform = next((label for token, label in [("Android", "Android"), ("iPhone", "iOS"), ("iPad", "iPadOS"), ("Windows NT", "Windows"), ("Macintosh", "macOS"), ("Linux", "Linux")] if token in raw), None)
    return " · ".join(item for item in (browser, platform) if item)
