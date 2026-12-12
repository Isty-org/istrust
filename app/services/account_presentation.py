
"""Read-only account views over canonical identities, factors and memberships."""

from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

from fastapi import HTTPException
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.backup_codes import backup_code_policy, backup_code_status
from app.models import ApplicationUser, ClientApplication, MfaFactor, User, UserConsent, UserSession, UserSessionClient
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



def account_services(db: Session, user: User) -> list[dict[str, object]]:
    consents = {row.client_application_id: row for row in db.scalars(select(UserConsent).where(UserConsent.user_id == user.id))}
    memberships = {client_id: first_seen_at for client_id, first_seen_at in db.execute(select(ApplicationUser.client_application_id, ApplicationUser.first_seen_at).where(ApplicationUser.user_id == user.id)).all()}
    last_logins = {client_id: at for client_id, at in db.execute(select(UserSessionClient.client_application_id,
        func.max(UserSessionClient.last_login_at)).join(UserSession,
        UserSession.id == UserSessionClient.user_session_id).where(UserSession.user_id == user.id)
        .group_by(UserSessionClient.client_application_id)).all()}
    clients = db.scalars(select(ClientApplication).where(or_(
        ClientApplication.id.in_(set(memberships) | set(consents)),
        ClientApplication.is_active.is_(True) & ClientApplication.show_on_login.is_(True),
    )).order_by(ClientApplication.login_order, ClientApplication.client_id)).all()
    services: list[dict[str, object]] = []
    for client in clients:
        consent = consents.get(client.id)
        services.append({"client": client, "first_seen_at": _utc_timestamp(memberships.get(client.id)),
            "last_login_at": _utc_timestamp(last_logins.get(client.id)), "url": service_origin(client),
            "consent": consent, "granted_at": _utc_timestamp(consent.granted_at)
                if consent and consent.revoked_at is None else None})
    return services


def browser_description(raw: str | None) -> str:
    if not raw:
        return ""
    browser = next((label for token, label in [("Edg/", "Edge"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("Safari/", "Safari")] if token in raw), None)
    if not browser:
        return raw[:120]
    platform = next((label for token, label in [("Android", "Android"), ("iPhone", "iOS"), ("iPad", "iPadOS"), ("Windows NT", "Windows"), ("Macintosh", "macOS"), ("Linux", "Linux")] if token in raw), None)
    return " · ".join(item for item in (browser, platform) if item)
