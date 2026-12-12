"""Current delegated permissions and monotonic revocation versions."""

from collections.abc import Mapping

from fastapi import HTTPException, Request
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.models import ApplicationUser, AuthCode, ClientApplication, RefreshToken, User, UserConsent
from app.security import utcnow
from app.services.oauth_scopes import valid_scope_tokens


def owned_service(db: Session, user: User, client_application_id: str) -> ClientApplication:
    client = db.get(ClientApplication, client_application_id)
    if not client or not (db.get(ApplicationUser, (client_application_id, user.id))
                          or db.get(UserConsent, (user.id, client_application_id))):
        raise HTTPException(404, "Сервис не найден")
    return client


def access_version(db: Session, user_id: str, client_id: str) -> int:
    value = db.scalar(select(UserConsent.access_version).join(
        ClientApplication, ClientApplication.id == UserConsent.client_application_id,
    ).where(UserConsent.user_id == user_id, ClientApplication.client_id == client_id))
    return value if value is not None else 0


def access_version_matches(db: Session, user_id: str, client_id: str, claimed: object = 0) -> bool:
    return (isinstance(claimed, int) and not isinstance(claimed, bool) and claimed >= 0
            and claimed == access_version(db, user_id, client_id))


def access_token_is_current(db: Session, payload: Mapping[str, object]) -> bool:
    subject = payload.get("sub")
    if not isinstance(subject, str):
        return False
    if subject.startswith("client:"):
        return True
    audience = payload.get("aud")
    audiences = [audience] if isinstance(audience, str) else audience
    return bool(isinstance(audiences, list) and audiences and all(
        isinstance(client_id, str) and access_version_matches(db, subject, client_id, payload.get("access_version", 0))
        for client_id in audiences
    ))


def matching_consent(db: Session, user: User, client: ClientApplication, scopes: list[str]) -> UserConsent | None:
    row = db.get(UserConsent, (user.id, client.id), populate_existing=True)
    if (row and row.granted_at and row.revoked_at is None and valid_scope_tokens(row.scopes)
            and valid_scope_tokens(scopes) and set(row.scopes) == set(scopes)):
        return row
    return None


def _locked_consent(db: Session, user: User, client: ClientApplication) -> UserConsent:
    query = select(UserConsent).where(UserConsent.user_id == user.id, UserConsent.client_application_id == client.id).with_for_update().execution_options(populate_existing=True)
    row = db.scalar(query)
    if row is not None:
        return row
    try:
        with db.begin_nested():
            row = UserConsent(user_id=user.id, client_application_id=client.id, scopes=[], access_version=0)
            db.add(row)
            db.flush()
        return row
    except IntegrityError:
        row = db.scalar(query)
        if row is None:
            raise
        return row


def grant_consent(db: Session, user: User, client: ClientApplication, scopes: list[str], request: Request | None) -> UserConsent:
    row = _locked_consent(db, user, client)
    if (row.granted_at and row.revoked_at is None
            and (not valid_scope_tokens(row.scopes) or set(row.scopes).difference(scopes))):
        # A replacement consent must not leave earlier, broader credentials usable.
        _withdraw_grants(db, user, client, row)
    row.scopes = sorted(set(scopes))
    row.granted_at = utcnow()
    row.revoked_at = None
    record_audit(db, action="oauth.consent.grant", status="success", request=request,
                 actor_user_id=user.id, metadata={"client_id": client.client_id, "scopes": row.scopes})
    return row


def _withdraw_grants(db: Session, user: User, client: ClientApplication, row: UserConsent) -> None:
    now = utcnow()
    row.access_version += 1
    row.revoked_at = now
    db.flush()
    db.execute(update(RefreshToken).where(RefreshToken.user_id == user.id, RefreshToken.client_id == client.client_id,
        RefreshToken.revoked_at.is_(None)).values(revoked_at=now))
    db.execute(update(AuthCode).where(AuthCode.user_id == user.id, AuthCode.client_id == client.client_id,
        AuthCode.consumed_at.is_(None)).values(consumed_at=now))


def revoke_consent(db: Session, user: User, client: ClientApplication, request: Request | None) -> None:
    _withdraw_grants(db, user, client, _locked_consent(db, user, client))
    record_audit(db, action="ui.service.revoke", status="success", request=request,
                 actor_user_id=user.id, metadata={"client_id": client.client_id})
