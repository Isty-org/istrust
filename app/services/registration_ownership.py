"""Bind personal sign-up choices to the browser that made them and proved the address."""

from __future__ import annotations

import json

from fastapi import HTTPException, Request
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.config import get_settings
from app.models import ClientAdminAssignment, OneTimeToken, User, UserConsent
from app.services.credential_digests import token_digests
from app.security import normalize_email, utcnow
from app.services.one_time_tokens import create_one_time_token
from app.services.ui_auth_context import browser_binding

INTENT = "registration_intent"
INVALID_PROOF = "Ссылка или код недействительны"


def email_target(user: User | None) -> dict[str, str | None]:
    return {"email_subject": user.id if user else None, "proof_region": get_settings().account_region}


def validate_target(proof: OneTimeToken, user: User | None) -> None:
    """A proof for a released address cannot activate a different account."""
    target = email_target(user)
    if (proof.user_id and proof.user_id != target["email_subject"]) or (
        "email_subject" in proof.extra and any(proof.extra.get(k) != v for k, v in target.items())
    ):
        raise HTTPException(400, INVALID_PROOF)
    if user and (not user.is_active or not user.normalized_email
                 or normalize_email(proof.destination) != user.normalized_email):
        raise HTTPException(400, INVALID_PROOF)


def _intent_key(request: Request, user: User) -> str:
    return json.dumps([
        INTENT, browser_binding(request), get_settings().account_region, user.id,
        user.normalized_email, user.password_hash, user.phone, user.username, user.display_name,
    ], separators=(",", ":"))


def remember_registration(db: Session, request: Request | None, user: User) -> None:
    if request is None or "session" not in getattr(request, "scope", {}):
        return
    create_one_time_token(
        db=db, purpose=INTENT, destination=user.normalized_email or "", user_id=user.id,
        ttl_seconds=24 * 3600, token=_intent_key(request, user),
    )


def separate_subject(db: Session, request: Request | None, user: User) -> bool:
    if user.ownership_state != "pending":
        return False
    if request is None or "session" not in getattr(request, "scope", {}):
        return True
    return db.scalar(select(OneTimeToken.id).where(
        OneTimeToken.user_id == user.id, OneTimeToken.purpose == INTENT,
        OneTimeToken.destination == user.normalized_email, OneTimeToken.consumed_at.is_(None),
        OneTimeToken.expires_at > utcnow(), OneTimeToken.token_hash.in_(token_digests(_intent_key(request, user))),
    ).limit(1)) is None


def isolate_access(db: Session, user: User) -> None:
    """Never let a previous grant or session follow a change of ownership."""
    from app.services.credential_revocation import revoke_account_access
    revoke_account_access(db, user.id)
    db.execute(update(UserConsent).where(
        UserConsent.user_id == user.id, UserConsent.revoked_at.is_(None),
    ).values(revoked_at=utcnow()))


def _retire_pending(db: Session, user: User, request: Request | None) -> None:
    if (user.role != "user" or user.is_superuser or user.provisioned_by_client or user.must_change_password
            or db.scalar(select(ClientAdminAssignment.user_id).where(
                ClientAdminAssignment.user_id == user.id).limit(1))):
        raise HTTPException(409, "Нужна проверка учётной записи")
    isolate_access(db, user)
    user.ownership_state = "isolated"
    user.is_active = user.email_verified = False
    user.email = user.normalized_email = user.password_hash = None
    db.flush()
    record_audit(db, action="auth.registration.isolate", status="success", request=request,
                 actor_user_id=user.id)


def confirm_email_owner(db: Session, request: Request | None, user: User, proof: OneTimeToken, *,
                        registering: bool = False) -> User:
    """Requires the locked subject and a successfully validated email proof."""
    validate_target(proof, user)
    if user.ownership_state in {"legacy", "isolated"} or (
        user.ownership_state == "manual" and not user.email_verified
    ):
        raise HTTPException(409, "Нужна проверка учётной записи")
    if separate_subject(db, request, user):
        from app.services import registration_documents
        from app.localization import current_locale
        documents = None if registering else registration_documents.automatic_registration(db)
        if not registering and documents is None:
            raise HTTPException(409, registration_documents.EXPLICIT_REGISTRATION)
        with db.begin_nested():
            address = user.normalized_email
            _retire_pending(db, user, request)
            user = User(email=address, normalized_email=address, email_verified=True,
                        phone_verified=False, ownership_state="verified")
            db.add(user)
            db.flush()
            if documents:
                registration_documents.add_registration_receipt(db, user.id, documents,
                    language=current_locale(request), consent=False)
    elif user.ownership_state in {"pending", "recovery"}:
        db.execute(update(OneTimeToken).where(
            OneTimeToken.user_id == user.id, OneTimeToken.purpose.in_((INTENT, "email_verify")),
            OneTimeToken.consumed_at.is_(None),
        ).values(consumed_at=utcnow()))
        user.ownership_state = "verified"
    user.email_verified = True
    return user
