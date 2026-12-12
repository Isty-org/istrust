"""Email proof and consent; the caller owns the transaction and session gates."""
from __future__ import annotations






from datetime import timedelta

from fastapi import HTTPException, Request
from pydantic import EmailStr, TypeAdapter, ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.config import get_settings
from app.localization import current_locale
from app.operator_runtime import enabled
from app.models import OneTimeToken, User
from app.services.credential_digests import matches_otp_digest, otp_digest, token_digest, token_digests
from app.security import hash_token, normalize_email, random_token, short_code, utcnow
from app.services.mail_outbox import enqueue_system_mail_event
from app.services.one_time_tokens import create_one_time_token, is_one_time_token_active
from app.services.otp_proof import check_delivery_rate, code_material, fresh_code
from app.services.device_sessions import lock_destination_owner
from app.services.registration import auth_method_enabled
from app.services import registration_documents
from app.services.registration_ownership import confirm_email_owner, email_target, separate_subject, validate_target
from app.services.ui_auth_context import browser_binding, continuation, EXPIRED
from app.settings_store import get_setting

PURPOSE = "ui_email_login"
INVALID_CODE = "Код не принят. Проверьте его или запросите новый."


def require_email_method(db: Session) -> None:
    if not auth_method_enabled(db, "email_otp"):
        raise HTTPException(403, "Этот способ входа сейчас недоступен")


def start_email_login(db: Session, request: Request, context: OneTimeToken, email: str) -> str:
    require_email_method(db)
    try:
        address = normalize_email(str(TypeAdapter(EmailStr).validate_python(email.strip())))
    except ValidationError as exc:
        raise HTTPException(400, "Проверьте адрес или номер") from exc
    if not address:
        raise HTTPException(400, "Проверьте адрес или номер")
    owner = lock_destination_owner(db, "email", address)
    publication = None if context.extra.get("regional_login_only") else registration_documents.available_for_registration(db)
    documents = context.extra.get("regional_documents") or publication
    undisclosed = publication is None and (owner is None or separate_subject(db, request, owner))
    value = create_one_time_token(
        db=db, purpose=PURPOSE, destination="" if undisclosed else address, ttl_seconds=get_settings().otp_ttl_seconds,
        extra={"browser": browser_binding(request), "next": continuation(context), **email_target(None if undisclosed else owner),
               "locale": context.extra["locale"],
               **({"regional_documents": documents} if documents and publication else {}),
               **({"hide_destination": True} if publication is None else {}),
               "client_id": (context.extra.get("oauth") or {}).get("client_id")},
    )
    db.flush()
    row = db.execute(select(OneTimeToken).where(OneTimeToken.token_hash.in_(token_digests(value)))).scalar_one()
    if publication is not None:
        send_code(db, row)
    else:
        _send_existing_only(db, row, address)
    context.consumed_at = utcnow()
    if not undisclosed:
        record_audit(db, action="ui.email.request", status="success", request=request)
    return value


def load_email_login(db: Session, request: Request, value: str) -> OneTimeToken:
    query = select(OneTimeToken).where(
        OneTimeToken.purpose == PURPOSE, OneTimeToken.token_hash.in_(token_digests(value)),
    )
    address = db.scalar(query.with_only_columns(OneTimeToken.destination))
    lock_destination_owner(db, "email", address)
    row = db.scalar(query.with_for_update().execution_options(populate_existing=True))
    if (not row or not is_one_time_token_active(row)
        or row.extra.get("browser") != browser_binding(request)
        or row.attempts >= get_settings().one_time_token_max_attempts):
        raise HTTPException(400, EXPIRED)
    require_email_method(db)

    from app.services.oauth_authorization import authorization_from_next
    authorization_from_next(db, row.extra.get("next", "/ui/profile"))
    return row


def _code_material(row: OneTimeToken, delivery_id: str, code: str) -> str:
    return code_material(purpose=PURPOSE, destination=row.destination, attempt_hash=row.token_hash,
                       generation=delivery_id, code=code)


def send_code(db: Session, row: OneTimeToken) -> None:
    """A separate delivery token revokes queued mail when the code is replaced/proved."""
    check_delivery_rate(row.destination, "email")
    previous = row.extra.get("delivery_id")
    # Keep only the generation-bound digests for this attempt. A second resend
    # must not revive the first message, even if the generator repeats its digits.
    retired = dict(row.extra.get("retired_codes", {}))
    if previous:
        retired[previous] = row.extra["code_hash"]
    code = fresh_code(short_code(6), lambda candidate: any(
        matches_otp_digest(_code_material(row, generation, candidate), digest)
        for generation, digest in retired.items()
    ))
    if previous:
        delivery = db.get(OneTimeToken, previous)
        if delivery:
            delivery.consumed_at = utcnow()
    delivery = OneTimeToken(
        purpose="ui_email_delivery", destination=row.destination,
        token_hash=token_digest(random_token(32)), expires_at=row.expires_at,
    )
    db.add(delivery)
    db.flush()
    row.extra = {**row.extra, "code_hash": otp_digest(_code_material(row, delivery.id, code)),
                 "sent_at": utcnow().isoformat(), "delivery_id": delivery.id,
                 "retired_codes": retired}
    try:
        enqueue_system_mail_event(
            db, to_user_id=None, event_key="email_otp", locale=row.extra["locale"],
            values={"code": code}, token=delivery, auth_client_id=row.extra.get("client_id"),
        )
        db.flush()
    except Exception as exc:
        # The caller rolls back the generation change and the outbox together.
        raise HTTPException(503, "Не удалось начать подтверждение. Попробуйте позже.") from exc


def _send_existing_only(db: Session, row: OneTimeToken, address: str) -> None:
    """Expose the same response for returning accounts, absent recipients and unavailable delivery."""
    try:
        with db.begin_nested():
            if row.destination and (owner := lock_destination_owner(db, "email", row.destination)) and owner.is_active:
                send_code(db, row)
                return
            if address:
                check_delivery_rate(address, "email")
    except HTTPException as exc:
        if exc.status_code not in {429, 503}:
            raise
    row.extra = {**row.extra, "sent_at": utcnow().isoformat()}


def resend_code(db: Session, row: OneTimeToken) -> bool:
    from datetime import datetime
    if row.extra.get("proved") or utcnow() < datetime.fromisoformat(row.extra["sent_at"]) + timedelta(seconds=60):
        return False
    if row.extra.get("hide_destination") or registration_documents.available_for_registration(db) is None:
        row.extra = {**row.extra, "hide_destination": True}
        _send_existing_only(db, row, row.destination)
    else:
        send_code(db, row)
    return True


def prove_email(db: Session, row: OneTimeToken, code: str, request: Request) -> bool:
    if row.extra.get("proved"):
        return True
    generation = row.extra.get("delivery_id")
    if not generation or not matches_otp_digest(
        _code_material(row, generation, code.strip()), row.extra.get("code_hash", "")
    ):
        row.attempts += 1
        if row.attempts >= get_settings().one_time_token_max_attempts:
            row.consumed_at = utcnow()
            delivery = db.get(OneTimeToken, row.extra.get("delivery_id"))
            if delivery:
                delivery.consumed_at = utcnow()
        if row.destination:
            record_audit(db, action="ui.email.proof", status="failed", request=request)
        return False
    values = {**row.extra, "proved": True}
    values.pop("code_hash", None)
    values.pop("retired_codes", None)
    row.extra = values
    delivery = db.get(OneTimeToken, row.extra["delivery_id"])
    if delivery:
        delivery.consumed_at = utcnow()
    return True


def find_email_user(db: Session, row: OneTimeToken) -> User | None:
    user = db.scalar(select(User).where(User.normalized_email == row.destination)
                     .with_for_update().execution_options(populate_existing=True))
    if user and not user.is_active:
        raise HTTPException(403, "Вход в эту учётную запись сейчас недоступен")
    validate_target(row, user)
    return user


def needs_registration(db: Session, request: Request, row: OneTimeToken, *, regional: bool = False) -> bool:
    user = find_email_user(db, row)
    return user is None or (separate_subject(db, request, user) and (
        regional or get_setting(db, "require_personal_data_consent", True)
    ))


def adopt_email_proof(db: Session, request: Request, source: OneTimeToken, next_path: str) -> str:
    """Continue an older hosted OTP form through the same consent boundary."""
    from app.services.ui_navigation import safe_next
    publication = registration_documents.for_registration(db)
    value = create_one_time_token(
        db=db, purpose=PURPOSE, destination=source.destination,
        ttl_seconds=max(1, int((source.expires_at.replace(tzinfo=None) - utcnow()).total_seconds())),
        extra={"browser": browser_binding(request), "proved": True,
               **{key: source.extra[key] for key in ("email_subject", "proof_region") if key in source.extra},
               "locale": current_locale(request), "regional_documents": publication,
               "next": safe_next(next_path), "client_id": source.extra.get("client_id")},
    )
    return value


def finish_email_login(
    db: Session, row: OneTimeToken, request: Request, *, consent: bool,
    display_name: str | None = None, password: str | None = None, documents_version: str | None = None,
) -> User:
    if not row.extra.get("proved"):
        raise HTTPException(400, INVALID_CODE)
    user = find_email_user(db, row)
    replacing = user is not None and separate_subject(db, request, user)
    if user is None or replacing:
        if row.extra.get("hide_destination"):
            raise HTTPException(403, "Регистрация сейчас недоступна")

        from app.services.account_profile import normalize_display_name
        name = normalize_display_name(display_name)
        if not get_setting(db, "allow_registration", True):
            raise HTTPException(403, "Регистрация сейчас недоступна")
        captured = row.extra.get("regional_documents")
        documents = registration_documents.for_registration(db, captured)
        if captured is None and not enabled("legal"):
            # A legacy in-flight proof can resume from a form displaying the published snapshot.
            row.extra = {**row.extra, "regional_documents": documents, "locale": current_locale(request)}
            raise HTTPException(409, registration_documents.STALE)
        requires_consent = get_setting(db, "require_personal_data_consent", True)
        if requires_consent and not consent:
            raise HTTPException(400, "Нужно подтвердить согласие на обработку персональных данных")
        registration_documents.check_version(db, documents, documents_version)

        password_hash = None
        if password:
            from app.services.password_assignment import new_password_hash
            if not auth_method_enabled(db, "password"):
                raise HTTPException(403, "Регистрация с паролем недоступна")
            password_hash = new_password_hash(password, email=row.destination)
        try:
            with db.begin_nested():
                if user is None:
                    user = User(display_name=name, email=row.destination, normalized_email=row.destination,
                                email_verified=True, phone_verified=False, password_hash=password_hash)
                    db.add(user)
                else:
                    user = confirm_email_owner(db, request, user, row, registering=True)
                    user.display_name = name
                    user.password_hash = password_hash
                db.flush()
                registration_documents.add_registration_receipt(db, user.id, documents,
                    language=row.extra.get("locale", current_locale(request)),
                    consent=bool(requires_consent and consent and captured is not None))
                db.flush()
                created = True
        except IntegrityError as exc:
            if replacing:
                raise HTTPException(409, "Начните вход заново") from exc
            user = find_email_user(db, row)
            if user is None or not user.email_verified or user.ownership_state != "verified":
                raise HTTPException(409, "Начните вход заново") from exc
            created = False
        if created:
            record_audit(db, action="ui.email.registration", status="success", request=request,
                         actor_user_id=user.id, metadata={"personal_data_consent": consent})
    else:
        user = confirm_email_owner(db, request, user, row)
    if not user.is_active:
        raise HTTPException(403, "Вход в эту учётную запись сейчас недоступен")
    user.email_verified = True
    row.user_id = user.id
    row.consumed_at = utcnow()
    record_audit(db, action="ui.email.confirm", status="success", request=request, actor_user_id=user.id)
    return user


def restart_path(db: Session, request: Request, value: str) -> str:
    """An expired proof may retain navigation, while granting no authentication."""
    from urllib.parse import urlencode
    from app.services.ui_navigation import safe_next
    row = db.scalar(select(OneTimeToken).where(
        OneTimeToken.purpose == PURPOSE, OneTimeToken.token_hash.in_(token_digests(value)),
    ))
    if not row or row.extra.get("browser") != browser_binding(request):
        return "/ui/login"
    next_path = safe_next(row.extra.get("next"))
    return next_path if next_path.startswith("/oauth/authorize?") else "/ui/login?" + urlencode({"next": next_path})



def completed_email_continuation(db: Session, request: Request, value: str) -> str | None:
    """Read an own completed outcome; the existing browser session authenticates it."""
    from app.security import is_expired
    from app.services.device_sessions import browser_session
    from app.services.oauth_authorization import authorization_from_next
    from app.services.ui_navigation import safe_next

    identity, browser = request.session.get("user_id"), request.session.get("auth_browser")
    if not isinstance(identity, str) or not isinstance(browser, str):
        return None
    owner = db.get(User, identity)
    if not owner or not owner.is_active or not browser_session(db, request, owner):
        return None
    row = db.scalar(select(OneTimeToken).where(
        OneTimeToken.purpose == PURPOSE, OneTimeToken.token_hash.in_(token_digests(value)),
        OneTimeToken.user_id == owner.id, OneTimeToken.consumed_at.is_not(None),
    ))
    if not row or not row.extra.get("proved") or row.extra.get("browser") != hash_token(browser):
        return None
    if is_expired(row.expires_at):
        return "/ui"
    next_path = safe_next(row.extra.get("next"))
    try:
        authorization_from_next(db, next_path)
    except HTTPException:
        return "/ui"
    return next_path
