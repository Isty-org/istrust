
from __future__ import annotations












import json
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import client_ip, record_audit, user_agent
from app.backup_codes import (
    active_backup_code_count,
    backup_code_policy,
    backup_code_status as build_backup_code_status,
    consume_backup_code,
    generate_backup_code_set,
    revoke_unused_backup_codes,
)
from app.config import get_settings
from app.db import get_db
from app.deps import get_account_identity, get_current_user
from app.localization import current_locale
from app.models import ClientApplication, MfaFactor, OneTimeToken, User
from app.schemas import (
    AccountIdentityOut,
    BackupCodesGenerateRequest,
    BackupCodesGenerateResponse,
    BackupCodesRevokeRequest,
    BackupCodesRevokeResponse,
    BackupCodesStatusResponse,
    EmailVerificationRequest,
    LoginRequest,
    LoginResponse,
    MagicLinkConfirmRequest,
    MagicLinkRequest,
    MfaConfirmationRequest,
    MfaLoginVerifyRequest,
    MfaTotpConfirmRequest,
    MfaTotpSetupResponse,
    OtpConfirmRequest,
    OtpRequest,
    PasswordChangeRequest,
    PasswordResetConfirmRequest,
    PasswordResetRequest,
    RefreshRequest,
    RegisterRequest,
    TokenResponse,
    UserOut,
    UserWithBackupCodesOut,
    WebAuthnCredentialOut,
    WebAuthnCredentialUpdateRequest,
    WebAuthnLoginOptionsRequest,
    WebAuthnLoginVerifyRequest,
    WebAuthnOptionsResponse,
    WebAuthnRegisterOptionsRequest,
    WebAuthnRegisterVerifyRequest,
)
from app.services.credential_digests import token_digests
from app.security import (
    normalize_email,
    normalize_phone,
    utcnow,
    verify_user_password,
)
from app.services.recovery import (
    confirm_password_reset,
    request_email_verification,
    request_magic_link,
    request_otp as request_otp_service,
    request_password_reset,
)
from app.services.client_grants import authenticate_client, direct_binding
from app.services.auth_tokens import (
    RefreshFailure,
    issue_token_pair as _issue_token_pair,
    revoke_refresh_token,
    rotate_refresh_token,
)
from app.services.oauth_authorization import bound_scopes, parse_scope, requested_scopes
from app.services.oidc_claims import account_identity
from app.services.login_policy import (
    LoginDenial,
    authenticate_password,
    first_factor_binding,
    first_factor_is_current,
)
from app.services.ui_identity import find_user_by_identifier
from app.services import mfa_writes
from app.services.password_assignment import new_password_hash
from app.services.mfa_notifications import notify_backup_code_used, notify_mfa_factor_changed
from app.services.one_time_tokens import (
    consume_one_time_token as consume_one_time_token_service,
    create_one_time_token as create_one_time_token_service,
    is_one_time_token_active as is_one_time_token_active_service,
    reject_one_time_token_attempt as reject_one_time_token_attempt_service,
)
from app.services.registration_ownership import confirm_email_owner, validate_target
from app.services import registration_documents
from app.services.registration import (
    create_implicit_account,
    RegistrationInput,
    auth_method_enabled,
    register_user,
)
from app.settings_store import get_setting
from app.webauthn import (
    build_authentication_options,
    verify_authentication,
    verify_registration,
    webauthn_policy,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
settings = get_settings()


async def _validate_json_scope(request: Request) -> None:
    """FastAPI has already decoded the body and collapsed duplicate object keys."""
    if "scope" in request.query_params:
        raise HTTPException(400, "invalid_scope")
    try:
        data = await request.json()
    except ValueError:
        return  # FastAPI handles malformed or non-JSON request bodies.
    if not isinstance(data, dict) or "scope" not in data:
        return
    count = json.loads(await request.body(), object_pairs_hook=lambda pairs: sum(key == "scope" for key, _ in pairs))
    if count != 1 or parse_scope(data["scope"]) is None:
        raise HTTPException(400, "invalid_scope")


def _get_client(db: Session, client_id: str | None, request: Request) -> ClientApplication:
    return authenticate_client(db, request, client_id, channel="direct").client


def _requested_scopes(
    client: ClientApplication, scope: str | None, *, allow_service_scopes: bool = False
) -> list[str]:
    return requested_scopes(client, scope, allow_service_scopes=allow_service_scopes)


def _auth_method_enabled(db: Session, method: str) -> bool:
    return auth_method_enabled(db, method)



def _mfa_login_response(
    db: Session, user: User, client: ClientApplication, request: Request,
    scopes: list[str], *, client_id_explicit: bool, first_factor: str,
) -> LoginResponse | None:
    """A proved first factor cannot bypass mandatory MFA or account gates."""
    if not user.is_active:
        raise HTTPException(status_code=401, detail="Пользователь не найден")
    if user.must_change_password:
        raise HTTPException(status_code=403, detail="Сначала смените временный пароль")
    if not user.mfa_required:
        return None
    challenge = _create_one_time_token(
        db=db, purpose="mfa_login", destination=user.id, ttl_seconds=300, user_id=user.id,
        extra={"client_id": client.client_id, "client_id_explicit": client_id_explicit,
               "scope": " ".join(scopes), "direct_binding": direct_binding(client),
               **first_factor_binding(user, first_factor)},
    )
    record_audit(db, action="auth.login.mfa_required", status="success", request=request, actor_user_id=user.id)
    db.commit()
    return LoginResponse(mfa_required=True, challenge_token=challenge, token_type=None)


def _resolve_challenge_client(
    db: Session, requested_client_id: str | None, extra: dict[str, object], request: Request
) -> tuple[ClientApplication, bool]:
    saved_client_id = str(extra.get("client_id") or settings.default_client_id)
    if requested_client_id and requested_client_id != saved_client_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Приложение входа не совпадает с запросом")
    client = _get_client(db, requested_client_id or saved_client_id, request)
    if extra.get("direct_binding") != direct_binding(client):
        raise HTTPException(400, "Начните вход заново")
    explicit = bool(extra.get("client_id_explicit")) or bool(requested_client_id)
    return client, explicit


def _create_one_time_token(
    *,
    db: Session,
    purpose: str,
    destination: str,
    ttl_seconds: int,
    user_id: str | None = None,
    token: str | None = None,
    extra: dict[str, object] | None = None,
) -> str:
    return create_one_time_token_service(
        db=db,
        purpose=purpose,
        destination=destination,
        ttl_seconds=ttl_seconds,
        user_id=user_id,
        token=token,
        extra=extra,
    )


def _consume_one_time_token(db: Session, purpose: str, token: str) -> OneTimeToken:
    row = consume_one_time_token_service(db, purpose, token)
    if row is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Недействительный или истёкший код")
    return row


def _is_one_time_token_active(row: OneTimeToken) -> bool:
    return is_one_time_token_active_service(row)


def _reject_one_time_token_attempt(
    db: Session,
    row: OneTimeToken,
    *,
    request: Request,
    action: str,
    actor_user_id: str | None = None,
) -> None:
    reject_one_time_token_attempt_service(
        db,
        row,
        request=request,
        action=action,
        actor_user_id=actor_user_id,
        max_attempts=settings.one_time_token_max_attempts,
    )


def _ensure_password_login_allowed(db: Session) -> None:
    if not _auth_method_enabled(db, "password"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Логин по паролю отключён")


def _ensure_webauthn_allowed(db: Session) -> None:
    if not _auth_method_enabled(db, "webauthn_passkeys_adapter"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Passkeys/WebAuthn отключены")


def _webauthn_credential_out(factor: MfaFactor) -> WebAuthnCredentialOut:
    credential = factor.credential or {}
    return WebAuthnCredentialOut(
        id=factor.id,
        name=factor.name,
        credential_id=factor.public_id,
        transports=list(credential.get("transports") or []),
        aaguid=credential.get("aaguid"),
        backup_eligible=credential.get("backup_eligible"),
        backup_state=credential.get("backup_state"),
        user_verified_required=bool(credential.get("user_verified_required", True)),
        created_at=factor.created_at,
        last_used_at=factor.last_used_at,
    )


@router.post("/mfa/confirmation")
def confirm_mfa_write(
    payload: MfaConfirmationRequest, request: Request, response: Response,
    current_user: Annotated[User, Depends(mfa_writes.api_owner)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str | int]:

    value = mfa_writes.issue_confirmation(db, request, current_user, payload.current_password, payload.mfa_code)
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    return {"confirmation_token": value, "expires_in": mfa_writes.WINDOW_SECONDS}


def _ensure_backup_code_reauth(
    *,
    db: Session,
    request: Request,
    user: User,
    current_password: str | None,
    mfa_code: str | None,
) -> None:
    if request.headers.get(mfa_writes.PROOF_HEADER):
        mfa_writes.require_api_confirmation(db, request, user)
    elif not mfa_writes.verify_existing_method(db, user, current_password, mfa_code):
        raise HTTPException(403, mfa_writes.DENIED)


def _notify_backup_code_used(db: Session, user: User, request: Request | None = None) -> None:
    notify_backup_code_used(
        user, db=db, language=current_locale(request)
    )


def _notify_mfa_factor_changed(db: Session, user: User, action_text: str, request: Request | None = None) -> None:
    notify_mfa_factor_changed(
        user, action_text, db=db, language=current_locale(request)
    )


@router.get("/registration-documents")
def registration_publication(request: Request, db: Annotated[Session, Depends(get_db)]) -> JSONResponse:
    documents = registration_documents.for_registration(db)
    return JSONResponse({"documents": documents, "documents_version": registration_documents.version(documents),
                         "links": registration_documents.document_links(current_locale(request)),
                         "require_consent": bool(get_setting(db, "require_personal_data_consent", True))},
                        headers={"Cache-Control": "no-store"})


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED,
             responses={202: {"description": "Email registration request accepted", "model": dict[str, str]}})
def register(payload: RegisterRequest, request: Request, db: Annotated[Session, Depends(get_db)]) -> User | JSONResponse:
    user = register_user(
        db,
        RegistrationInput(
            email=payload.email,
            display_name=payload.display_name,
            phone=payload.phone,
            username=payload.username,
            password=payload.password,
            client_id=payload.client_id,
            consent_personal_data=payload.consent_personal_data,
            documents_version=payload.documents_version,
        ),
        request,
        audit_action="user.register",
    )
    db.commit()
    if payload.email:
        return JSONResponse({"status": "accepted"}, status_code=202, headers={"Cache-Control": "no-store"})
    assert user is not None
    db.refresh(user)
    return user


@router.post("/login", response_model=LoginResponse, dependencies=[Depends(_validate_json_scope)])
def login(payload: LoginRequest, request: Request, db: Annotated[Session, Depends(get_db)]) -> LoginResponse:
    _ensure_password_login_allowed(db)
    client = _get_client(db, payload.client_id, request)
    scopes = _requested_scopes(client, payload.scope)

    user = find_user_by_identifier(db, payload.identifier)
    denial = authenticate_password(db, user, payload.password)
    if not user or denial is LoginDenial.INVALID:
        if user:
            user.failed_login_count += 1
        record_audit(
            db,
            action="auth.login",
            status="failed",
            request=request,
            actor_user_id=user.id if user else None,
            metadata={"reason": "bad_credentials"},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Неверные учётные данные")
    if denial is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=denial.value)
    if user.must_change_password:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Сначала смените временный пароль")

    mfa_response = _mfa_login_response(db, user, client, request, scopes,
                                       first_factor="password",
                                       client_id_explicit=bool(payload.client_id))
    if mfa_response is not None:
        return mfa_response

    user.failed_login_count = 0
    token_response = _issue_token_pair(
        db=db,
        user=user,
        client=client,
        request=request,
        scopes=scopes,
        membership_source="direct_auth",
        client_id_explicit=bool(payload.client_id),
    )
    record_audit(
        db,
        action="auth.login",
        status="success",
        request=request,
        actor_user_id=user.id,
        metadata={"client_id": client.client_id, "client_id_explicit": bool(payload.client_id)},
    )
    db.commit()
    return LoginResponse(**token_response.model_dump(), mfa_required=False)


@router.post("/mfa/login/verify", response_model=TokenResponse, dependencies=[Depends(_validate_json_scope)])
def verify_mfa_login(
    payload: MfaLoginVerifyRequest, request: Request, db: Annotated[Session, Depends(get_db)]
) -> TokenResponse:

    from app.services.device_sessions import lock_token_owner
    lock_token_owner(db, "mfa_login", payload.challenge_token)
    challenge = db.execute(
        select(OneTimeToken).where(
            OneTimeToken.purpose == "mfa_login",
            OneTimeToken.token_hash.in_(token_digests(payload.challenge_token)),
        ).with_for_update().execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if not challenge or not _is_one_time_token_active(challenge):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Недействительный или истёкший код")
    user = db.get(User, challenge.user_id)

    if not user or user.must_change_password or not first_factor_is_current(db, user, challenge.extra):
        challenge.consumed_at = utcnow()
        db.commit()
        raise HTTPException(401, "Попытка входа завершена. Начните вход заново.")
    client, client_id_explicit = _resolve_challenge_client(db, payload.client_id, challenge.extra, request)
    scopes = bound_scopes(client, challenge.extra.get("scope"), payload.scope)
    if payload.factor_type == "backup_code":
        policy = backup_code_policy(db)
        if not policy.enabled:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Резервные коды отключены")
        if (user.is_superuser or user.role == "admin") and not policy.allow_admin_login:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Резервные коды для администраторов отключены")
        if challenge.attempts >= settings.one_time_token_max_attempts:
            challenge.consumed_at = utcnow()
            db.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Неверный резервный код")
        code = consume_backup_code(db, user.id, payload.code, ip=client_ip(request), agent=user_agent(request))
        if not code:
            _reject_one_time_token_attempt(
                db,
                challenge,
                request=request,
                action="auth.mfa.backup_code.verify",
                actor_user_id=user.id,
            )
            db.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Неверный резервный код")
        challenge.consumed_at = utcnow()
        user.failed_login_count = 0
        token_response = _issue_token_pair(
            db=db,
            user=user,
            client=client,
            request=request,
            scopes=scopes,
            membership_source="direct_auth",
            client_id_explicit=client_id_explicit,
        )
        remaining = active_backup_code_count(db, user.id)
        record_audit(
            db,
            action="auth.mfa.backup_code.used",
            status="success",
            request=request,
            actor_user_id=user.id,
            metadata={
                "set_id": code.set_id,
                "remaining_count": remaining,
                "low_remaining": remaining <= policy.low_remaining_warning,
                "client_id": client.client_id,
                "client_id_explicit": client_id_explicit,
            },
        )
        db.commit()
        _notify_backup_code_used(db, user, request)
        return token_response
    from app.services.totp_verification import verify_confirmed_totp
    proof = verify_confirmed_totp(db, user.id, payload.code)
    if not proof.configured:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="MFA не настроена")
    if not proof.factor:
        _reject_one_time_token_attempt(
            db,
            challenge,
            request=request,
            action="auth.mfa.verify",
            actor_user_id=user.id,
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Неверный MFA-код")
    if challenge.attempts >= settings.one_time_token_max_attempts:
        challenge.consumed_at = utcnow()
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Неверный MFA-код")
    challenge.consumed_at = utcnow()
    token_response = _issue_token_pair(
        db=db,
        user=user,
        client=client,
        request=request,
        scopes=scopes,
        membership_source="direct_auth",
        client_id_explicit=client_id_explicit,
    )
    record_audit(
        db,
        action="auth.mfa.verify",
        status="success",
        request=request,
        actor_user_id=user.id,
        metadata={"client_id": client.client_id, "client_id_explicit": client_id_explicit},
    )
    db.commit()
    return token_response


@router.post("/mfa/backup-codes/generate", response_model=BackupCodesGenerateResponse)
def generate_backup_codes(
    payload: BackupCodesGenerateRequest,
    request: Request,
    current_user: Annotated[User, Depends(mfa_writes.api_owner)],
    db: Annotated[Session, Depends(get_db)],
) -> BackupCodesGenerateResponse:
    policy = backup_code_policy(db)
    if not policy.enabled:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Резервные коды отключены")
    _ensure_backup_code_reauth(
        db=db,
        request=request,
        user=current_user,
        current_password=payload.current_password,
        mfa_code=payload.mfa_code,
    )
    generated = generate_backup_code_set(db, current_user.id)
    record_audit(
        db,
        action="auth.mfa.backup_codes.generate",
        status="success",
        request=request,
        actor_user_id=current_user.id,
        metadata={
            "set_id": generated.set_id,
            "count": len(generated.codes),
            "expires_at": generated.expires_at.isoformat(),
        },
    )
    db.commit()
    return BackupCodesGenerateResponse(
        set_id=generated.set_id,
        codes=generated.codes,
        expires_at=generated.expires_at,
    )


@router.get("/mfa/backup-codes/status", response_model=BackupCodesStatusResponse)
def backup_codes_status(
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> BackupCodesStatusResponse:
    status_value = build_backup_code_status(db, current_user.id)
    return BackupCodesStatusResponse(
        created=status_value.created,
        remaining_count=status_value.remaining_count,
        total_count=status_value.total_count,
        last_generated_at=status_value.last_generated_at,
        last_used_at=status_value.last_used_at,
        expires_at=status_value.expires_at,
        low_remaining=status_value.low_remaining,
    )


@router.post("/mfa/backup-codes/revoke", response_model=BackupCodesRevokeResponse)
def revoke_backup_codes(
    payload: BackupCodesRevokeRequest,
    request: Request,
    current_user: Annotated[User, Depends(mfa_writes.api_owner)],
    db: Annotated[Session, Depends(get_db)],
) -> BackupCodesRevokeResponse:
    if not backup_code_policy(db).enabled:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Резервные коды отключены")
    _ensure_backup_code_reauth(
        db=db,
        request=request,
        user=current_user,
        current_password=payload.current_password,
        mfa_code=payload.mfa_code,
    )
    revoked_count = revoke_unused_backup_codes(db, current_user.id)
    record_audit(
        db,
        action="auth.mfa.backup_codes.revoke",
        status="success",
        request=request,
        actor_user_id=current_user.id,
        metadata={"revoked_count": revoked_count},
    )
    db.commit()
    return BackupCodesRevokeResponse(revoked_count=revoked_count)


@router.post("/webauthn/register/options", response_model=WebAuthnOptionsResponse)
def webauthn_register_options(
    payload: WebAuthnRegisterOptionsRequest,
    request: Request,
    current_user: Annotated[User, Depends(mfa_writes.api_writer)],
    db: Annotated[Session, Depends(get_db)],
) -> WebAuthnOptionsResponse:

    from app.services.webauthn_registration import registration_options, registration_owner
    _ensure_webauthn_allowed(db)
    current_user = registration_owner(db, current_user.id)
    mfa_writes.check_account_enrollment(db, current_user)
    policy = webauthn_policy(db)
    challenge, public_key = registration_options(
        db, current_user, payload.name, policy,
        extra={"write_binding": mfa_writes.enrollment_binding(request)},
    )
    record_audit(
        db,
        action="auth.webauthn.register.options",
        status="success",
        request=request,
        actor_user_id=current_user.id,
    )
    db.commit()
    return WebAuthnOptionsResponse(challenge_token=challenge, public_key=public_key)


@router.post("/webauthn/register/verify", response_model=WebAuthnCredentialOut)
def webauthn_register_verify(
    payload: WebAuthnRegisterVerifyRequest,
    request: Request,
    current_user: Annotated[User, Depends(mfa_writes.api_writer)],
    db: Annotated[Session, Depends(get_db)],
) -> WebAuthnCredentialOut:

    from app.services.webauthn_registration import (
        RegistrationConflict, register_credential, registration_challenge, registration_owner,
    )
    _ensure_webauthn_allowed(db)
    current_user = registration_owner(db, current_user.id)
    mfa_writes.check_account_enrollment(db, current_user)
    challenge = registration_challenge(db, current_user, payload.challenge_token)
    if challenge.extra.get("write_binding") != mfa_writes.enrollment_binding(request):
        raise HTTPException(403, mfa_writes.DENIED)
    try:
        factor = register_credential(db, current_user, challenge, payload.challenge_token,
            payload.credential, payload.name, webauthn_policy(db), verifier=verify_registration)
        factor.credential = {**factor.credential, "account_only": True}
    except RegistrationConflict as exc:
        record_audit(
            db,
            action="auth.webauthn.register",
            status="failed",
            request=request,
            actor_user_id=current_user.id,
            metadata={"reason": exc.reason},
        )
        db.commit()
        raise
    record_audit(
        db,
        action="auth.webauthn.register",
        status="success",
        request=request,
        actor_user_id=current_user.id,
        metadata={"factor_id": factor.id, "aaguid": factor.credential.get("aaguid")},
    )
    db.commit()
    _notify_mfa_factor_changed(db, current_user, "добавлен passkey", request)
    db.refresh(factor)
    return _webauthn_credential_out(factor)


@router.post("/webauthn/login/options", response_model=WebAuthnOptionsResponse, dependencies=[Depends(_validate_json_scope)])
def webauthn_login_options(
    payload: WebAuthnLoginOptionsRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> WebAuthnOptionsResponse:
    _ensure_webauthn_allowed(db)
    policy = webauthn_policy(db)
    user = find_user_by_identifier(db, payload.identifier) if payload.identifier else None
    if payload.identifier and (not user or not user.is_active):
        record_audit(db, action="auth.webauthn.login.options", status="failed", request=request)
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Пользователь не найден")
    if not payload.identifier and not policy.allow_passwordless:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Passwordless-вход отключён политикой")
    client = _get_client(db, payload.client_id, request)
    scopes = _requested_scopes(client, payload.scope)
    factors: list[MfaFactor] = []
    if user:
        factors = list(
            db.execute(
                select(MfaFactor).where(
                    MfaFactor.user_id == user.id,
                    MfaFactor.factor_type == "webauthn",
                    MfaFactor.confirmed.is_(True),
                )
            ).scalars().all()
        )
        if not factors:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="У пользователя нет passkey")
    challenge = _create_one_time_token(
        db=db,
        purpose="webauthn_login",
        destination=user.id if user else "discoverable",
        ttl_seconds=policy.challenge_ttl_seconds,
        user_id=user.id if user else None,
        extra={
            "rp_id": policy.rp_id,
            "origin": policy.allowed_origins,
            "user_handle": user.id if user else None,
            "allowed_credentials": [factor.public_id for factor in factors if factor.public_id],
            "require_user_verification": policy.require_user_verification,
            "client_id": client.client_id,
            "client_id_explicit": bool(payload.client_id),
            "scope": " ".join(scopes),
            "passwordless": user is None,
            "direct_binding": direct_binding(client),
        },
    )
    public_key = build_authentication_options(factors=factors, challenge=challenge, policy=policy)
    record_audit(
        db,
        action="auth.webauthn.login.options",
        status="success",
        request=request,
        actor_user_id=user.id if user else None,
    )
    db.commit()
    return WebAuthnOptionsResponse(challenge_token=challenge, public_key=public_key)


@router.post("/webauthn/login/verify", response_model=TokenResponse, dependencies=[Depends(_validate_json_scope)])
def webauthn_login_verify(
    payload: WebAuthnLoginVerifyRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> TokenResponse:
    _ensure_webauthn_allowed(db)
    from app.services.webauthn_authentication import load_assertion_challenge
    challenge = load_assertion_challenge(db, "webauthn_login", payload.challenge_token, payload.credential)
    if not challenge or not _is_one_time_token_active(challenge):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Недействительный или истёкший challenge")

    client, client_id_explicit = _resolve_challenge_client(db, payload.client_id, challenge.extra, request)
    scopes = bound_scopes(client, challenge.extra.get("scope"), payload.scope)
    from app.services.webauthn_authentication import authenticate_assertion
    try:
        user, factor = authenticate_assertion(db, request, challenge, payload.challenge_token,
                                              payload.credential, verifier=verify_authentication)
    except HTTPException:
        db.commit()
        raise
    token_response = _issue_token_pair(
        db=db,
        user=user,
        client=client,
        request=request,
        scopes=scopes,
        membership_source="direct_auth",
        client_id_explicit=client_id_explicit,
    )
    record_audit(
        db,
        action="auth.webauthn.login",
        status="success",
        request=request,
        actor_user_id=user.id,
        metadata={
            "factor_id": factor.id,
            "client_id": client.client_id,
            "client_id_explicit": client_id_explicit,
        },
    )
    db.commit()
    return token_response


@router.get("/webauthn/credentials", response_model=list[WebAuthnCredentialOut])
def webauthn_credentials(
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> list[WebAuthnCredentialOut]:
    factors = db.execute(
        select(MfaFactor)
        .where(
            MfaFactor.user_id == current_user.id,
            MfaFactor.factor_type == "webauthn",
            MfaFactor.confirmed.is_(True),
        )
        .order_by(MfaFactor.created_at.desc())
    ).scalars().all()
    return [_webauthn_credential_out(factor) for factor in factors]


@router.patch("/webauthn/credentials/{factor_id}", response_model=WebAuthnCredentialOut)
def webauthn_credential_update(
    factor_id: str,
    payload: WebAuthnCredentialUpdateRequest,
    request: Request,
    current_user: Annotated[User, Depends(mfa_writes.api_writer)],
    db: Annotated[Session, Depends(get_db)],
) -> WebAuthnCredentialOut:

    from app.services.webauthn_registration import registration_owner
    current_user = registration_owner(db, current_user.id)
    factor = db.execute(
        select(MfaFactor).where(
            MfaFactor.id == factor_id,
            MfaFactor.user_id == current_user.id,
            MfaFactor.factor_type == "webauthn",
            MfaFactor.confirmed.is_(True),
        )
    ).scalar_one_or_none()
    if not factor:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Passkey не найден")
    factor.name = payload.name
    record_audit(
        db,
        action="auth.webauthn.credential.rename",
        status="success",
        request=request,
        actor_user_id=current_user.id,
        metadata={"factor_id": factor.id},
    )
    db.commit()
    db.refresh(factor)
    return _webauthn_credential_out(factor)


@router.delete("/webauthn/credentials/{factor_id}", status_code=status.HTTP_204_NO_CONTENT, response_class=Response)
def webauthn_credential_delete(
    factor_id: str,
    request: Request,
    current_user: Annotated[User, Depends(mfa_writes.api_writer)],
    db: Annotated[Session, Depends(get_db)],
) -> None:

    from app.services.webauthn_registration import registration_owner
    current_user = registration_owner(db, current_user.id)
    factor = db.execute(
        select(MfaFactor).where(
            MfaFactor.id == factor_id,
            MfaFactor.user_id == current_user.id,
            MfaFactor.factor_type == "webauthn",
            MfaFactor.confirmed.is_(True),
        )
    ).scalar_one_or_none()
    if not factor:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Passkey не найден")
    mfa_writes.check_removal(db, current_user, factor)
    factor.confirmed = False
    credential_data = dict(factor.credential or {})
    credential_data["revoked_at"] = utcnow().isoformat()
    factor.credential = credential_data
    record_audit(
        db,
        action="auth.webauthn.credential.revoke",
        status="success",
        request=request,
        actor_user_id=current_user.id,
        metadata={"factor_id": factor.id},
    )
    db.commit()
    _notify_mfa_factor_changed(db, current_user, "удалён passkey", request)


@router.post("/refresh", response_model=TokenResponse, dependencies=[Depends(_validate_json_scope)])
def refresh(payload: RefreshRequest, request: Request, db: Annotated[Session, Depends(get_db)]) -> TokenResponse:
    outcome = rotate_refresh_token(
        db=db,
        refresh_token_value=payload.refresh_token,
        requested_client_id=payload.client_id,
        request=request,
        issue_pair=_issue_token_pair,
        resolve_client=lambda session, cid: authenticate_client(
            session, request, cid, channel="direct", refresh=True,
        ).client,
        requested_scope=payload.scope,
        membership_source="direct_auth" if payload.client_id else None,
    )
    if outcome.failure is RefreshFailure.SCOPE_MISMATCH:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_scope")
    if outcome.failure in {RefreshFailure.NOT_FOUND, RefreshFailure.BINDING}:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Недействительный refresh token")
    if outcome.failure in {RefreshFailure.REUSED, RefreshFailure.ACCESS_REVOKED, RefreshFailure.SESSION_REVOKED}:
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token отозван")
    if outcome.failure is RefreshFailure.EXPIRED:
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token истёк")
    if outcome.failure is RefreshFailure.CLIENT_MISMATCH:
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Недействительный refresh token")
    if outcome.failure is RefreshFailure.USER_NOT_FOUND:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Пользователь не найден")
    if outcome.response is None:
        raise RuntimeError("Сервис ротации не вернул результат")
    db.commit()
    return outcome.response


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT, response_class=Response, response_model=None)
def logout(payload: RefreshRequest, request: Request, db: Annotated[Session, Depends(get_db)]) -> None:
    outcome = revoke_refresh_token(db, payload.refresh_token)
    if outcome.revoked and outcome.row:
        row = outcome.row
        record_audit(db, action="auth.logout", status="success", request=request, actor_user_id=row.user_id)
        db.commit()


@router.get("/me", response_model=AccountIdentityOut, response_model_exclude_unset=True)
def me(identity: Annotated[tuple[User, dict[str, object]], Depends(get_account_identity)]) -> dict[str, object]:

    user, claims = identity
    return account_identity(user, parse_scope(claims.get("scope")) or ())


@router.post("/password/reset/request", status_code=status.HTTP_202_ACCEPTED)
def password_reset_request(
    payload: PasswordResetRequest, request: Request, db: Annotated[Session, Depends(get_db)]
) -> dict[str, str]:
    status_text = request_password_reset(
        db,
        str(payload.email),
        request,
        audit_action="auth.password_reset.request",
    )
    db.commit()
    return {"status": status_text}


@router.post("/email/verification/request", status_code=status.HTTP_202_ACCEPTED)
def email_verification_request(
    payload: EmailVerificationRequest, request: Request, db: Annotated[Session, Depends(get_db)]
) -> dict[str, str]:
    status_text = request_email_verification(
        db,
        str(payload.email),
        request,
        audit_action="auth.email.verification.request",
    )
    db.commit()
    return {"status": status_text}


@router.post("/password/reset/confirm", response_model=UserOut)
def password_reset_confirm(
    payload: PasswordResetConfirmRequest, request: Request, db: Annotated[Session, Depends(get_db)]
) -> User:
    user = confirm_password_reset(
        db,
        payload.token,
        payload.new_password,
        request,
        audit_action="auth.password_reset.confirm",
    )
    db.commit()
    db.refresh(user)
    return user


@router.post("/password/change", response_model=UserOut)
def password_change(
    payload: PasswordChangeRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> User:
    if not _auth_method_enabled(db, "password"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Смена пароля отключена")
    if not current_user.password_hash or not verify_user_password(payload.current_password, current_user.password_hash):
        record_audit(db, action="auth.password_change", status="failed", request=request, actor_user_id=current_user.id)
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Текущий пароль указан неверно")
    current_user.password_hash = new_password_hash(payload.new_password, email=current_user.normalized_email,
                                                  username=current_user.username)
    current_user.must_change_password = False
    current_user.failed_login_count = 0
    record_audit(db, action="auth.password_change", status="success", request=request, actor_user_id=current_user.id)
    db.commit()
    db.refresh(current_user)
    return current_user


@router.post("/magic-link/request", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(_validate_json_scope)])
def magic_link_request(payload: MagicLinkRequest, request: Request, db: Annotated[Session, Depends(get_db)]) -> dict[str, str]:
    client = _get_client(db, payload.client_id, request)
    status_text = request_magic_link(
        db,
        str(payload.email),
        request,
        client_id=client.client_id,
        direct_binding=direct_binding(client),
        scope=" ".join(_requested_scopes(client, payload.scope)),
        client_id_explicit=bool(payload.client_id),
        redirect_to=payload.redirect_to,
        audit_action="auth.magic_link.request",
    )
    db.commit()
    return {"status": status_text}


@router.post("/magic-link/confirm", response_model=TokenResponse | LoginResponse, dependencies=[Depends(_validate_json_scope)])
def magic_link_confirm(
    payload: MagicLinkConfirmRequest, request: Request, db: Annotated[Session, Depends(get_db)]
) -> TokenResponse | LoginResponse:
    if not auth_method_enabled(db, "magic_link"):
        raise HTTPException(403, "Этот способ входа сейчас недоступен")
    row = _consume_one_time_token(db, "magic_link", payload.token)
    user = db.get(User, row.user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Пользователь не найден")
    client, client_id_explicit = _resolve_challenge_client(db, payload.client_id, row.extra, request)
    scopes = bound_scopes(client, row.extra.get("scope"), payload.scope)
    user = confirm_email_owner(db, request, user, row)
    mfa_response = _mfa_login_response(db, user, client, request, scopes,
                                      first_factor="magic_link",
                                      client_id_explicit=client_id_explicit)
    if mfa_response is not None:
        return mfa_response
    token_response = _issue_token_pair(
        db=db,
        user=user,
        client=client,
        request=request,
        scopes=scopes,
        membership_source="direct_auth",
        client_id_explicit=client_id_explicit,
    )
    record_audit(
        db,
        action="auth.magic_link.confirm",
        status="success",
        request=request,
        actor_user_id=user.id,
        metadata={"client_id": client.client_id, "client_id_explicit": client_id_explicit},
    )
    db.commit()
    return token_response


@router.post("/otp/request", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(_validate_json_scope)])
def otp_request(payload: OtpRequest, request: Request, db: Annotated[Session, Depends(get_db)]) -> dict[str, str]:
    client = _get_client(db, payload.client_id, request)
    result = request_otp_service(
        db,
        destination=payload.destination,
        channel=payload.channel,
        client_id=client.client_id,
        direct_binding=direct_binding(client),
        scope=" ".join(_requested_scopes(client, payload.scope)),
        client_id_explicit=bool(payload.client_id),
        request=request,
        audit_action=f"auth.otp.{payload.channel}.request",
        bind_attempt=payload.bind_attempt,
    )
    db.commit()
    return {"status": result.status, **({"attempt_id": result.attempt_id} if payload.bind_attempt else {})}


@router.post("/otp/confirm", response_model=TokenResponse | LoginResponse, dependencies=[Depends(_validate_json_scope)])
def otp_confirm(payload: OtpConfirmRequest, request: Request, db: Annotated[Session, Depends(get_db)]) -> TokenResponse | LoginResponse:
    destination = normalize_email(payload.destination) if payload.channel == "email" else normalize_phone(payload.destination)
    if not destination:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Некорректный адрес/номер")
    from app.services.otp_attempts import bound_client_id, consume_attempt
    method = "email_otp" if payload.channel == "email" else "sms_otp"
    if not auth_method_enabled(db, method):
        raise HTTPException(403, "Этот способ входа сейчас недоступен")
    requested = payload.client_id
    if requested is None and payload.attempt_id and not request.headers.get("authorization"):
        requested = bound_client_id(db, payload.attempt_id)
        if requested is None:
            raise HTTPException(400, "Неверный или истёкший код")
    client = _get_client(db, requested, request)
    row = consume_attempt(db, request, channel=payload.channel, destination=destination, code=payload.code,
                          client_id=client.client_id, attempt_id=payload.attempt_id)
    if not row:
        db.commit()
        raise HTTPException(status_code=400, detail="Неверный или истёкший код")
    if row.extra.get("direct_binding") != direct_binding(client):
        raise HTTPException(400, "Начните вход заново")
    client_id_explicit = bool(row.extra.get("client_id_explicit") or payload.client_id)
    scopes = bound_scopes(client, row.extra.get("scope"), payload.scope)
    if payload.channel == "email":
        user = db.execute(select(User).where(User.normalized_email == destination)).scalar_one_or_none()
        if user and not user.is_active:
            raise HTTPException(401, "Пользователь не найден")
        validate_target(row, user)
        if not user:
            if not get_setting(db, "allow_registration", True):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Регистрация отключена")
            user = create_implicit_account(db, User(email=destination, normalized_email=destination,
                email_verified=True, phone_verified=True), language=current_locale(request))
        else:
            user = confirm_email_owner(db, request, user, row)
    else:
        user = db.execute(select(User).where(User.phone == destination)).scalar_one_or_none()
        if not user:
            if not get_setting(db, "allow_registration", True):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Регистрация отключена")
            user = create_implicit_account(db, User(phone=destination, phone_verified=True, email_verified=True),
                                           language=current_locale(request))
        user.phone_verified = True
    mfa_response = _mfa_login_response(db, user, client, request, scopes,
                                      first_factor=method,
                                      client_id_explicit=client_id_explicit)
    if mfa_response is not None:
        return mfa_response
    token_response = _issue_token_pair(
        db=db,
        user=user,
        client=client,
        request=request,
        scopes=scopes,
        membership_source="direct_auth",
        client_id_explicit=client_id_explicit,
    )
    record_audit(
        db,
        action=f"auth.otp.{payload.channel}.confirm",
        status="success",
        request=request,
        actor_user_id=user.id,
        metadata={"client_id": client.client_id, "client_id_explicit": client_id_explicit},
    )
    db.commit()
    return token_response


@router.post("/email/verify", response_model=UserOut)
def verify_email(token: str, request: Request, db: Annotated[Session, Depends(get_db)]) -> User:
    row = _consume_one_time_token(db, "email_verify", token)
    user = db.get(User, row.user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Пользователь не найден")
    user = confirm_email_owner(db, request, user, row)
    record_audit(db, action="auth.email.verify", status="success", request=request, actor_user_id=user.id)
    db.commit()
    db.refresh(user)
    return user


@router.post("/mfa/totp/setup", response_model=MfaTotpSetupResponse)
def totp_setup(
    current_user: Annotated[User, Depends(mfa_writes.api_writer)],
    db: Annotated[Session, Depends(get_db)], request: Request,
) -> MfaTotpSetupResponse:
    if not _auth_method_enabled(db, "totp"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="TOTP MFA отключена")

    from app.services.totp_setup import begin_totp_setup
    setup = begin_totp_setup(db, current_user, binding=mfa_writes.enrollment_binding(request))
    record_audit(db, action="auth.mfa.totp.setup", status="success", request=request, actor_user_id=current_user.id)
    db.commit()
    return MfaTotpSetupResponse(factor_id=setup.factor.id, secret=setup.secret, provisioning_uri=setup.provisioning_uri)


@router.post("/mfa/totp/confirm", response_model=UserWithBackupCodesOut)
def totp_confirm(
    payload: MfaTotpConfirmRequest,
    request: Request,
    current_user: Annotated[User, Depends(mfa_writes.api_writer)],
    db: Annotated[Session, Depends(get_db)],
) -> UserWithBackupCodesOut:
    from app.services.device_sessions import lock_owner
    owner = lock_owner(db, current_user.id)
    if not owner or not owner.is_active:
        raise HTTPException(401, "Требуется вход")
    current_user = owner
    factor = db.execute(
        select(MfaFactor).where(MfaFactor.id == payload.factor_id, MfaFactor.user_id == current_user.id)
        .with_for_update().execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if not factor or factor.factor_type != "totp" or not factor.secret_ciphertext or factor.confirmed:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Фактор MFA не найден")
    if not auth_method_enabled(db, "totp") or factor.credential.get("write_binding") != mfa_writes.enrollment_binding(request):
        raise HTTPException(403, mfa_writes.DENIED)
    mfa_writes.check_account_enrollment(db, current_user)
    from app.services.totp_verification import consume_setup_totp
    if not consume_setup_totp(db, factor, payload.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Неверный код")
    factor.confirmed = True
    factor.credential = {"account_only": True}
    current_user.mfa_required = True
    generated = None
    policy = backup_code_policy(db)
    if policy.enabled and policy.require_on_mfa_enable and active_backup_code_count(db, current_user.id) == 0:
        generated = generate_backup_code_set(db, current_user.id)
    record_audit(db, action="auth.mfa.totp.confirm", status="success", request=request, actor_user_id=current_user.id)
    db.commit()
    db.refresh(current_user)
    data = UserOut.model_validate(current_user).model_dump()
    if generated:
        data.update(
            {
                "backup_codes": generated.codes,
                "backup_codes_set_id": generated.set_id,
                "backup_codes_expires_at": generated.expires_at,
            }
        )
    return UserWithBackupCodesOut(**data)
