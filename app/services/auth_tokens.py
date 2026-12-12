
from __future__ import annotations





from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from typing import Callable, Literal

from fastapi import HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit import client_ip, record_audit, user_agent
from app.models import AuthCode, ClientApplication, RefreshToken, User, UserSession
from app.services.client_grants import Channel, allows_login
from app.schemas import TokenResponse
from app.services.credential_digests import token_digest, token_digests
from app.security import (
    _as_naive_utc,
    create_access_token,
    create_id_token,
    is_expired,
    random_token,
    utcnow,
)
from app.token_policy import token_lifetime_policy
from app.services.application_membership import MembershipSource, ensure_application_user
from app.services.oauth_authorization import scope_matches, valid_user_scopes
from app.services.user_consents import access_version as current_access_version, access_version_matches
from app.services.device_sessions import adopt_refresh_session, lock_owner, record_session_tokens, session_for_tokens, token_session_active


@dataclass(frozen=True)
class RefreshContinuation:
    family_id: str
    family_expires_at: datetime
    authenticated_at: datetime | None
    issued_at: datetime


def refresh_is_live(row: RefreshToken, *, now: datetime | None = None) -> bool:
    checked_at = now or utcnow()
    return (row.revoked_at is None and not is_expired(row.expires_at, now=checked_at)
            and (row.family_expires_at is None or not is_expired(row.family_expires_at, now=checked_at)))


def _family_deadline(db: Session, row: RefreshToken, now: datetime) -> datetime:
    if row.family_expires_at is not None:
        return _as_naive_utc(row.family_expires_at)
    # Only a pre-upgrade token lacks this bound. Anchor the transition to
    # recorded family history, preserving the lifetime already promised.
    first = db.scalar(select(func.min(RefreshToken.created_at)).where(
        RefreshToken.user_id == row.user_id, RefreshToken.client_id == row.client_id,
        RefreshToken.family_id == row.family_id,
    ))
    promised = _as_naive_utc(row.expires_at)
    if first is None or _as_naive_utc(first) > now:
        return promised
    return max(promised, _as_naive_utc(first) + timedelta(days=token_lifetime_policy(db).refresh_family_max_days))


def issue_token_pair(
    *,
    db: Session,
    user: User,
    client: ClientApplication,
    request: Request | None,
    scopes: list[str],
    nonce: str | None = None,
    continuation: RefreshContinuation | None = None,
    membership_source: MembershipSource | None = None,
    client_id_explicit: bool = False,
    access_version: int | None = None,
    user_session_id: str | None = None,
    client_auth_method: str | None = None,
) -> TokenResponse:
    """Выдать пару токенов и зафиксировать refresh token в переданной транзакции."""
    channel: Channel = "oauth" if membership_source == "oauth" else "direct"
    if not allows_login(client, channel):
        raise HTTPException(400, "unauthorized_client")
    method = _auth_method(client, channel, client_auth_method)
    if not method:
        raise HTTPException(401, "invalid_client")
    if not valid_user_scopes(client, scopes):
        raise HTTPException(400, "invalid_scope")


    root = session_for_tokens(db, user, request, identity=user_session_id)
    if user.must_change_password:
        raise HTTPException(status_code=403, detail="Сначала смените временный пароль")

    if membership_source == "oauth" or (membership_source == "direct_auth" and client_id_explicit):
        ensure_application_user(
            db,
            client_application_id=client.id,
            user_id=user.id,
            source=membership_source,
        )

    token_policy = token_lifetime_policy(db)
    if continuation is not None:
        now = continuation.issued_at
        family_deadline = continuation.family_expires_at
        authenticated_at = continuation.authenticated_at
    else:
        now = _as_naive_utc(utcnow())
        family_deadline = now + timedelta(days=token_policy.refresh_family_max_days)
        authenticated_at = now if channel == "direct" else root.authenticated_at if user_session_id else None
    remaining = int((family_deadline - now).total_seconds())
    access_seconds = min(token_policy.access_token_ttl_seconds, remaining)
    access_expires = now + timedelta(seconds=access_seconds)

    version = current_access_version(db, user.id, client.client_id) if access_version is None else access_version
    access_token = create_access_token(
        user=user,
        client=client,
        scopes=scopes,
        extra_claims={"access_version": version, "sid": root.id},
        issued_at=now, expires_at=access_expires,
    )
    refresh_token_value = None
    if "refresh_token" in client.grant_types:
        refresh_token_value = random_token(48)
        refresh_seconds = min(token_policy.refresh_token_ttl_seconds, remaining)
        refresh_expires = now + timedelta(seconds=refresh_seconds)
        db.add(
            RefreshToken(
                user_id=user.id,
                client_id=client.client_id,
                token_hash=token_digest(refresh_token_value, "refresh"),
                issuance_channel=channel, client_auth_method=method,
                family_id=continuation.family_id if continuation else random_token(18),
                family_expires_at=family_deadline, authenticated_at=authenticated_at, created_at=now,
                scopes=scopes,
                access_version=version,
                user_session_id=root.id,
                session_epoch=user.session_epoch,
                expires_at=refresh_expires,
                ip_address=client_ip(request),
                user_agent=user_agent(request),
            )
        )
    fresh_login = continuation is None
    if fresh_login:
        user.last_login_at = now
    record_session_tokens(db, root, client,
        access_expires_at=access_expires,
        fresh_login=fresh_login, request=request)
    id_token = (
        create_id_token(
            user=user,
            client=client,
            scopes=scopes,
            nonce=nonce,
            auth_time=authenticated_at, issued_at=now, expires_at=access_expires,
        )
        if "openid" in scopes
        else None
    )
    return TokenResponse(
        access_token=access_token,
        expires_in=access_seconds,
        refresh_token=refresh_token_value,
        refresh_expires_in=refresh_seconds if refresh_token_value else None,
        id_token=id_token,
        scope=" ".join(scopes),
    )


class RefreshFailure(str, Enum):
    """Типизированная причина отказа при ротации refresh token."""

    NOT_FOUND = "not_found"
    REUSED = "reused"
    EXPIRED = "expired"
    CLIENT_MISMATCH = "client_mismatch"
    BINDING = "binding"
    SCOPE_MISMATCH = "scope_mismatch"
    USER_NOT_FOUND = "user_not_found"
    ACCESS_REVOKED = "access_revoked"
    SESSION_REVOKED = "session_revoked"


@dataclass(frozen=True)
class RefreshOutcome:
    """Результат доменной операции без привязки к HTTP-ответу."""

    response: TokenResponse | None = None
    failure: RefreshFailure | None = None
    row: RefreshToken | None = None


@dataclass(frozen=True)
class RevokeOutcome:
    row: RefreshToken | None
    revoked: bool


TokenIssuer = Callable[..., TokenResponse]
ClientResolver = Callable[[Session, str | None], ClientApplication]


def _refresh_client_mismatch(db: Session, row: RefreshToken, requested: str | None,
                             request: Request | None, audit_surface: str) -> RefreshOutcome | None:
    if not requested or requested == row.client_id:
        return None
    if audit_surface == "auth":
        record_audit(db, action="auth.refresh.client_mismatch", status="blocked", request=request,
            actor_user_id=row.user_id, metadata={"requested_client_id": requested, "token_client_id": row.client_id})
    return RefreshOutcome(failure=RefreshFailure.CLIENT_MISMATCH, row=row)



def _auth_method(client: ClientApplication, channel: Channel, method: str | None) -> str | None:
    if client.client_type == "public":
        return "none" if method in {None, "none"} else None
    if channel == "direct":
        return "client_secret_basic" if method in {None, "client_secret_basic"} else None
    return method if method in {"client_secret_basic", "client_secret_post"} else None


def _legacy_channel(db: Session, row: RefreshToken, client: ClientApplication) -> Channel | None:
    """A family with no reliable origin needs a fresh login for this client only."""
    if not row.user_session_id or not row.scopes:
        return None
    root = db.get(UserSession, row.user_session_id)
    if not root or root.user_id != row.user_id:
        return None
    if root.kind == "api" and "authorization_code" not in client.grant_types:
        return "direct" if allows_login(client, "direct") else None
    if root.kind != "browser":
        return None
    first = db.scalar(select(RefreshToken).where(
        RefreshToken.user_id == row.user_id, RefreshToken.client_id == row.client_id,
        RefreshToken.family_id == row.family_id,
    ).order_by(RefreshToken.created_at, RefreshToken.id).limit(1))
    if (not first or first.user_session_id != row.user_session_id or first.access_version != row.access_version
            or not valid_user_scopes(client, first.scopes) or set(first.scopes) != set(row.scopes)):
        return None
    codes = db.scalars(select(AuthCode).where(
        AuthCode.user_id == row.user_id, AuthCode.client_id == row.client_id,
        AuthCode.user_session_id == row.user_session_id, AuthCode.access_version == row.access_version,
        AuthCode.consumed_at.between(first.created_at - timedelta(seconds=5), first.created_at),
    ))
    matches = [code for code in codes if scope_matches(code.scope, row.scopes)]
    if len(matches) != 1 or matches[0].consumed_at is None:
        return None
    exchanged = matches[0].consumed_at
    other = db.scalar(select(RefreshToken.id).where(
        RefreshToken.user_id == row.user_id, RefreshToken.client_id == row.client_id,
        RefreshToken.user_session_id == row.user_session_id, RefreshToken.family_id != row.family_id,
        RefreshToken.created_at.between(exchanged, exchanged + timedelta(seconds=5)),
    ).limit(1))
    return "oauth" if other is None else None


def refresh_channel(db: Session, row: RefreshToken, client: ClientApplication) -> Channel | None:
    """Resolve eligibility from stored evidence independently of the caller's transport."""
    if (client.client_id != row.client_id
            or "refresh_token" not in client.grant_types or not valid_user_scopes(client, row.scopes)):
        return None
    channel: Channel | None
    if row.issuance_channel is None and row.client_auth_method is None:
        channel = _legacy_channel(db, row, client)
    elif row.issuance_channel in ("direct", "oauth") and row.client_auth_method:
        channel = "oauth" if row.issuance_channel == "oauth" else "direct"
        if not _auth_method(client, channel, row.client_auth_method):
            return None
    else:
        return None
    return channel if channel and allows_login(client, channel) else None


def _binding_valid(db: Session, row: RefreshToken, client: ClientApplication, channel: Channel,
                   method: str | None) -> bool:
    return bool(method and refresh_channel(db, row, client) == channel
                and row.client_auth_method in (None, method))


def rotate_refresh_token(
    *,
    db: Session,
    refresh_token_value: str,
    requested_client_id: str | None,
    request: Request | None,
    issue_pair: TokenIssuer,
    resolve_client: ClientResolver,
    membership_source: MembershipSource | None = None,
    audit_surface: Literal["auth", "oauth"] = "auth",
    client_auth_method: str | None = None,
    requested_scope: str | None = None,
) -> RefreshOutcome:
    """Проверить и атомарно ротировать refresh token в текущей транзакции.

    Сервис меняет только доменное состояние и записывает аудит. Commit остаётся
    у HTTP-слоя, чтобы вызывающий маршрут мог выбрать точный статус ответа.
    """

    digests = token_digests(refresh_token_value, "refresh")
    row = db.scalar(select(RefreshToken).where(RefreshToken.token_hash.in_(digests)))
    if not row:
        return RefreshOutcome(failure=RefreshFailure.NOT_FOUND)

    mismatch = _refresh_client_mismatch(db, row, requested_client_id, request, audit_surface)
    if mismatch:
        return mismatch
    client = resolve_client(db, row.client_id)
    channel: Channel = "oauth" if audit_surface == "oauth" else "direct"
    method = _auth_method(client, channel, client_auth_method)
    if not _binding_valid(db, row, client, channel, method):
        return RefreshOutcome(failure=RefreshFailure.BINDING, row=row)
    if requested_scope is not None and not scope_matches(requested_scope, row.scopes):
        return RefreshOutcome(failure=RefreshFailure.SCOPE_MISMATCH, row=row)
    original_scopes = set(row.scopes)
    user = lock_owner(db, row.user_id)
    if not user or not user.is_active:
        return RefreshOutcome(failure=RefreshFailure.USER_NOT_FOUND, row=row)
    root = adopt_refresh_session(db, user, row)
    row = db.scalar(select(RefreshToken).where(RefreshToken.token_hash.in_(digests))
        .with_for_update().execution_options(populate_existing=True))
    if not row:
        return RefreshOutcome(failure=RefreshFailure.NOT_FOUND)
    mismatch = _refresh_client_mismatch(db, row, requested_client_id, request, audit_surface)
    if mismatch:
        return mismatch
    if not _binding_valid(db, row, client, channel, method):
        return RefreshOutcome(failure=RefreshFailure.BINDING, row=row)
    if set(row.scopes) != original_scopes:
        return RefreshOutcome(failure=RefreshFailure.SCOPE_MISMATCH, row=row)
    if not token_session_active(root, user.id):
        row.revoked_at = row.revoked_at or utcnow()
        return RefreshOutcome(failure=RefreshFailure.SESSION_REVOKED, row=row)

    if row.revoked_at is not None:
        family_tokens = db.execute(
            select(RefreshToken).where(RefreshToken.user_id == row.user_id, RefreshToken.client_id == row.client_id,
                                      RefreshToken.family_id == row.family_id).with_for_update()
        ).scalars()
        now = utcnow()
        for token in family_tokens:
            token.revoked_at = token.revoked_at or now
        record_audit(
            db,
            action="auth.refresh.reuse_detected" if audit_surface == "auth" else "oauth.token.refresh.reuse_detected",
            status="blocked",
            request=request,
            actor_user_id=row.user_id,
            metadata={"client_id": row.client_id} if audit_surface == "oauth" else None,
        )
        return RefreshOutcome(failure=RefreshFailure.REUSED, row=row)

    now = _as_naive_utc(utcnow())
    if not refresh_is_live(row, now=now):
        row.revoked_at = now
        return RefreshOutcome(failure=RefreshFailure.EXPIRED, row=row)

    if not access_version_matches(db, user.id, client.client_id, row.access_version):
        row.revoked_at = utcnow()
        return RefreshOutcome(failure=RefreshFailure.ACCESS_REVOKED, row=row)

    deadline = _family_deadline(db, row, now)
    if deadline - now < timedelta(seconds=1):
        row.revoked_at = now
        return RefreshOutcome(failure=RefreshFailure.EXPIRED, row=row)
    row.revoked_at = now
    token_response = issue_pair(
        db=db,
        user=user,
        client=client,
        request=request,
        scopes=list(row.scopes),
        client_auth_method=method,
        continuation=RefreshContinuation(row.family_id, deadline, row.authenticated_at, now),
        membership_source="oauth" if channel == "oauth" else membership_source,
        client_id_explicit=bool(requested_client_id),
        access_version=row.access_version,
        user_session_id=row.user_session_id,
    )
    row.replaced_by_id = "rotated"
    record_audit(
        db,
        action="auth.refresh" if audit_surface == "auth" else "oauth.token.refresh",
        status="success",
        request=request,
        actor_user_id=user.id,
        metadata={"client_id": client.client_id, "client_id_explicit": bool(requested_client_id)}
        if audit_surface == "auth" else {"client_id": client.client_id},
    )
    return RefreshOutcome(response=token_response, row=row)


def revoke_refresh_token(db: Session, refresh_token_value: str) -> RevokeOutcome:
    """Идемпотентно отметить предъявленный refresh token отозванным."""
    row = db.execute(
        select(RefreshToken).where(RefreshToken.token_hash.in_(token_digests(refresh_token_value, "refresh")))
    ).scalar_one_or_none()
    revoked = bool(row and row.revoked_at is None)
    if revoked and row:
        row.revoked_at = utcnow()
    return RevokeOutcome(row=row, revoked=revoked)
