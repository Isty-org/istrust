from __future__ import annotations



from dataclasses import dataclass
from datetime import datetime, timedelta
import hmac

from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import BackupCode
from app.security import backup_code, is_unexpired, normalize_backup_code, random_token, utcnow
from app.services.secret_versions import PurposeKeys, keys_for
from app.services.versioned_signatures import SignatureKey, signature_key, writer
from app.settings_store import get_setting

settings = get_settings()


@dataclass(frozen=True)
class BackupCodePolicy:
    enabled: bool
    count: int
    ttl_days: int
    low_remaining_warning: int
    require_on_mfa_enable: bool
    allow_admin_login: bool


@dataclass(frozen=True)
class BackupCodeSet:
    set_id: str
    codes: list[str]
    expires_at: datetime


@dataclass(frozen=True)
class BackupCodeStatus:
    created: bool
    remaining_count: int
    total_count: int
    last_generated_at: datetime | None
    last_used_at: datetime | None
    expires_at: datetime | None
    low_remaining: bool


def backup_code_policy(db: Session) -> BackupCodePolicy:
    raw = get_setting(db, "backup_code_policy", {})
    return BackupCodePolicy(
        enabled=bool(raw.get("enabled", False)),
        count=max(1, min(50, int(raw.get("count", settings.backup_code_count)))),
        ttl_days=max(1, min(3650, int(raw.get("ttl_days", settings.backup_code_ttl_days)))),
        low_remaining_warning=max(
            0,
            min(50, int(raw.get("low_remaining_warning", settings.backup_code_low_remaining_warning))),
        ),
        require_on_mfa_enable=bool(raw.get("require_on_mfa_enable", False)),
        allow_admin_login=bool(raw.get("allow_admin_login", False)),
    )


def _digest(normalized: bytes, key: SignatureKey) -> str:
    return key.prefix + hmac.digest(key.material, normalized, "sha256").hex()


def backup_code_hash(code: str) -> str:
    return _digest(normalize_backup_code(code).encode("ascii"), writer(keys_for("backup"), "backup-code"))


def _unused_backup_code_filter():
    return (
        BackupCode.used_at.is_(None),
        BackupCode.revoked_at.is_(None),
        BackupCode.expires_at > utcnow(),
    )


def _generation_filter(kid: str | None):
    if kid is None:
        return and_(func.length(BackupCode.code_hash) == 64, func.substr(BackupCode.code_hash, 1, 3) != "v1.")
    prefix = f"v1.{kid}."
    return and_(func.substr(BackupCode.code_hash, 1, len(prefix)) == prefix,
                func.length(BackupCode.code_hash) == len(prefix) + 64)


def count_backup_key_dependencies(db: Session, kid: str, *, include_legacy: bool = False) -> int:
    formats = [_generation_filter(kid)]
    if include_legacy:
        formats.append(_generation_filter(None))
    return int(db.scalar(select(func.count(BackupCode.id)).where(*_unused_backup_code_filter(), or_(*formats))) or 0)


def _readable_generations(keys: PurposeKeys) -> tuple[str | None, ...]:
    return (*keys.keys, None) if keys.legacy is not None else tuple(keys.keys)


def backup_code_is_available(row: BackupCode, keys: PurposeKeys) -> bool:
    if row.used_at is not None or row.revoked_at is not None or not is_unexpired(row.expires_at):
        return False
    if row.code_hash.startswith("v1."):
        parts = row.code_hash.split(".")
        return len(parts) == 3 and parts[1] in keys.keys and len(parts[2]) == 64
    return keys.legacy is not None and len(row.code_hash) == 64


def active_backup_code_count(db: Session, user_id: str) -> int:
    formats = [_generation_filter(kid) for kid in _readable_generations(keys_for("backup"))]
    return int(db.scalar(select(func.count(BackupCode.id)).where(
        BackupCode.user_id == user_id, *_unused_backup_code_filter(), or_(*formats))) or 0)


def current_backup_code_set(db: Session, user_id: str) -> list[BackupCode]:
    set_id = db.scalar(
        select(BackupCode.set_id)
        .where(BackupCode.user_id == user_id, BackupCode.revoked_at.is_(None))
        .order_by(BackupCode.created_at.desc())
        .limit(1)
    )
    if not set_id:
        return []
    return list(
        db.execute(
            select(BackupCode).where(BackupCode.user_id == user_id, BackupCode.set_id == set_id)
        ).scalars().all()
    )


def backup_code_status(db: Session, user_id: str) -> BackupCodeStatus:
    policy = backup_code_policy(db)
    rows = current_backup_code_set(db, user_id)
    keys = keys_for("backup")
    remaining = [row for row in rows if backup_code_is_available(row, keys)]
    used_dates = [row.used_at for row in rows if row.used_at is not None]
    created_dates = [row.created_at for row in rows]
    expires_dates = [row.expires_at for row in rows if row.revoked_at is None]
    remaining_count = len(remaining)
    return BackupCodeStatus(
        created=bool(rows),
        remaining_count=remaining_count,
        total_count=len(rows),
        last_generated_at=max(created_dates) if created_dates else None,
        last_used_at=max(used_dates) if used_dates else None,
        expires_at=max(expires_dates) if expires_dates else None,
        low_remaining=bool(rows) and remaining_count <= policy.low_remaining_warning,
    )


def generate_backup_code_set(db: Session, user_id: str) -> BackupCodeSet:
    policy = backup_code_policy(db)
    now = utcnow()
    for row in db.execute(
        select(BackupCode).where(
            BackupCode.user_id == user_id,
            BackupCode.used_at.is_(None),
            BackupCode.revoked_at.is_(None),
        )
    ).scalars():
        row.revoked_at = now
    set_id = random_token(18)
    expires_at = now + timedelta(days=policy.ttl_days)
    codes: list[str] = []
    seen_hashes: set[str] = set()
    signing_key = writer(keys_for("backup"), "backup-code")
    while len(codes) < policy.count:
        code = backup_code()
        code_hash = _digest(normalize_backup_code(code).encode("ascii"), signing_key)
        if code_hash in seen_hashes:
            continue
        seen_hashes.add(code_hash)
        codes.append(code)
        db.add(
            BackupCode(
                user_id=user_id,
                code_hash=code_hash,
                set_id=set_id,
                created_at=now,
                expires_at=expires_at,
            )
        )
    return BackupCodeSet(set_id=set_id, codes=codes, expires_at=expires_at)


def revoke_unused_backup_codes(db: Session, user_id: str) -> int:
    now = utcnow()
    revoked_count = 0
    for row in db.execute(
        select(BackupCode).where(
            BackupCode.user_id == user_id,
            BackupCode.used_at.is_(None),
            BackupCode.revoked_at.is_(None),
        )
    ).scalars():
        row.revoked_at = now
        revoked_count += 1
    return revoked_count


def consume_backup_code(db: Session, user_id: str, code: str, *, ip: str | None, agent: str | None) -> BackupCode | None:
    keys = keys_for("backup")
    normalized = normalize_backup_code(code).encode("ascii")
    digests = [_digest(normalized, signature_key(keys, "backup-code", kid)) for kid in _readable_generations(keys)]
    exactly_one = (
        select(func.min(BackupCode.id))
        .where(BackupCode.user_id == user_id, BackupCode.code_hash.in_(digests), *_unused_backup_code_filter())
        .group_by(BackupCode.user_id)
        .having(func.count() == 1)
        .scalar_subquery()
    )
    # Recheck liveness on the UPDATE target after any concurrent consumer releases its lock.
    return db.scalars(update(BackupCode).where(BackupCode.id == exactly_one, *_unused_backup_code_filter())
        .values(used_at=utcnow(), used_ip_address=ip, used_user_agent=agent)
        .returning(BackupCode).execution_options(synchronize_session=False, populate_existing=True)).one_or_none()
