"""A bounded, content-free signal from normal SMTP traffic for readiness."""

from datetime import timedelta
import hashlib
import json
from typing import TYPE_CHECKING

from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from app.models import SystemSetting, utcnow

if TYPE_CHECKING:
    from app.mailer import SmtpConfig

_PREFIX = "smtp_channel_failure/"
_MAX_AGE = timedelta(minutes=15)


def _channel(config: "SmtpConfig") -> str:
    settings = [config.revision_id, config.host, config.port, config.tls_mode,
                config.from_address, config.username]
    return _PREFIX + hashlib.sha256(json.dumps(settings, ensure_ascii=True).encode()).hexdigest()


def observe_failure(db: Session, config: "SmtpConfig") -> None:
    # Only faults need storage. The healthy path never creates a shared counter.
    now = utcnow()
    value = {"observed_at": now.isoformat()}
    db.execute(delete(SystemSetting).where(SystemSetting.key.startswith(_PREFIX, autoescape=True),
        SystemSetting.value["observed_at"].as_string() <= (now - _MAX_AGE).isoformat()))
    insert = pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
    db.execute(insert(SystemSetting).values(key=_channel(config), value=value).on_conflict_do_update(
        index_elements=[SystemSetting.key], set_={"value": value},
        where=SystemSetting.value["observed_at"].as_string() <= value["observed_at"],
    ))


def observe_success(db: Session, config: "SmtpConfig") -> None:
    db.execute(delete(SystemSetting).where(
        SystemSetting.key == _channel(config),
        SystemSetting.value["observed_at"].as_string() <= utcnow().isoformat(),
    ))


def recent_failure(db: Session, config: "SmtpConfig") -> bool:
    row = db.get(SystemSetting, _channel(config))
    return bool(row and row.value.get("observed_at", "") > (utcnow() - _MAX_AGE).isoformat())
