"""Bounded, restartable re-encryption of persisted authentication and mail data."""

from dataclasses import dataclass
from collections.abc import Iterator

from sqlalchemy import func, inspect, select, update
from sqlalchemy.orm import Session, sessionmaker

from app.db import Base
from app.models import (IdentityProvider, MailPayload, MailTransportRevision, MfaFactor, SmsProvider)
from app.operator_runtime import component
from app.services import ciphertexts
from app.services.secret_versions import PurposeKeys


@dataclass(frozen=True)
class Field:
    model: type[Base]
    name: str
    purpose: str

    @property
    def table(self):
        return Base.metadata.tables[self.model.__tablename__]

    @property
    def label(self) -> str:
        return self.table.name + "." + self.name


FIELDS: tuple[Field, ...] = (
    Field(MfaFactor, "secret_ciphertext", "totp"),
    Field(IdentityProvider, "secret_ciphertext", "identity-provider"),
    Field(SmsProvider, "secret_ciphertext", "sms-provider"),
    Field(MailTransportRevision, "secret_ciphertext", "mail-transport"),
    Field(MailPayload, "subject_ciphertext", "mail-subject"),
    Field(MailPayload, "text_ciphertext", "mail-text"),
    Field(MailPayload, "html_ciphertext", "mail-html"),
)
if _data := component("data"):
    FIELDS += tuple(Field(*spec) for spec in _data.ciphertext_fields)


def _columns(field: Field):
    primary, = field.table.primary_key.columns
    return primary, field.table.c[field.name]


def _check_schema(db: Session) -> None:
    """A rotation must account for every encrypted column in this database's schema."""
    columns = inspect(db.connection()).get_multi_columns()
    stored = {(table, column["name"]) for (_, table), contents in columns.items()
              for column in contents if column["name"].endswith("_ciphertext")}
    if stored != {(field.table.name, field.name) for field in FIELDS}:
        raise ciphertexts.CipherKeyUnavailable("This database requires a matching encryption inventory")


def _records(db: Session, field: Field, batch_size: int) -> Iterator[str]:
    primary, column = _columns(field)
    stmt = select(primary, column).where(column.is_not(None)).order_by(primary).limit(batch_size)
    after = None
    while rows := db.execute(stmt.where(primary > after) if after is not None else stmt).all():
        for _, value in rows:
            yield value
        after = rows[-1][0]


def count_ciphertext_key_dependencies(db: Session, kid: str, include_legacy: bool = False) -> int:
    _check_schema(db)
    keys = ciphertexts.keyset()
    count = 0
    for field in FIELDS:
        for value in _records(db, field, 256):
            version = ciphertexts.verified_version(value, field.purpose, keys)
            count += (version == kid or version is None and include_legacy)
    return count


def inventory(db: Session, keys: PurposeKeys, batch_size: int) -> dict[str, dict[str, int]]:
    _check_schema(db)
    result = {}
    for field in FIELDS:
        counts = dict.fromkeys(("active", "previous", "legacy", "unavailable", "invalid"), 0)
        for value in _records(db, field, batch_size):
            try:
                version = ciphertexts.verified_version(value, field.purpose, keys)
                status = "legacy" if version is None else "active" if version == keys.active else "previous"
            except ciphertexts.CipherKeyUnavailable:
                status = "unavailable"
            except ciphertexts.InvalidCiphertext:
                status = "invalid"
            counts[status] += 1
        result[field.label] = counts
    return result


def _batch(db: Session, field: Field, keys: PurposeKeys, after: str | None,
           batch_size: int) -> tuple[str | None, int]:
    primary, column = _columns(field)
    prefix = ciphertexts.PREFIX + keys.active + ":"
    stmt = (select(primary, column).where(column.is_not(None), func.substr(column, 1, len(prefix)) != prefix)
            .order_by(primary).limit(batch_size).with_for_update(skip_locked=True))
    if after is not None:
        stmt = stmt.where(primary > after)
    rows = db.execute(stmt).all()
    changes = 0
    for identity, value in rows:
        try:
            replacement = ciphertexts.rewrap(value, field.purpose, keys)
        except (ciphertexts.InvalidCiphertext, ciphertexts.CipherKeyUnavailable):
            continue  # The read-only inventory reports this field and blocks retirement.
        values = {column: replacement}
        if "updated_at" in field.table.c:
            # Rewrapping must preserve business timestamps used by drafts and provider settings.
            values[field.table.c.updated_at] = field.table.c.updated_at
        changed_id = db.scalar(update(field.table).where(primary == identity, column == value)
                               .values(values).returning(primary))
        changes += changed_id is not None
    return (rows[-1][0] if rows else None), changes


def run(factory: sessionmaker, *, apply: bool = False, batch_size: int = 100,
        max_batches: int | None = None) -> dict[str, dict[str, int]]:
    if not 1 <= batch_size <= 1000 or max_batches is not None and max_batches < 1:
        raise ValueError("Invalid batch bounds")
    keys = ciphertexts.keyset()
    if apply and not keys.versioned:
        raise ciphertexts.CipherKeyUnavailable("A versioned writer is required")
    changed = dict.fromkeys((field.label for field in FIELDS), 0)
    batches = 0
    if apply:
        with factory() as db:
            _check_schema(db)
        for field in FIELDS:
            after = None
            while max_batches is None or batches < max_batches:
                with factory.begin() as db:
                    if ciphertexts.keyset() != keys:
                        raise ciphertexts.CipherKeyUnavailable("Encryption versions changed during rotation")
                    after, changes = _batch(db, field, keys, after, batch_size)
                if after is None:
                    break
                changed[field.label] += changes
                batches += 1
    if ciphertexts.keyset() != keys:
        raise ciphertexts.CipherKeyUnavailable("Encryption versions changed during rotation")
    with factory() as db:
        result = inventory(db, keys, batch_size)
    for name, counts in result.items():
        counts["updated"] = changed[name]
    return result
