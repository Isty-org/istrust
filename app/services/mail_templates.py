from __future__ import annotations



import hashlib
import re
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Final, cast

from sqlalchemy import func, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.config import get_settings
from app.localization import normalized_locale
from app.models import AuditEvent, MailTemplateRevision, MailTemplateSlot, User
from app.operator_runtime import component


MAX_SUBJECT_LENGTH: Final = 200
MAX_BODY_LENGTH: Final = 10_000
MAX_VALUE_LENGTH: Final = 4_096
MAX_RENDERED_BODY_LENGTH: Final = 20_000
LOCALES: Final = ("ru", "en")
_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_UNSET = object()


@dataclass(frozen=True)
class MailTemplate:
    subject: str
    text: str


@dataclass(frozen=True)
class RenderedMail:
    subject: str
    text: str
    revision_id: str | None
    html: str | None = None


@dataclass(frozen=True)
class MailTemplateDefinition:
    required: frozenset[str]
    templates: Mapping[str, MailTemplate]


@dataclass(frozen=True)
class MailTemplateAdminState:
    event_key: str
    locale: str
    slot_version: int
    builtin: MailTemplate
    draft: MailTemplateRevision | None
    published: MailTemplateRevision | None
    history: tuple[MailTemplateRevision, ...]
    rollback_history: tuple[MailTemplateRevision, ...]


class MailTemplateError(ValueError):
    """Safe, bounded reason that a template cannot be accepted or rendered."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class MailTemplateConflict(MailTemplateError):
    def __init__(self) -> None:
        super().__init__("concurrent_change")


TEMPLATE_DEFINITIONS: Final[dict[str, MailTemplateDefinition]] = {

    "step_up": MailTemplateDefinition(
        required=frozenset({"code"}),
        templates={
            "ru": MailTemplate("Подтверждение действия в {app_name}", "Введите код в открытом окне подтверждения {app_name}: {code}\n\nКод можно использовать один раз. Если вы не запрашивали код, ничего делать не нужно."),
            "en": MailTemplate("Confirm your action in {app_name}", "Enter this code in your open {app_name} confirmation window: {code}\n\nThis code can be used once. If you didn't request it, you can ignore this email."),
        },
    ),
    "email_verify": MailTemplateDefinition(
        required=frozenset({"url"}),
        templates={
            "ru": MailTemplate("Подтверждение email", "Подтвердите email: {url}"),
            "en": MailTemplate("Verify your email", "Verify your email: {url}"),
        },
    ),
    "password_reset": MailTemplateDefinition(
        required=frozenset({"url"}),
        templates={
            "ru": MailTemplate("Сброс пароля", "Для сброса пароля откройте: {url}"),
            "en": MailTemplate("Password reset", "To reset your password, open: {url}"),
        },
    ),
    "magic_link": MailTemplateDefinition(
        required=frozenset({"url"}),
        templates={
            "ru": MailTemplate("Вход по ссылке", "Откройте ссылку для входа: {url}"),
            "en": MailTemplate("Sign in with a link", "Open the link to sign in: {url}"),
        },
    ),
    "email_otp": MailTemplateDefinition(
        required=frozenset({"code"}),
        templates={
            "ru": MailTemplate("Код входа — {app_name}", "Ваш одноразовый код для {app_name}: {code}"),
            "en": MailTemplate("Sign-in code — {app_name}", "Your one-time code for {app_name}: {code}"),
        },
    ),
    "mfa_backup_code_used": MailTemplateDefinition(
        required=frozenset(),
        templates={
            "ru": MailTemplate(
                "Использован резервный код MFA",
                "Для вашей учётной записи использован резервный код MFA. "
                "Если это были не вы, немедленно отзовите коды и смените пароль.",
            ),
            "en": MailTemplate(
                "MFA backup code used",
                "An MFA backup code was used for your account. If this wasn’t you, "
                "revoke your codes and change your password immediately.",
            ),
        },
    ),
    "mfa_factor_changed": MailTemplateDefinition(
        required=frozenset({"action"}),
        templates={
            "ru": MailTemplate(
                "Изменение MFA",
                "В вашей учётной записи {action}. Если это были не вы, обратитесь в поддержку.",
            ),
            "en": MailTemplate(
                "MFA change",
                "The following change was made to your account: {action}. "
                "If you didn’t make it, contact support.",
            ),
        },
    ),
}


def supported_locale(value: str | None) -> str:
    return normalized_locale(value) or "ru"


def builtin_template(event_key: str, locale: str) -> MailTemplate:
    definition = _definition(event_key)
    return definition.templates[supported_locale(locale)]


def validate_template(event_key: str, locale: str, subject: str, text_body: str) -> None:
    definition = _definition(event_key)
    supported_locale(locale)
    _validate_content(definition, subject, text_body)


def render_mail(
    db: Session,
    *,
    event_key: str,
    locale: str,
    values: Mapping[str, str],
    design: str | None = None,
) -> RenderedMail:
    """Render the published revision or checked-in fallback without side effects."""
    definition = _definition(event_key)
    selected_locale = supported_locale(locale)
    if design is not None:
        operator = component("mail")
        if event_key != "email_otp" or operator is None:
            raise MailTemplateError("invalid_mail_design_event")
        try:
            subject, text, html = operator.render_hosted_code(design, selected_locale, values.get("code", ""))
        except ValueError as exc:
            raise MailTemplateError(str(exc)) from exc
        return RenderedMail(subject, text, None, html)
    slot = db.get(MailTemplateSlot, (event_key, selected_locale))
    revision = _revision_from_slot(db, slot, "published_revision_id") if slot else None
    if revision is None:
        template = definition.templates[selected_locale]
        revision_id = None
    else:
        if revision.event_key != event_key or revision.locale != selected_locale:
            raise MailTemplateError("revision_scope_mismatch")
        template = MailTemplate(revision.subject, revision.text_body)
        revision_id = revision.id
    return render_candidate(event_key, selected_locale, template, values, revision_id=revision_id)


def admin_template_state(db: Session, *, event_key: str, locale: str) -> MailTemplateAdminState:
    _definition(event_key)
    selected_locale = supported_locale(locale)
    slot = db.get(MailTemplateSlot, (event_key, selected_locale))
    history = tuple(
        db.execute(
            select(MailTemplateRevision)
            .where(
                MailTemplateRevision.event_key == event_key,
                MailTemplateRevision.locale == selected_locale,
            )
            .order_by(MailTemplateRevision.version.desc())
        )
        .scalars()
        .all()
    )
    previously_published_ids = _published_revision_ids(db, event_key, selected_locale)
    return MailTemplateAdminState(
        event_key=event_key,
        locale=selected_locale,
        slot_version=slot.version if slot else 0,
        builtin=builtin_template(event_key, selected_locale),
        draft=_revision_from_slot(db, slot, "draft_revision_id") if slot else None,
        published=_revision_from_slot(db, slot, "published_revision_id") if slot else None,
        history=history,
        rollback_history=tuple(
            revision
            for revision in history
            if revision.id in previously_published_ids and (slot is None or revision.id != slot.published_revision_id)
        ),
    )


def save_draft(
    db: Session,
    *,
    event_key: str,
    locale: str,
    subject: str,
    text_body: str,
    expected_version: int,
    actor: User,
) -> MailTemplateRevision:
    selected_locale = supported_locale(locale)
    validate_template(event_key, selected_locale, subject, text_body)
    slot = db.get(MailTemplateSlot, (event_key, selected_locale))
    current_version = slot.version if slot else 0
    if current_version != expected_version:
        raise MailTemplateConflict()

    latest_revision = db.scalar(
        select(func.max(MailTemplateRevision.version)).where(
            MailTemplateRevision.event_key == event_key,
            MailTemplateRevision.locale == selected_locale,
        )
    ) or 0
    revision = MailTemplateRevision(
        event_key=event_key,
        locale=selected_locale,
        version=latest_revision + 1,
        subject=subject,
        text_body=text_body,
        author_user_id=actor.id,
    )
    db.add(revision)
    db.flush()

    next_version = current_version + 1
    if slot is None:
        slot = MailTemplateSlot(
            event_key=event_key,
            locale=selected_locale,
            draft_revision_id=revision.id,
            published_revision_id=None,
            version=next_version,
        )
        db.add(slot)
        db.flush()
    else:
        _compare_and_swap_slot(
            db,
            event_key=event_key,
            locale=selected_locale,
            expected_version=current_version,
            draft_revision_id=revision.id,
            version=next_version,
        )
    record_audit(
        db,
        action="admin.mail_template.draft_saved",
        status="success",
        actor_user_id=actor.id,
        metadata={
            "event_key": event_key,
            "locale": selected_locale,
            "revision_id": revision.id,
            "revision_version": revision.version,
            "content_sha256": content_hash(subject, text_body),
        },
    )
    return revision


def publish_draft(
    db: Session,
    *,
    event_key: str,
    locale: str,
    expected_version: int,
    actor: User,
) -> MailTemplateRevision:
    slot = _required_slot(db, event_key, locale)
    _check_slot_version(slot, expected_version)
    revision = _revision_from_slot(db, slot, "draft_revision_id")
    if revision is None:
        raise MailTemplateError("draft_not_found")
    validate_template(event_key, slot.locale, revision.subject, revision.text_body)
    _compare_and_swap_slot(
        db,
        event_key=event_key,
        locale=slot.locale,
        expected_version=expected_version,
        published_revision_id=revision.id,
        version=expected_version + 1,
    )
    record_audit(
        db,
        action="admin.mail_template.published",
        status="success",
        actor_user_id=actor.id,
        metadata={
            "event_key": event_key,
            "locale": slot.locale,
            "revision_id": revision.id,
            "revision_version": revision.version,
            "content_sha256": content_hash(revision.subject, revision.text_body),
        },
    )
    return revision


def rollback_template(
    db: Session,
    *,
    event_key: str,
    locale: str,
    target_revision_id: str | None,
    expected_version: int,
    actor: User,
) -> MailTemplateRevision | None:
    _definition(event_key)
    selected_locale = supported_locale(locale)
    slot = db.get(MailTemplateSlot, (event_key, selected_locale))
    current_version = slot.version if slot else 0
    if current_version != expected_version:
        raise MailTemplateConflict()

    revision: MailTemplateRevision | None = None
    if target_revision_id:
        revision = db.get(MailTemplateRevision, target_revision_id)
        if not revision or revision.event_key != event_key or revision.locale != selected_locale:
            raise MailTemplateError("revision_not_found")
        if target_revision_id not in _published_revision_ids(db, event_key, selected_locale):
            raise MailTemplateError("revision_not_found")
        validate_template(event_key, selected_locale, revision.subject, revision.text_body)

    next_version = current_version + 1
    if slot is None:
        slot = MailTemplateSlot(
            event_key=event_key,
            locale=selected_locale,
            draft_revision_id=None,
            published_revision_id=None,
            version=next_version,
        )
        db.add(slot)
        db.flush()
    else:
        _compare_and_swap_slot(
            db,
            event_key=event_key,
            locale=selected_locale,
            expected_version=current_version,
            published_revision_id=target_revision_id,
            version=next_version,
        )
    record_audit(
        db,
        action="admin.mail_template.rolled_back",
        status="success",
        actor_user_id=actor.id,
        metadata={
            "event_key": event_key,
            "locale": selected_locale,
            "revision_id": revision.id if revision else "builtin",
            "revision_version": revision.version if revision else 0,
            "content_sha256": content_hash(revision.subject, revision.text_body) if revision else builtin_hash(event_key, selected_locale),
        },
    )
    return revision


def render_candidate(
    event_key: str,
    locale: str,
    template: MailTemplate,
    values: Mapping[str, str],
    *,
    revision_id: str | None,
) -> RenderedMail:
    selected_locale = supported_locale(locale)
    validate_template(event_key, selected_locale, template.subject, template.text)
    subject, body = _render_content(_definition(event_key), template, values)
    operator = component("mail")
    html = operator.render_message_html(
        selected_locale, subject, body, code=values.get("code") if event_key in {"email_otp", "step_up"} else None,
        code_heading=subject if event_key == "step_up" else None,
        action_url=values.get("url"),
    ) if operator is not None else None
    return RenderedMail(subject, body, revision_id, html)


def template_from_state(state: MailTemplateAdminState) -> tuple[MailTemplate, str | None]:
    if state.draft:
        return MailTemplate(state.draft.subject, state.draft.text_body), state.draft.id
    if state.published:
        return MailTemplate(state.published.subject, state.published.text_body), state.published.id
    return state.builtin, None


def preview_values(event_key: str, locale: str) -> dict[str, str]:
    allowed = _allowed_variables(_definition(event_key))
    samples = {
        "url": "https://invalid.example/preview?token=not-a-real-token",
        "code": "000000",
        "action": "TOTP enabled" if supported_locale(locale) == "en" else "включён TOTP",
        "app_name": get_settings().app_name,
    }
    return {key: samples[key] for key in allowed if key in samples}


def content_hash(subject: str, text_body: str) -> str:
    return hashlib.sha256(f"{subject}\0{text_body}".encode("utf-8")).hexdigest()


def builtin_hash(event_key: str, locale: str) -> str:
    template = builtin_template(event_key, locale)
    return content_hash(template.subject, template.text)


def _published_revision_ids(db: Session, event_key: str, locale: str) -> set[str]:
    events: Iterable[object] = db.execute(
        select(AuditEvent.metadata_json).where(
            AuditEvent.action.in_(
                ("admin.mail_template.published", "admin.mail_template.rolled_back")
            )
        )
    ).scalars()
    revision_ids: set[str] = set()
    for metadata in events:
        if not isinstance(metadata, Mapping):
            continue
        revision_id = metadata.get("revision_id")
        if (
            metadata.get("event_key") == event_key
            and metadata.get("locale") == locale
            and revision_id
            and revision_id != "builtin"
        ):
            revision_ids.add(str(revision_id))
    return revision_ids


def _definition(event_key: str) -> MailTemplateDefinition:
    try:
        return TEMPLATE_DEFINITIONS[event_key]
    except KeyError as exc:
        raise MailTemplateError("unsupported_event") from exc


def _allowed_variables(definition: MailTemplateDefinition) -> frozenset[str]:
    return definition.required | {"app_name"}


def _validate_content(definition: MailTemplateDefinition, subject: str, text_body: str) -> None:
    if not subject.strip() or len(subject) > MAX_SUBJECT_LENGTH or _has_control_characters(subject):
        raise MailTemplateError("invalid_subject")
    if not text_body.strip() or len(text_body) > MAX_BODY_LENGTH:
        raise MailTemplateError("invalid_body")
    allowed = _allowed_variables(definition)
    subject_variables = _placeholders(subject)
    body_variables = _placeholders(text_body)
    if subject_variables - allowed or body_variables - allowed:
        raise MailTemplateError("unsupported_variable")
    if not definition.required <= body_variables:
        raise MailTemplateError("required_variable_missing")


def _placeholders(value: str) -> set[str]:
    variables = set(_PLACEHOLDER.findall(value))
    residue = _PLACEHOLDER.sub("", value)
    if "{" in residue or "}" in residue:
        raise MailTemplateError("invalid_expression")
    return variables


def _render_content(
    definition: MailTemplateDefinition,
    template: MailTemplate,
    values: Mapping[str, str],
) -> tuple[str, str]:
    allowed = _allowed_variables(definition)
    unknown_values = set(values) - allowed
    if unknown_values:
        raise MailTemplateError("unsupported_value")
    render_values: dict[str, str] = {"app_name": get_settings().app_name}
    for key, value in values.items():
        if not isinstance(value, str) or len(value) > MAX_VALUE_LENGTH:
            raise MailTemplateError("invalid_value")
        render_values[key] = value
    variables = _placeholders(template.subject) | _placeholders(template.text)
    missing = variables - render_values.keys()
    if missing:
        raise MailTemplateError("required_value_missing")

    def replace(match: re.Match[str]) -> str:
        return render_values[match.group(1)]

    subject = _PLACEHOLDER.sub(replace, template.subject)
    body = _PLACEHOLDER.sub(replace, template.text)
    if len(subject) > MAX_SUBJECT_LENGTH or _has_control_characters(subject):
        raise MailTemplateError("invalid_rendered_subject")
    if len(body) > MAX_RENDERED_BODY_LENGTH:
        raise MailTemplateError("rendered_body_too_large")
    return subject, body


def _has_control_characters(value: str) -> bool:
    return any(unicodedata.category(character) == "Cc" for character in value)


def _revision_from_slot(
    db: Session,
    slot: MailTemplateSlot | None,
    pointer: str,
) -> MailTemplateRevision | None:
    if slot is None:
        return None
    revision_id = getattr(slot, pointer, None)
    if not revision_id:
        return None
    revision = db.get(MailTemplateRevision, revision_id)
    if revision is None or revision.event_key != slot.event_key or revision.locale != slot.locale:
        raise MailTemplateError("revision_scope_mismatch")
    return revision


def _required_slot(db: Session, event_key: str, locale: str) -> MailTemplateSlot:
    _definition(event_key)
    selected_locale = supported_locale(locale)
    slot = db.get(MailTemplateSlot, (event_key, selected_locale))
    if slot is None:
        raise MailTemplateError("draft_not_found")
    return slot


def _check_slot_version(slot: MailTemplateSlot, expected_version: int) -> None:
    if slot.version != expected_version:
        raise MailTemplateConflict()


def _compare_and_swap_slot(
    db: Session,
    *,
    event_key: str,
    locale: str,
    expected_version: int,
    version: int,
    draft_revision_id: str | None | object = _UNSET,
    published_revision_id: str | None | object = _UNSET,
) -> None:
    values: dict[str, object] = {"version": version}
    if draft_revision_id is not _UNSET:
        values["draft_revision_id"] = draft_revision_id
    if published_revision_id is not _UNSET:
        values["published_revision_id"] = published_revision_id
    result = cast(
        CursorResult[Any],
        db.execute(
            update(MailTemplateSlot)
            .where(
                MailTemplateSlot.event_key == event_key,
                MailTemplateSlot.locale == locale,
                MailTemplateSlot.version == expected_version,
            )
            .values(**values)
        ),
    )
    if result.rowcount != 1:
        raise MailTemplateConflict()


def is_storage_conflict(error: IntegrityError) -> bool:
    """Map unique slot/revision races to a neutral conflict response."""
    detail = str(error.orig).casefold()
    return any(marker in detail for marker in ("unique", "duplicate", "mail_template"))
