from __future__ import annotations







from collections.abc import Callable, Mapping
from typing import Annotated, Any

from email_validator import EmailNotValidError, validate_email
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.csrf import csrf_token, verify_csrf
from app.db import get_db
from app.deps import get_current_admin
from app.admin_templates import console_templates
from app.localization import current_locale, translate
from app.mailer import send_transactional_email
from app.models import MailTemplateSlot, User
from app.rate_limit import SlidingWindowRateLimiter
from app.services.admin_security import commit_test_authorization, require_provider_change_mfa
from app.services.mail_transport_state import transport_state
from app.operator_runtime import component
from app.services.mail_templates import (
    LOCALES,
    TEMPLATE_DEFINITIONS,
    MailTemplate,
    MailTemplateConflict,
    MailTemplateError,
    admin_template_state,
    content_hash,
    preview_values,
    publish_draft,
    render_candidate,
    rollback_template,
    save_draft,
    template_from_state,
)


router = APIRouter(prefix="/admin/mail/templates", tags=["admin-mail-templates"])
templates = console_templates()
_fallback_test_limiter = SlidingWindowRateLimiter(default_limit=5, period_seconds=300)

TestMailSender = Callable[[str, str, str, str | None], object]

_EVENT_LABELS = {
    "email_verify": "Подтверждение email",
    "password_reset": "Сброс пароля",
    "magic_link": "Вход по ссылке",
    "email_otp": "Код входа",
    "step_up": "Подтверждение действия",
    "mfa_backup_code_used": "Использован резервный код MFA",
    "mfa_factor_changed": "Изменение MFA",
}

_ERROR_MESSAGES = {
    "invalid_subject": "Тема обязательна, не должна содержать переносы строк и ограничена 200 символами.",
    "invalid_body": "Текст письма обязателен и ограничен 10 000 символами.",
    "invalid_expression": "В шаблоне есть незакрытая скобка или недопустимое выражение.",
    "unsupported_variable": "В шаблоне есть неизвестная переменная.",
    "required_variable_missing": "В тексте не хватает обязательной переменной для этого события.",
    "unsupported_value": "В шаблон передано неизвестное значение.",
    "invalid_value": "Значение слишком длинное или имеет неверный тип.",
    "required_value_missing": "Не удалось использовать выбранную версию шаблона.",
    "invalid_rendered_subject": "Тема после подстановки содержит недопустимый символ или слишком длинная.",
    "rendered_body_too_large": "Подстановка создала слишком длинное письмо.",
    "revision_not_found": "Не удалось использовать выбранную версию шаблона.",
    "revision_scope_mismatch": "Не удалось использовать выбранную версию шаблона.",
    "draft_not_found": "Сначала сохраните корректный черновик.",
    "concurrent_change": "Изменение уже сохранено другим администратором. Обновите страницу и повторите действие.",
    "test_send_failed": "Не удалось отправить тестовое письмо. Проверьте настройки почты.",
    "preview_required": "Перед публикацией просмотрите актуальный черновик.",
}


def get_template_test_sender(request: Request, db: Annotated[Session, Depends(get_db)]) -> TestMailSender:
    """Use the active transport and stage its delivery event in this request."""
    def send(recipient: str, subject: str, text: str, revision_id: str | None) -> object:
        event_key = request.path_params["event_key"]
        locale = request.path_params["locale"]
        values = preview_values(event_key, locale)
        mail = component("mail")
        html = mail.render_message_html(
            locale, subject, text,
            code=values.get("code") if event_key in {"email_otp", "step_up"} else None,
            code_heading=subject if event_key == "step_up" else None,
            action_url=values.get("url"),
        ) if mail is not None else None
        return send_transactional_email(
            db, to_email=recipient, subject=subject, text=text,
            event_key="mail_template_test", template_revision_id=revision_id,
            html=html,
        )

    return send


def get_template_test_rate_limiter(request: Request) -> Any:
    """Use the application's shared limiter, with a local fallback for isolated router tests."""
    return getattr(request.app.state, "rate_limiter", _fallback_test_limiter)


def _check_event_locale(event_key: str, locale: str) -> None:
    if event_key not in TEMPLATE_DEFINITIONS or locale not in LOCALES:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Неизвестное почтовое событие или язык.")


def _expected_version(value: object) -> int:
    try:
        version = int(str(value))
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Некорректная версия шаблона.") from exc
    if version < 0:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Некорректная версия шаблона.")
    return version


def _admin_page(
    request: Request,
    db: Session,
    admin: User,
    event_key: str,
    locale: str,
    *,
    error: str | None = None,
    preview: object | None = None,
    editor_subject: str | None = None,
    editor_text: str | None = None,
    status_code: int = status.HTTP_200_OK,
) -> HTMLResponse:
    _check_event_locale(event_key, locale)
    state = admin_template_state(db, event_key=event_key, locale=locale)
    selected_template, _selected_revision = template_from_state(state)
    subject = editor_subject if editor_subject is not None else selected_template.subject
    body = editor_text if editor_text is not None else selected_template.text
    display_preview = preview
    if display_preview is None:
        try:
            display_preview = render_candidate(event_key, locale, MailTemplate(subject, body),
                                               preview_values(event_key, locale), revision_id=None)
        except MailTemplateError:
            display_preview = None
    error_copy = _ERROR_MESSAGES.get(error or "")
    response = templates.TemplateResponse(
        request,
        "admin/mail_templates.html",
        {
            "request": request,
            "admin": admin,
            "csrf_token": csrf_token(request),
            "flash": _pop_flash_message(request),
            "title": "Транзакционные письма",
            "event_key": event_key,
            "locale": locale,
            "event_labels": _EVENT_LABELS,
            "event_keys": tuple(TEMPLATE_DEFINITIONS),
            "locales": LOCALES,
            "state": state,
            "selected_template": selected_template,
            "editor_subject": subject,
            "editor_text": body,
            "preview": preview,
            "display_preview": display_preview,
            "error": translate(error_copy, current_locale(request), catalog_scope="admin/mail_templates.html") if error_copy else None,
            "event_labels_translated": {
                key: translate(label, current_locale(request), catalog_scope="admin/mail_templates.html")
                for key, label in _EVENT_LABELS.items()
            },
        },
        status_code=status_code,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


def _redirect(event_key: str, locale: str) -> RedirectResponse:
    response = RedirectResponse(
        f"/admin/mail/templates/{event_key}/{locale}",
        status_code=status.HTTP_303_SEE_OTHER,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


def _pop_flash_message(request: Request) -> str | None:
    message = request.session.pop("flash", None)
    return str(message) if message else None


def _verify_change_mfa(request: Request, db: Session, admin: User, form: Mapping[str, object]) -> None:
    require_provider_change_mfa(
        request=request,
        db=db,
        admin=admin,
        mfa_code=str(form.get("mfa_code") or ""),
        force=True,
    )


def _delivery_was_accepted(result: object) -> bool:
    delivery_status = getattr(result, "status", None)
    return str(getattr(delivery_status, "value", delivery_status) or "").casefold() == "accepted"


@router.get("", response_class=HTMLResponse)
@router.get("/", response_class=HTMLResponse, include_in_schema=False)
def templates_get(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
    event_key: str = "email_otp",
    locale: str | None = None,
):
    selected_locale = locale or current_locale(request)
    _check_event_locale(event_key, selected_locale)
    return _admin_page(request, db, admin, event_key, selected_locale)


@router.get("/{event_key}/{locale}", response_class=HTMLResponse)
def template_get(
    event_key: str,
    locale: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    _check_event_locale(event_key, locale)
    return _admin_page(request, db, admin, event_key, locale)


@router.post("/{event_key}/{locale}/draft", response_class=HTMLResponse)
async def draft_post(
    event_key: str,
    locale: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    _check_event_locale(event_key, locale)
    form = await request.form()
    verify_csrf(request, form)
    subject = str(form.get("subject") or "")
    text_body = str(form.get("text_body") or "")
    try:
        save_draft(
            db,
            event_key=event_key,
            locale=locale,
            subject=subject,
            text_body=text_body,
            expected_version=_expected_version(form.get("expected_version")),
            actor=admin,
        )
        db.commit()
        request.session["flash"] = "Настройка черновика сохранена."
        return _redirect(event_key, locale)
    except MailTemplateError as exc:
        db.rollback()
        return _admin_page(
            request,
            db,
            admin,
            event_key,
            locale,
            error="concurrent_change" if isinstance(exc, MailTemplateConflict) else exc.code,
            editor_subject=subject,
            editor_text=text_body,
            status_code=status.HTTP_409_CONFLICT if isinstance(exc, MailTemplateConflict) else status.HTTP_400_BAD_REQUEST,
        )
    except IntegrityError:
        db.rollback()
        return _admin_page(
            request,
            db,
            admin,
            event_key,
            locale,
            error="concurrent_change",
            editor_subject=subject,
            editor_text=text_body,
            status_code=status.HTTP_409_CONFLICT,
        )


@router.post("/{event_key}/{locale}/preview", response_class=HTMLResponse)
async def preview_post(
    event_key: str,
    locale: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    _check_event_locale(event_key, locale)
    form = await request.form()
    verify_csrf(request, form)
    subject = str(form.get("subject") or "")
    text_body = str(form.get("text_body") or "")
    try:
        expected_version = _expected_version(form.get("expected_version"))
        state = admin_template_state(db, event_key=event_key, locale=locale)
        if state.slot_version != expected_version:
            raise MailTemplateConflict()
        rendered = render_candidate(
            event_key,
            locale,
            MailTemplate(subject, text_body),
            preview_values(event_key, locale),
            revision_id=None,
        )
    except MailTemplateError as exc:
        return _admin_page(
            request,
            db,
            admin,
            event_key,
            locale,
            error=exc.code,
            editor_subject=subject,
            editor_text=text_body,
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    request.session["mail_template_preview"] = {
        "event_key": event_key,
        "locale": locale,
        "slot_version": expected_version,
        "revision_id": state.draft.id if state.draft else None,
        "content_sha256": content_hash(subject, text_body),
    }
    return _admin_page(
        request,
        db,
        admin,
        event_key,
        locale,
        preview=rendered,
        editor_subject=subject,
        editor_text=text_body,
    )


@router.post("/{event_key}/{locale}/test", response_class=HTMLResponse)
async def test_post(
    event_key: str,
    locale: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
    sender: Annotated[TestMailSender, Depends(get_template_test_sender)],
    limiter: Annotated[Any, Depends(get_template_test_rate_limiter)],
):
    _check_event_locale(event_key, locale)
    form = await request.form()
    verify_csrf(request, form)
    _verify_change_mfa(request, db, admin, form)
    recipient = _validated_recipient(str(form.get("recipient") or ""))
    limiter.check_or_429(f"mail-template-test:{admin.id}", limit=5, period_seconds=300)

    state = admin_template_state(db, event_key=event_key, locale=locale)
    selected, revision_id = template_from_state(state)
    values = preview_values(event_key, locale)
    try:
        rendered = render_candidate(event_key, locale, selected, values, revision_id=revision_id)
    except MailTemplateError as exc:
        record_audit(
            db,
            action="admin.mail_template.test",
            status="failed",
            request=request,
            actor_user_id=admin.id,
            metadata={
                "event_key": event_key,
                "locale": locale,
                "revision_id": revision_id or "builtin",
                "reason": exc.code,
            },
        )
        db.commit()
        return _admin_page(
            request,
            db,
            admin,
            event_key,
            locale,
            error=exc.code,
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    test_subject = f"[TEST] {rendered.subject}"
    test_body = f"[TEST]\n\n{rendered.text}"
    transport = transport_state(db)
    admin = commit_test_authorization(db, request, admin)
    version = db.scalar(select(MailTemplateSlot.version).where(
        MailTemplateSlot.event_key == event_key, MailTemplateSlot.locale == locale,
    ))
    if (version or 0) != state.slot_version or transport_state(db) != transport:
        raise HTTPException(409, "Настройки отправки изменились. Повторите проверку.")
    try:
        result = sender(recipient, test_subject, test_body, revision_id)
        if not _delivery_was_accepted(result):
            raise RuntimeError("delivery_not_accepted")
    except Exception:
        record_audit(
            db,
            action="admin.mail_template.test",
            status="failed",
            request=request,
            actor_user_id=admin.id,
            metadata={
                "event_key": event_key,
                "locale": locale,
                "revision_id": revision_id or "builtin",
                "reason": "delivery_not_accepted",
            },
        )
        db.commit()
        return _admin_page(
            request,
            db,
            admin,
            event_key,
            locale,
            error="test_send_failed",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )

    record_audit(
        db,
        action="admin.mail_template.test",
        status="success",
        request=request,
        actor_user_id=admin.id,
        metadata={
            "event_key": event_key,
            "locale": locale,
            "revision_id": revision_id or "builtin",
            "result": "accepted",
        },
    )
    db.commit()
    request.session["flash"] = "Тестовое письмо принято к отправке."
    return _redirect(event_key, locale)


@router.post("/{event_key}/{locale}/publish", response_class=HTMLResponse)
async def publish_post(
    event_key: str,
    locale: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    _check_event_locale(event_key, locale)
    form = await request.form()
    verify_csrf(request, form)
    expected_version = _expected_version(form.get("expected_version"))
    state = admin_template_state(db, event_key=event_key, locale=locale)
    preview_marker = request.session.get("mail_template_preview")
    if (
        not state.draft
        or state.slot_version != expected_version
        or not isinstance(preview_marker, dict)
        or preview_marker.get("event_key") != event_key
        or preview_marker.get("locale") != locale
        or preview_marker.get("slot_version") != expected_version
        or preview_marker.get("revision_id") != state.draft.id
        or preview_marker.get("content_sha256") != content_hash(state.draft.subject, state.draft.text_body)
    ):
        return _admin_page(
            request,
            db,
            admin,
            event_key,
            locale,
            error="preview_required",
            status_code=status.HTTP_409_CONFLICT,
        )
    _verify_change_mfa(request, db, admin, form)
    try:
        publish_draft(
            db,
            event_key=event_key,
            locale=locale,
            expected_version=expected_version,
            actor=admin,
        )
        db.commit()
    except MailTemplateError as exc:
        db.rollback()
        return _admin_page(
            request,
            db,
            admin,
            event_key,
            locale,
            error="concurrent_change" if isinstance(exc, MailTemplateConflict) else exc.code,
            status_code=status.HTTP_409_CONFLICT,
        )
    except IntegrityError:
        db.rollback()
        return _admin_page(
            request,
            db,
            admin,
            event_key,
            locale,
            error="concurrent_change",
            status_code=status.HTTP_409_CONFLICT,
        )
    request.session.pop("mail_template_preview", None)
    request.session["flash"] = "Черновик опубликован."
    return _redirect(event_key, locale)


@router.post("/{event_key}/{locale}/rollback", response_class=HTMLResponse)
async def rollback_post(
    event_key: str,
    locale: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    _check_event_locale(event_key, locale)
    form = await request.form()
    verify_csrf(request, form)
    _verify_change_mfa(request, db, admin, form)
    target_revision_id = str(form.get("target_revision_id") or "").strip() or None
    try:
        rollback_template(
            db,
            event_key=event_key,
            locale=locale,
            target_revision_id=target_revision_id,
            expected_version=_expected_version(form.get("expected_version")),
            actor=admin,
        )
        db.commit()
    except MailTemplateError as exc:
        db.rollback()
        return _admin_page(
            request,
            db,
            admin,
            event_key,
            locale,
            error="concurrent_change" if isinstance(exc, MailTemplateConflict) else exc.code,
            status_code=status.HTTP_409_CONFLICT,
        )
    except IntegrityError:
        db.rollback()
        return _admin_page(
            request,
            db,
            admin,
            event_key,
            locale,
            error="concurrent_change",
            status_code=status.HTTP_409_CONFLICT,
        )
    request.session["flash"] = "Текст восстановлен."
    return _redirect(event_key, locale)


def _validated_recipient(value: str) -> str:
    if not value or len(value) > 320 or any(character in value for character in ("\r", "\n", "\x00")):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Проверьте адрес тестового получателя.")
    try:
        return validate_email(value, check_deliverability=False).normalized
    except EmailNotValidError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Проверьте адрес тестового получателя.",
        ) from None
