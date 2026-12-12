"""Forms for the shared email-first hosted entry."""
from __future__ import annotations




from collections.abc import Mapping
from datetime import datetime, timedelta
import math
from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.csrf import csrf_token, verify_csrf
from app.db import get_db
from app.localization import configure_templates, current_locale
from app.ui_presentation import public_interface_context
from app.models import User
from app.services import hosted_email_login as email_login
from app.services import registration_documents
from app.services.ui_auth_context import create_auth_context, load_auth_context, continuation
from app.services.ui_identity import complete_hosted_login
from app.services.ui_navigation import no_store
from app.services.ui_options import render_auth_options
from app.services.login_presentation import prepare_login_presentation
from app.security import utcnow
from app.services.oauth_authorization import authorization_error_code

router = APIRouter(prefix="/ui/login/email", tags=["user-ui"])
templates = Jinja2Templates(directory="app/templates", context_processors=[public_interface_context])
configure_templates(templates)


def entry_form(request: Request, db: Session, *, context: str | None, next_path: str | None,
               error: str | None = None, status_code: int = 200, headers: Mapping[str, str] | None = None):
    if context:
        row = load_auth_context(db, request, context)
    else:
        context = create_auth_context(db, request, next_path=next_path)
        db.flush()
        row = load_auth_context(db, request, context)
    options = render_auth_options(db)
    documents = registration_documents.available_for_registration(db)
    if documents and "regional_documents" not in row.extra:
        row.extra = {**row.extra, "regional_documents": documents}
    options["allow_registration"] = options["allow_registration"] and documents is not None
    links = registration_documents.document_links(row.extra["locale"], context=context)
    db.commit()
    extended = "magic_link" in options["enabled_methods"] or options["providers"] or options["esia_providers"] or (options["allow_registration"] and options["phone_registration_enabled"])
    prepare_login_presentation(request, db, continuation(row), form_height=720 if extended else 620)
    return no_store(templates.TemplateResponse(request, "ui/email_entry.html", {
        "csrf_token": csrf_token(request), "context": context, "next": continuation(row),
        "error": error, "auth_privacy_url": links["privacy"] if documents else "/ui/privacy", **options,
    }, status_code=status_code, headers=headers))


def attempt_form(request: Request, db: Session, value: str, row, *, error=None, status_code=200, display_name="",
                 headers: Mapping[str, str] | None = None):
    prepare_login_presentation(request, db, row.extra.get("next"), compact=True, show_services=False)
    sent_at = row.extra.get("sent_at")
    resend_seconds = max(0, math.ceil((datetime.fromisoformat(sent_at) + timedelta(seconds=60) - utcnow()).total_seconds())) if sent_at else 0
    options = render_auth_options(db)
    documents = row.extra.get("regional_documents")
    links = registration_documents.document_links(row.extra.get("locale") or current_locale(request), attempt=value)
    return no_store(templates.TemplateResponse(request, "ui/email_confirm.html", {
        "csrf_token": csrf_token(request), "attempt": value,
        "restart": email_login.restart_path(db, request, value),
        "proved": bool(row.extra.get("proved")), "error": error,
        "display_name": display_name,
        "account_email": "Указанный адрес" if row.extra.get("hide_destination") else row.destination,
        "resend_seconds": resend_seconds, "documents": documents, "document_links": links,
        "documents_version": registration_documents.version(documents) if documents else None,
        "auth_privacy_url": links["privacy"] if documents else "/ui/privacy",
        "require_personal_data_consent": options["require_personal_data_consent"],
        "password_available": "password" in options["enabled_methods"],
    }, status_code=status_code, headers=headers))


def expired_form(request: Request, exc: HTTPException, *, restart: str = "/ui/login"):
    code = authorization_error_code(exc.detail)
    if code:
        from app.audit import request_id
        return no_store(templates.TemplateResponse(request, "ui/login_stopped.html", {
            "error_code": code, "error_reference": request_id(request),
        }, status_code=exc.status_code))
    return no_store(templates.TemplateResponse(request, "ui/email_expired.html", {
        "error": exc.detail,
        "restart": restart,
    }, status_code=exc.status_code))


def complete_login(request: Request, db: Session, user: User, next_path: str):

    location = complete_hosted_login(request, db, user, next_path, first_factor="email_otp")
    db.commit()
    return no_store(RedirectResponse(location, status_code=303))


@router.post("")
async def request_email(
    request: Request, db: Annotated[Session, Depends(get_db)],
    context: Annotated[str, Form()], email: Annotated[str, Form()],
):
    verify_csrf(request, await request.form())
    try:
        row = load_auth_context(db, request, context, lock=True)
    except HTTPException as exc:
        db.rollback()
        return expired_form(request, exc)
    try:
        value = email_login.start_email_login(db, request, row, email)
        db.commit()
    except HTTPException as exc:
        db.rollback()
        return entry_form(request, db, context=context, next_path=None,
                          error=str(exc.detail), status_code=exc.status_code, headers=exc.headers)
    return no_store(RedirectResponse("/ui/login/email?" + urlencode({"attempt": value}), 303))


@router.get("")
def email_get(request: Request, db: Annotated[Session, Depends(get_db)],
              attempt: Annotated[str, Query()]):
    try:

        if location := email_login.completed_email_continuation(db, request, attempt):
            return no_store(RedirectResponse(location, 303))
        row = email_login.load_email_login(db, request, attempt)
        return attempt_form(request, db, attempt, row)
    except HTTPException as exc:
        return expired_form(request, exc, restart=email_login.restart_path(db, request, attempt))


@router.post("/confirm")
async def confirm_email(
    request: Request, db: Annotated[Session, Depends(get_db)],
    attempt: Annotated[str, Form()], code: Annotated[str, Form()] = "",
    consent_personal_data: Annotated[str | None, Form()] = None,
    documents_version: Annotated[str | None, Form(max_length=64)] = None,
    action: Annotated[str, Form()] = "confirm",
    display_name: Annotated[str, Form()] = "",
):

    try:
        verify_csrf(request, await request.form())
    except HTTPException:
        if "text/html" not in request.headers.get("accept", ""):
            raise
        completed = email_login.completed_email_continuation(db, request, attempt) is not None
        notice_location = ("/ui/login/email?" + urlencode({"attempt": attempt}) if completed
                           else email_login.restart_path(db, request, attempt))
        return no_store(templates.TemplateResponse(request, "ui/email_form_stale.html", {
            "completed": completed, "continuation": notice_location,
        }, status_code=403))
    try:
        if action == "consent" and (location := email_login.completed_email_continuation(db, request, attempt)):
            return no_store(RedirectResponse(location, 303))
        row = email_login.load_email_login(db, request, attempt)
        if action == "resend":
            try:
                sent = email_login.resend_code(db, row)
            except HTTPException as exc:
                # Release the failed outbox transaction before reading the last valid delivery.
                db.rollback()
                if exc.status_code not in (429, 503):
                    raise
                row = email_login.load_email_login(db, request, attempt)
                return attempt_form(request, db, attempt, row, error=exc.detail,
                                    status_code=exc.status_code, headers=exc.headers)
            db.commit()
            return attempt_form(request, db, attempt, row,
                                error=None if sent else "Повторить отправку можно через минуту.")
        if not email_login.prove_email(db, row, code, request):
            db.commit()
            return attempt_form(request, db, attempt, row, error=email_login.INVALID_CODE, status_code=400)
        if email_login.needs_registration(db, request, row) and action != "consent":
            if "regional_documents" not in row.extra:
                row.extra = {**row.extra, "regional_documents": registration_documents.for_registration(db)}
            db.commit()
            return attempt_form(request, db, attempt, row)
        user = email_login.finish_email_login(db, row, request, consent=consent_personal_data in {"yes", "on", "true", "1"},
                                             display_name=display_name, documents_version=documents_version)
        return complete_login(request, db, user, row.extra["next"])
    except HTTPException as exc:
        db.commit()
        from app.services.account_profile import INVALID_DISPLAY_NAME
        if exc.detail == registration_documents.STALE:
            return attempt_form(request, db, attempt, row, error=exc.detail, status_code=409, display_name=display_name)
        if exc.status_code == 400 and (str(exc.detail).startswith("Нужно подтвердить") or exc.detail == INVALID_DISPLAY_NAME):
            return attempt_form(request, db, attempt, row, error=exc.detail, status_code=400, display_name=display_name)
        return expired_form(request, exc, restart=email_login.restart_path(db, request, attempt))
