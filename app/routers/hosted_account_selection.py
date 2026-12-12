"""Hosted account chooser for a validated OIDC request."""


from __future__ import annotations

from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.config import get_settings
from app.csrf import csrf_token, verify_csrf
from app.db import get_db
from app.localization import configure_templates
from app.services import oauth_account_selection as selection
from app.services.login_presentation import prepare_login_presentation
from app.services.ui_identity import session_user
from app.services.ui_navigation import no_store
from app.ui_presentation import public_interface_context

router = APIRouter(prefix="/ui/select-account", tags=["user-ui"])
templates = Jinja2Templates(directory="app/templates", context_processors=[public_interface_context])
configure_templates(templates)


@router.get("")
def chooser(request: Request, db: Annotated[Session, Depends(get_db)], context: Annotated[str, Query()]):
    from app.routers.hosted_login import expired_form
    try:
        row = selection.load_selection(db, request, context)
        user = session_user(request, db)
        if (user.id if user else None) != row.user_id:
            raise HTTPException(400, "Попытка входа завершена. Начните вход заново.")
        prepare_login_presentation(request, db, selection.authorization_path(row.extra["oauth"]),
                                   compact=True, show_services=False)
        return no_store(templates.TemplateResponse(request, "ui/select_account.html", {
            "context": context, "csrf_token": csrf_token(request), "user": user,
            "account_unavailable": row.extra["oauth"].get("account_selection_reason") == "account_unavailable",
            "service_registration_available": selection.service_registration_available(row.extra["oauth"], user),
        }))
    except HTTPException as exc:
        return expired_form(request, exc)


@router.post("")
async def choose(request: Request, db: Annotated[Session, Depends(get_db)],
                 context: Annotated[str, Form()], action: Annotated[str, Form()]):
    from app.routers.hosted_login import expired_form
    verify_csrf(request, await request.form())
    # Resolve identity before acquiring the one-time row lock; GET identity resolution may commit.
    user = session_user(request, db)
    try:
        if action == "continue":
            token, values = selection.choose_current_account(db, request, context, user)
            response = no_store(RedirectResponse(selection.authorization_path(values), 303))
            response.set_cookie(selection.selection_cookie_name(values), token,
                max_age=selection.RESULT_TTL_SECONDS, path=selection.COOKIE_PATH,
                httponly=True, secure=get_settings().cookie_secure, samesite="lax")
        elif action == "another":
            login_context = selection.choose_another_account(db, request, context)
            response = no_store(RedirectResponse("/ui/login?" + urlencode({"context": login_context}), 303))
        elif action == "register":
            values = selection.choose_service_registration(db, request, context, user)
            response = no_store(RedirectResponse(selection.service_registration_redirect(values), 303))
        else:
            raise HTTPException(400, "invalid_request")
        db.commit()
        return response
    except HTTPException as exc:
        db.rollback()
        return expired_form(request, exc)
