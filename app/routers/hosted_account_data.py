
"""Native, owner-authorized account export and deletion forms."""
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.csrf import csrf_token, verify_csrf
from app.db import get_db
from app.localization import configure_templates
from app.models import User
from app.services.account_deletion import DEPENDENCY_CONFLICT, clear_deleted_identity, delete_own_account
from app.services.account_export import prepare_account_export
from app.services.export_response import AccountExportResponse
from app.services.ui_identity import current_user
from app.services.ui_navigation import no_store, render_message
from app.services.ui_step_up import has_confirmation
from app.ui_presentation import public_interface_context

router = APIRouter(prefix="/ui", tags=["user-ui"])
templates = Jinja2Templates(directory="app/templates", context_processors=[public_interface_context])
configure_templates(templates)


def _owner(request: Request, db: Session) -> User | RedirectResponse:
    user = current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    if user.must_change_password:
        return no_store(RedirectResponse("/ui/security/password", status_code=303))
    request.state.step_up_confirmed = has_confirmation(db, request, user)
    return user


def _page(request: Request, user: User, *, deleting=False, error=None, status_code=200, headers=None):
    response = no_store(templates.TemplateResponse(request, "ui/account_data.html", {
        "user": user, "csrf_token": csrf_token(request), "deleting": deleting, "error": error,
    }, status_code=status_code))
    if headers:
        response.headers.update(headers)
    return response


def _failure(request: Request, db: Session, identity: str, exc: HTTPException, *, deleting=False):
    db.rollback()
    if exc.status_code == 303:
        return no_store(RedirectResponse((exc.headers or {})["Location"], status_code=303))
    # A concurrent deletion can invalidate a previously loaded/expired User.
    db.expunge_all()
    owner = _owner(request, db)
    if isinstance(owner, RedirectResponse):
        return owner
    if deleting:
        record_audit(db, action="ui.account.delete", status="blocked" if exc.status_code in {401, 403, 409, 429} else "failed", request=request, actor_user_id=identity,
                     metadata={"http_status": exc.status_code})
    else:
        record_audit(db, action="ui.account.export", status="blocked" if exc.status_code in {401, 403, 409, 429} else "failed", request=request, actor_user_id=identity,
                     metadata={"http_status": exc.status_code})
    db.commit()
    db.expunge_all()
    owner = _owner(request, db)
    if isinstance(owner, RedirectResponse):
        return owner
    return _page(request, owner, deleting=deleting, error=exc.detail,
                 status_code=exc.status_code, headers=exc.headers)


@router.get("/profile/data")
def account_data_get(request: Request, db: Annotated[Session, Depends(get_db)]):
    owner = _owner(request, db)
    return owner if isinstance(owner, RedirectResponse) else _page(request, owner)


@router.get("/profile/delete")
def account_delete_get(request: Request, db: Annotated[Session, Depends(get_db)]):
    owner = _owner(request, db)
    return owner if isinstance(owner, RedirectResponse) else _page(request, owner, deleting=True)


@router.post("/profile/export")
async def account_export_post(request: Request, db: Annotated[Session, Depends(get_db)]):
    verify_csrf(request, await request.form())
    owner = _owner(request, db)
    if isinstance(owner, RedirectResponse):
        return owner
    identity = owner.id
    try:
        document = prepare_account_export(db, request, owner)
    except HTTPException as exc:
        return _failure(request, db, identity, exc)
    try:
        db.commit()
        return AccountExportResponse(document)
    except BaseException:
        document.content.close()
        db.rollback()
        raise


@router.post("/profile/delete")
async def account_delete_post(request: Request, db: Annotated[Session, Depends(get_db)],
                              confirm_user_id: Annotated[str, Form(max_length=64)] = "",
                              confirm_delete: Annotated[str, Form()] = ""):
    verify_csrf(request, await request.form())
    owner = _owner(request, db)
    if isinstance(owner, RedirectResponse):
        return owner
    identity = owner.id
    try:
        delete_own_account(db, request, owner, confirm_user_id, confirm_delete == "yes")
        db.commit()
    except HTTPException as exc:
        return _failure(request, db, identity, exc, deleting=True)
    except IntegrityError:
        return _failure(request, db, identity, HTTPException(409, DEPENDENCY_CONFLICT), deleting=True)
    clear_deleted_identity(request, identity)
    return no_store(RedirectResponse("/ui/account/deleted", status_code=303))


@router.get("/account/deleted")
def account_deleted_get(request: Request):
    if not request.session.pop("account_deleted_notice", False):
        return no_store(RedirectResponse("/ui/login", status_code=303))
    return render_message(request, templates, "Аккаунт удалён", "Вы вышли из {provider_name}. Данные в подключённых сервисах управляются самими сервисами.")
