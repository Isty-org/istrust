"""Public operator documents and the exact disclosures of an ongoing registration."""


from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.config import get_settings
from app.operator_runtime import enabled
from app.db import get_db
from app.localization import configure_templates, current_locale
from app.services.hosted_email_login import load_email_login
from app.services.registration_documents import current_documents, document_links, snapshot
from app.services.ui_auth_context import load_auth_context
from app.services.ui_navigation import no_store
from app.ui_presentation import public_interface_context

router = APIRouter(prefix="/ui", tags=["user-ui"])
templates = Jinja2Templates(directory="app/templates", context_processors=[public_interface_context])
configure_templates(templates)


def render_document(request: Request, db: Session, kind: Literal["privacy", "terms"], *,
                    context: str | None, attempt: str | None):
    try:
        if context and attempt:
            raise HTTPException(400, "Откройте документ по ссылке из формы входа.")
        if context or attempt:
            row = (load_email_login(db, request, attempt) if attempt
                   else load_auth_context(db, request, context or ""))
            documents = row.extra.get("regional_documents")
            if not documents or documents.get("region") != get_settings().account_region:
                raise HTTPException(400, "Откройте документ по ссылке из формы входа.")
            documents = snapshot(documents)
        else:
            documents = current_documents()
    except HTTPException as exc:
        from app.routers.hosted_login import expired_form
        return expired_form(request, exc)
    links = document_links(current_locale(request), context=context, attempt=attempt)
    return no_store(templates.TemplateResponse(request, "ui/document.html", {
        "documents": documents, "document_kind": kind,
        "operator_region": enabled("regional"), "document_text": documents.get("policy" if kind == "privacy" else "terms"),
        "document_url": documents.get("policy_url" if kind == "privacy" else "terms_url"),
        "document_revision": documents["policy_revision" if kind == "privacy" else "terms_revision"],
        "document_links": links,
        "auth_privacy_url": links["privacy"],
    }))


@router.get("/privacy")
def privacy(request: Request, db: Annotated[Session, Depends(get_db)],
            context: Annotated[str | None, Query(max_length=256)] = None,
            attempt: Annotated[str | None, Query(max_length=256)] = None):
    return render_document(request, db, "privacy", context=context, attempt=attempt)


@router.get("/terms")
def terms(request: Request, db: Annotated[Session, Depends(get_db)],
          context: Annotated[str | None, Query(max_length=256)] = None,
          attempt: Annotated[str | None, Query(max_length=256)] = None):
    return render_document(request, db, "terms", context=context, attempt=attempt)
