

"""Superadmin SMTP configuration workflow."""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from typing import Any, cast

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.csrf import csrf_token, verify_csrf
from app.db import get_db
from app.deps import get_current_admin
from app.mailer import SmtpConfig, _mask_destination, mail_readiness, test_smtp_config, validate_smtp_config, valid_mail_address
from app.admin_templates import console_templates
from app.models import MailChannel, MailTransportCheck, MailTransportRevision, User
from app.secrets import resolve_secret
from app.services.admin_configuration import record_admin_config_event, secret_storage
from app.services.admin_security import commit_test_authorization, require_provider_change_mfa
from app.operator_runtime import component

router = APIRouter(prefix="/admin/mail", tags=["admin"])
templates = console_templates()


def _superadmin(admin: User) -> None:
    if not admin.is_superuser or not admin.is_active:
        raise HTTPException(status_code=403, detail="Superadministrator required")


def _channel(db: Session) -> MailChannel:
    channel = db.get(MailChannel, 1)
    if channel is None:
        channel = MailChannel(id=1, source="environment", version=0)
        db.add(channel)
        db.flush()
    return channel


def _revision_config(revision: MailTransportRevision) -> SmtpConfig:
    return SmtpConfig(
        revision.host, revision.port, revision.tls_mode, revision.username,
        resolve_secret(secret_ref=revision.secret_ref, secret_ciphertext=revision.secret_ciphertext, purpose="mail-transport"),
        revision.from_address, revision.reply_to, revision.id,
    )


def _test_cooldown_active(tested_at: datetime | None) -> bool:
    if tested_at is None:
        return False
    if tested_at.tzinfo is None:
        tested_at = tested_at.replace(tzinfo=timezone.utc)
    return tested_at > datetime.now(timezone.utc) - timedelta(seconds=60)


@router.get("", response_class=HTMLResponse)
def mail_page(request: Request, db: Session = Depends(get_db), admin: User = Depends(get_current_admin)) -> HTMLResponse:
    _superadmin(admin)
    channel = db.get(MailChannel, 1)
    revisions = db.scalars(select(MailTransportRevision).order_by(MailTransportRevision.version.desc())).all()
    latest_checks = {}
    for revision in revisions:
        latest_checks[revision.id] = db.scalar(
            select(MailTransportCheck).where(MailTransportCheck.revision_id == revision.id)
            .order_by(MailTransportCheck.created_at.desc()).limit(1)
        )
    console = component("console")
    budget = console.operator_budget_status(db) if console is not None else None
    db.commit()
    return templates.TemplateResponse(request, "admin/mail.html", {
        "admin": admin, "csrf_token": csrf_token(request), "channel": channel,
        "revisions": revisions, "checks": latest_checks, "readiness": mail_readiness(db),
        "flash": request.session.pop("flash", None),
        "budget": budget,
    })


def _verified_change(
    request: Request, db: Session, admin: User, form: Mapping[str, object]
) -> None:
    _superadmin(admin)
    verify_csrf(request, form)
    require_provider_change_mfa(request=request, db=db, admin=admin, mfa_code=str(form.get("mfa_code", "")), force=True)


@router.post("/drafts")
async def create_draft(request: Request, db: Session = Depends(get_db), admin: User = Depends(get_current_admin)) -> RedirectResponse:
    form = await request.form()
    _verified_change(request, db, admin, form)
    latest = db.scalar(select(MailTransportRevision).order_by(MailTransportRevision.version.desc()).limit(1))
    try:
        secret_ref, secret_ciphertext = secret_storage(str(form.get("secret", "")), str(form.get("secret_ref", "")), purpose="mail-transport")
        if (
            not secret_ref and not secret_ciphertext and latest
            and str(form.get("host", "")).strip() == latest.host
            and int(str(form.get("port", "587"))) == latest.port
            and str(form.get("tls_mode", "starttls")) == latest.tls_mode
            and (str(form.get("username", "")).strip() or None) == latest.username
        ):
            secret_ref, secret_ciphertext = latest.secret_ref, latest.secret_ciphertext
        config = SmtpConfig(
            str(form.get("host", "")).strip(), int(str(form.get("port", "587"))),
            str(form.get("tls_mode", "starttls")), str(form.get("username", "")).strip() or None,
            "stored" if secret_ref or secret_ciphertext else None,
            str(form.get("from_address", "")).strip(), str(form.get("reply_to", "")).strip() or None,
        )
        validate_smtp_config(config)
        if secret_ref and not (secret_ref.startswith("env:") or secret_ref.startswith("file:")):
            raise ValueError("invalid_secret_ref")
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid SMTP configuration") from exc
    revision = MailTransportRevision(
        version=(latest.version if latest else 0) + 1, host=config.host, port=config.port,
        tls_mode=config.tls_mode, username=config.username, from_address=config.from_address,
        reply_to=config.reply_to, secret_ref=secret_ref, secret_ciphertext=secret_ciphertext,
        created_by_user_id=admin.id,
    )
    db.add(revision)
    try:
        db.flush()
        _channel(db)
        record_admin_config_event(db, admin=admin, entity_type="mail_transport", entity_id=revision.id,
                                  action="draft", before=None, after={"version": revision.version, "tls_mode": revision.tls_mode})
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Mail revision changed concurrently") from exc
    request.session["flash"] = "Черновик сохранён. Проверьте его тестовым письмом."
    return RedirectResponse("/admin/mail", status_code=303)


@router.post("/drafts/{revision_id}/test")
async def test_draft(revision_id: str, request: Request, db: Session = Depends(get_db), admin: User = Depends(get_current_admin)) -> RedirectResponse:
    form = await request.form()
    _verified_change(request, db, admin, form)
    revision = db.get(MailTransportRevision, revision_id)
    if revision is None:
        raise HTTPException(status_code=404)
    recipient = str(form.get("recipient", "")).strip()
    if not valid_mail_address(recipient):
        raise HTTPException(status_code=400, detail="Invalid email address")
    if db.get(MailChannel, 1) is None:
        try:
            with db.begin_nested():
                _channel(db)
        except IntegrityError:
            # A concurrent creator won. Keep the outer TOTP claim and verify the singleton below.
            pass
    # Serialize reservations across app instances before starting the SMTP call.
    channel = db.execute(select(MailChannel).where(MailChannel.id == 1).with_for_update()).scalar_one_or_none()
    if channel is None:
        raise HTTPException(status_code=409, detail="Mail channel changed concurrently")
    latest = db.scalar(select(MailTransportCheck).order_by(MailTransportCheck.created_at.desc()).limit(1))
    if _test_cooldown_active(latest.created_at if latest else None):
        raise HTTPException(status_code=429, detail="Retry the test later")
    check = MailTransportCheck(
        revision_id=revision_id, recipient_masked=_mask_destination(recipient),
        success=False, error_category="pending",
    )
    version = revision.version
    admin = commit_test_authorization(db, request, admin, reservation=check)
    revision = db.get(MailTransportRevision, revision_id, populate_existing=True)
    if not revision or revision.version != version:
        raise HTTPException(status_code=409, detail="Mail revision changed concurrently")
    try:
        category = test_smtp_config(_revision_config(revision), recipient, db=db)
    except Exception:
        category = "configuration"
    check.success = category is None
    check.error_category = category
    record_admin_config_event(db, admin=admin, entity_type="mail_transport", entity_id=revision_id,
                              action="test", before=None, after={"success": category is None, "category": category})
    db.commit()
    request.session["flash"] = "SMTP принял тестовое письмо." if category is None else f"Тест не пройден: {category}."
    return RedirectResponse("/admin/mail", status_code=303)




@router.post("/drafts/{revision_id}/publish")
async def publish_draft(revision_id: str, request: Request, db: Session = Depends(get_db), admin: User = Depends(get_current_admin)) -> RedirectResponse:
    form = await request.form()
    _verified_change(request, db, admin, form)
    revision = db.get(MailTransportRevision, revision_id)
    check = db.scalar(select(MailTransportCheck).where(MailTransportCheck.revision_id == revision_id)
                      .order_by(MailTransportCheck.created_at.desc()).limit(1))
    if not revision or not check or not check.success:
        raise HTTPException(status_code=409, detail="Successful test required for this revision")
    channel = _channel(db)
    expected = int(str(form.get("version", "-1")))
    changed = cast(
        CursorResult[Any],
        db.execute(
            update(MailChannel)
            .where(MailChannel.id == 1, MailChannel.version == expected)
            .values(source="managed", active_revision_id=revision_id, version=expected + 1)
        ),
    ).rowcount
    if not changed:
        db.rollback()
        raise HTTPException(status_code=409, detail="Mail source changed concurrently")
    record_admin_config_event(db, admin=admin, entity_type="mail_channel", entity_id="1", action="publish",
                              before={"source": channel.source, "revision": channel.active_revision_id},
                              after={"source": "managed", "revision": revision_id})
    db.commit()
    request.session["flash"] = "Почтовый канал опубликован."
    return RedirectResponse("/admin/mail", status_code=303)


@router.post("/source")
async def select_source(request: Request, db: Session = Depends(get_db), admin: User = Depends(get_current_admin)) -> RedirectResponse:
    form = await request.form()
    _verified_change(request, db, admin, form)
    source = str(form.get("source", ""))
    if source != "environment":
        raise HTTPException(status_code=400)
    channel = _channel(db)
    expected = int(str(form.get("version", "-1")))
    changed = cast(
        CursorResult[Any],
        db.execute(
            update(MailChannel)
            .where(MailChannel.id == 1, MailChannel.version == expected)
            .values(source="environment", active_revision_id=None, version=expected + 1)
        ),
    ).rowcount
    if not changed:
        db.rollback()
        raise HTTPException(status_code=409, detail="Mail source changed concurrently")
    record_admin_config_event(db, admin=admin, entity_type="mail_channel", entity_id="1", action="environment",
                              before={"source": channel.source, "revision": channel.active_revision_id},
                              after={"source": "environment"})
    db.commit()
    request.session["flash"] = "Выбран SMTP из окружения."
    return RedirectResponse("/admin/mail", status_code=303)
