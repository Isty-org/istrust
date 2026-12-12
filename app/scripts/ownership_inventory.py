"""Classify one region's historical accounts using only pre-migration columns.

Run as a module or pipe this file to python - in a previous release. Keep the
decision query here so the preflight and the migration use the same evidence.
"""



from __future__ import annotations

from collections.abc import Iterator
import json
import sys

from sqlalchemy import and_, case, func, or_, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db import SessionLocal
from app.config import get_settings
from app.security import hash_token
from app.models import (
    AuditEvent, BackupCode, ClientAdminAssignment, ExternalIdentity, MfaFactor,
    RegistrationReceipt, User,
)

DECISIONS = ("pending_self", "ambiguous_self", "verified", "manual", "managed")
_SELF = ("user.register", "ui.register")
_PROOF = (
    "ui.email.confirm", "ui.otp.email.confirm", "auth.otp.email.confirm",
    "ui.magic.login", "auth.magic_link.confirm", "ui.email.verify", "auth.email.verify",
)
_RESET = ("ui.password_reset", "auth.password_reset.confirm")
_MANAGED = ("admin.setup", "provisioning.user.create", "provisioning.password.reset")
_HOSTED = "ui.email.registration"


def _evidence():
    """One aggregate per subject. An administrator editing an email is the actor."""
    action, at = AuditEvent.action, AuditEvent.created_at
    metadata = AuditEvent.metadata_json
    subject = case(
        (action == "admin.user.toggle", metadata["target_user_id"].as_string()),
        else_=AuditEvent.actor_user_id,
    )
    # The arrays contain canonical field names. Match a complete JSON string
    # on both SQLite and PostgreSQL without selecting metadata into Python.
    reassigned = or_(
        and_(action == "admin.user.toggle", metadata["changed_fields"].as_string().contains('"email"')),
        and_(action == "ui.profile.update", metadata["fields"].as_string().contains('"email"')),
    )
    return select(
        subject.label("subject"),
        func.count(case((action.in_(_SELF), at))).label("registrations"),
        func.max(case((action.in_(_SELF), at))).label("registered"),
        func.min(case((action.in_(_PROOF), at))).label("proved"),
        func.max(case((action.in_(_RESET), at))).label("recovered"),
        func.max(case((action.in_(_MANAGED), at))).label("managed"),
        func.max(case((action == _HOSTED, at))).label("hosted"),
        func.max(case((reassigned, at))).label("reassigned"),
    ).where(
        AuditEvent.status == "success",
        action.in_((*_SELF, *_PROOF, *_RESET, *_MANAGED, _HOSTED,
                    "admin.user.toggle", "ui.profile.update")),
    ).group_by(subject).subquery()


def _decision_query():
    history = _evidence()
    facts = history.c
    managed = or_(
        User.is_superuser, User.role != "user", User.must_change_password,
        User.provisioned_by_client.is_not(None), User.provisioned_reference.is_not(None),
        User.id.in_(select(ClientAdminAssignment.user_id)), facts.managed.is_not(None),
    )
    hosted = or_(facts.hosted.is_not(None), User.id.in_(select(RegistrationReceipt.user_id)))
    uncertain = or_(
        ~User.is_active, User.normalized_email.is_(None), User.normalized_email == "",
        facts.reassigned.is_not(None), facts.registrations > 1,
        and_(facts.registered.is_not(None), hosted), facts.proved < facts.registered,
        and_(~User.email_verified, or_(hosted, facts.proved.is_not(None))),
    )
    # A successful mail reset replaces the original password. A password change
    # using a previously known password, or a login, gives no such evidence.
    recovered = and_(
        User.password_hash.is_not(None), facts.recovered.is_not(None),
        or_(facts.registered.is_(None), facts.recovered > facts.registered),
    )
    retained_methods = or_(
        User.password_hash.is_not(None), User.phone.is_not(None), User.mfa_required,
        User.id.in_(select(ExternalIdentity.user_id)),
        User.id.in_(select(MfaFactor.user_id).where(MfaFactor.confirmed.is_(True))),
        User.id.in_(select(BackupCode.user_id).where(
            BackupCode.revoked_at.is_(None), BackupCode.used_at.is_(None),
        )),
    )
    decision = case(
        (managed, "managed"),
        (uncertain, "manual"),
        (or_(hosted, recovered), "verified"),
        (and_(facts.registered.is_not(None), ~User.email_verified), "pending_self"),
        (and_(facts.registered.is_not(None), retained_methods), "ambiguous_self"),
        (and_(User.email_verified, facts.proved.is_not(None), User.password_hash.is_(None)), "verified"),
        else_="manual",
    )
    return select(User.id, decision.label("decision")).outerjoin(
        history, history.c.subject == User.id,
    ).execution_options(autoflush=False)


def legacy_decisions(db: Session) -> Iterator[tuple[str, str]]:
    """Yield each local ID once. A decision never sets email_verified or grants access."""
    result = db.execute(_decision_query().order_by(User.id).execution_options(yield_per=500))
    try:
        for identity, decision in result:
            yield identity, decision
    finally:
        result.close()


def ownership_inventory(db: Session) -> dict[str, int]:
    """Return aggregate counts only. Account identifiers stay in the database."""
    counts = dict.fromkeys(DECISIONS, 0)
    category = _decision_query().subquery().c.decision
    query = select(category, func.count()).group_by(category).execution_options(autoflush=False)
    for decision, count in db.execute(query):
        counts[decision] = count
    return counts


def review_reference(identity: str) -> str:
    return hash_token(f"registration-review:{get_settings().account_region}:{identity}")[:16]


def release_inventory(db: Session) -> dict[str, object]:
    """Check the existing schema and count potential interruptions without exporting identities."""
    decisions = _decision_query().subquery()
    manual = select(func.count()).select_from(User).join(decisions, decisions.c.id == User.id).where(
        decisions.c.decision == "manual", User.is_active, ~User.email_verified,
        User.normalized_email.is_not(None), User.normalized_email != "",
    )
    return {
        "schema": db.scalars(text("SELECT version_num FROM alembic_version")).one(),
        "manual_active_unverified_email": db.scalar(manual),
        "accounts": ownership_inventory(db),
    }


def review_admin_path(db: Session, reference: str) -> str:
    """Resolve only an explicitly requested case in the operator's own region."""
    matches = [key for key, decision in legacy_decisions(db)
               if decision == "ambiguous_self" and review_reference(key) == reference]
    if len(matches) != 1:
        raise ValueError("No unique regional case")
    from urllib.parse import quote
    return "/admin/users/" + quote(matches[0], safe="")


def review_evidence(db: Session) -> list[dict[str, object]]:
    """Give an operator evidence per case. A shared IP or user agent alone proves nothing."""
    from app.models import RefreshToken, UserSession
    reports: list[dict[str, object]] = []
    events = (*_SELF, *_PROOF, *_RESET, "ui.login", "auth.login", "ui.password_change", "auth.password_change")
    for identity, decision in legacy_decisions(db):
        if decision != "ambiguous_self":
            continue
        history = db.execute(select(
            AuditEvent.action, AuditEvent.created_at, AuditEvent.ip_address, AuditEvent.user_agent,
        ).where(AuditEvent.actor_user_id == identity, AuditEvent.status == "success",
                AuditEvent.action.in_(events)).order_by(AuditEvent.created_at)).all()
        creation = next(event for event in history if event.action in _SELF)
        proof = next((event for event in history if event.action in _PROOF), None)
        signals = db.execute(select(
            User.password_hash.is_not(None), User.phone.is_not(None),
            select(MfaFactor.id).where(MfaFactor.user_id == identity, MfaFactor.confirmed.is_(True)).exists(),
            select(ExternalIdentity.id).where(ExternalIdentity.user_id == identity).exists(),
            select(UserSession.id).where(UserSession.user_id == identity, UserSession.revoked_at.is_(None),
                                         UserSession.ui_expires_at > func.now()).exists(),
            select(RefreshToken.id).where(RefreshToken.user_id == identity, RefreshToken.revoked_at.is_(None),
                                          RefreshToken.expires_at > func.now()).exists(),
        ).where(User.id == identity)).one()
        reports.append({
            "case": review_reference(identity), "entry": creation.action,
            "proof": proof.action if proof else None,
            "within_day": (proof.created_at - creation.created_at).total_seconds() <= 86400 if proof else None,
            "same_network_address": bool(proof and creation.ip_address and creation.ip_address == proof.ip_address),
            "same_agent": bool(proof and creation.user_agent and creation.user_agent == proof.user_agent),
            "prior_login": any(e.action in ("ui.login", "auth.login") and
                               (not proof or e.created_at < proof.created_at) for e in history),
            "later_password_change": any(proof and e.created_at > proof.created_at and
                                         e.action in ("ui.password_change", "auth.password_change")
                                         for e in history),
            **dict(zip(("password", "phone", "factor", "linked", "browser", "refresh"), signals, strict=True)),
        })
    return reports


def main() -> int:
    try:
        with SessionLocal() as db:
            if db.get_bind().dialect.name == "postgresql":
                db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
            report: object
            if sys.argv[1:] == ["--review"]:
                report = review_evidence(db)
            elif sys.argv[1:] == ["--release"]:
                report = release_inventory(db)
            elif len(sys.argv) == 3 and sys.argv[1] == "--admin-path":
                report = review_admin_path(db, sys.argv[2])
            else:
                report = ownership_inventory(db)
    except (SQLAlchemyError, ValueError, TypeError):
        print("Не удалось проверить историю регистраций. Проверьте подключение и схему.", file=sys.stderr)
        return 1
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
