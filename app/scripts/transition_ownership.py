"""Apply a reviewed historical account transition before opening the login service."""


from __future__ import annotations

from collections import Counter
import json
import re
import sys

from sqlalchemy import delete, inspect, select, text, update
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.db import SessionLocal
from app.models import BackupCode, ExternalIdentity, MfaFactor, User
from app.scripts.ownership_inventory import legacy_decisions, review_reference
from app.security import utcnow
from app.services.account_locks import lock_account_administration
from app.services.registration_ownership import isolate_access

# Release capability of the running core. Schema 0044 also shipped before enforcement.
LOGIN_METHODS_POLICY = 1


def _require_mail_recovery(db: Session, user: User) -> None:
    isolate_access(db, user)
    user.password_hash = None
    user.phone = None
    user.phone_verified = user.mfa_required = False
    db.execute(update(BackupCode).where(
        BackupCode.user_id == user.id, BackupCode.revoked_at.is_(None),
    ).values(revoked_at=utcnow()))
    db.execute(delete(MfaFactor).where(MfaFactor.user_id == user.id))
    db.execute(delete(ExternalIdentity).where(ExternalIdentity.user_id == user.id))
    user.ownership_state = "recovery"
    record_audit(db, action="auth.registration.isolate", status="success", actor_user_id=user.id,
                 metadata={"reason": "legacy_registration"})


def transition_ownership(db: Session, *, reviews: dict[str, str] | None = None) -> dict[str, int]:
    """Commit belongs to the caller. Only a legacy row can be processed once."""
    if not db.scalar(select(User.id).where(User.ownership_state == "legacy").limit(1)):
        return {}
    lock_account_administration(db)
    pending = set(db.scalars(select(User.id).where(User.ownership_state == "legacy")
                             .order_by(User.id).with_for_update()))
    if not pending:
        return {}
    decisions = {key: reason for key, reason in legacy_decisions(db) if key in pending}
    counts = Counter(decisions.values())
    reviews = {} if reviews is None else reviews
    ambiguous = {key for key, reason in decisions.items() if reason == "ambiguous_self"}
    if (len(decisions) != len(pending) or set(reviews) != ambiguous
            or not all(action in {"recover", "retain"} for action in reviews.values())):
        raise RuntimeError("Review the current ownership inventory before applying the transition.")
    for identity, reason in decisions.items():
        user = db.get(User, identity, populate_existing=True)
        if not user or user.ownership_state != "legacy":
            raise RuntimeError("Account changed during ownership transition")
        if reason == "ambiguous_self":
            if reviews[identity] == "recover":
                _require_mail_recovery(db, user)
            else:
                user.ownership_state = "verified"
                record_audit(db, action="auth.registration.review", status="success", actor_user_id=user.id,
                             metadata={"decision": "retain"})
        elif reason == "pending_self":
            user.ownership_state = "pending"
        elif reason == "manual" and not user.email_verified and user.normalized_email:
            user.ownership_state = "manual"
        else:
            user.ownership_state = reason
        db.flush()
    return dict(counts)


def _review_actions(pairs: list[tuple[str, object]]) -> dict[str, str]:
    actions: dict[str, str] = {}
    for key, action in pairs:
        if (key in actions or not re.fullmatch("[0-9a-f]{16}", key)
                or not isinstance(action, str) or action not in {"retain", "recover"}):
            raise ValueError("Invalid ownership review")
        actions[key] = action
    return actions


def _check_transition(db: Session, supplied: dict[str, str]) -> str:
    from app.services.release_guard import release_revision

    _, current = release_revision(db)
    columns = {column["name"] for column in inspect(db.connection()).get_columns("users")}
    pending = None
    if "ownership_state" in columns:
        pending = set(db.scalars(select(User.id).where(User.ownership_state == "legacy")))
        if not pending:
            return "aligned" if current else "transition"
    elif current:
        raise SystemExit("Missing ownership state in the current schema.")
    required = [review_reference(key) for key, reason in legacy_decisions(db)
                if reason == "ambiguous_self" and (pending is None or key in pending)]
    if len(required) != len(supplied) or set(required) != set(supplied):
        raise SystemExit("Individual ownership decisions required before stopping the old service.")
    return "transition"


def main(argv: list[str] | None = None) -> None:
    from app.services.release_guard import release_revision
    args = argv or []
    if args not in ([], ["--check"], ["--revision"]):
        raise SystemExit("Use --check or --revision, or omit arguments to apply decisions.")
    if args == ["--revision"]:
        with SessionLocal() as db:
            print(release_revision(db)[0])
        return
    try:
        supplied = json.load(sys.stdin, object_pairs_hook=_review_actions)
    except (ValueError, RecursionError):
        raise SystemExit("Invalid ownership review") from None
    if not isinstance(supplied, dict):
        raise SystemExit("Invalid ownership review")
    with SessionLocal.begin() as db:
        if args == ["--check"]:
            if db.get_bind().dialect.name == "postgresql":
                db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
            print(_check_transition(db, supplied))
            return
        pending = list(db.scalars(select(User.id).where(User.ownership_state == "legacy")))
        if not pending:
            print("{}")
            return
        references = {review_reference(key): key for key in pending}
        if len(references) != len(pending) or set(supplied) - set(references):
            raise SystemExit("Unknown ownership review")
        counts = transition_ownership(db, reviews={references[key]: value for key, value in supplied.items()})
    print(json.dumps(counts, sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1:])
