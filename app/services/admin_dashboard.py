"""Bounded, read-only public fields for the console overview."""
from __future__ import annotations



from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session, load_only

from app.models import ApplicationUser, AuditEvent, ClientApplication, User
from app.services.client_login_branding import saved_service_brand


@dataclass(frozen=True)
class OverviewService:
    id: str
    name: str
    client_id: str
    active: bool
    accounts: int
    logo: str | None = None


@dataclass(frozen=True)
class OverviewEvent:
    action: str
    status: str
    created_at: datetime
    actor: str | None


@dataclass(frozen=True)
class ConsoleOverview:
    services: tuple[OverviewService, ...]
    events: tuple[OverviewEvent, ...]


def console_overview(db: Session) -> ConsoleOverview:
    """Count memberships once and select only fields intended for this page."""
    clients = db.scalars(
        select(ClientApplication).options(load_only(
            ClientApplication.id, ClientApplication.name, ClientApplication.client_id,
            ClientApplication.is_active, ClientApplication.redirect_uris,
            ClientApplication.display_domain, ClientApplication.login_description,
            ClientApplication.login_logo_dark, ClientApplication.login_logo_light,
            ClientApplication.is_operator_service, raiseload=True,
        ))
        .order_by(ClientApplication.name, ClientApplication.id).limit(8)
    ).all()
    counts: dict[str, int] = {client_id: count for client_id, count in db.execute(
        select(ApplicationUser.client_application_id, func.count(ApplicationUser.user_id))
        .where(ApplicationUser.client_application_id.in_([client.id for client in clients]))
        .group_by(ApplicationUser.client_application_id)
    ).all()} if clients else {}
    events = db.execute(
        select(AuditEvent.action, AuditEvent.status, AuditEvent.created_at,
               User.email, User.username)
        .outerjoin(User, User.id == AuditEvent.actor_user_id)
        .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc()).limit(6)
    ).all()
    return ConsoleOverview(
        services=tuple(OverviewService(client.id, client.name, client.client_id,
                                       client.is_active, counts.get(client.id, 0),
                                       saved_service_brand(client).login_logo_light) for client in clients),
        events=tuple(OverviewEvent(event.action, event.status, event.created_at,
                                   event.email or event.username) for event in events),
    )
