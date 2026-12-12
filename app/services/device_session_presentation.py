
"""Bounded read-only projection for D05, using stored device evidence."""

from __future__ import annotations

import ipaddress

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.models import ClientApplication, RefreshToken, User, UserSession, UserSessionClient
from app.services.account_presentation import browser_description
from app.services.device_sessions import active_session_condition

PAGE_SIZE = 20


def end_sessions_label(count: int) -> str:
    if count == 1:
        return "Завершить 1 сеанс"
    if count % 10 == 1 and count % 100 != 11:
        return "Завершить {count} сеанс"
    if count % 10 in (2, 3, 4) and count % 100 not in (12, 13, 14):
        return "Завершить {count} сеанса"
    return "Завершить {count} сеансов"


def masked_ip(raw: str | None) -> str | None:
    try:
        address = ipaddress.ip_address(raw or "")
    except ValueError:
        return None
    if address.version == 4:
        return ".".join(str(address).split(".")[:2]) + ".x.x"
    return ":".join(address.exploded.split(":")[:3]) + ":…"


def session_page(db: Session, user: User, current_id: str, *, page: int = 1, history: bool = False) -> dict:
    active = active_session_condition()
    predicate = ~active if history else active
    query = select(UserSession).where(UserSession.user_id == user.id, predicate)
    total = db.scalar(select(func.count()).select_from(UserSession).where(UserSession.user_id == user.id, predicate)) or 0
    others = db.scalar(select(func.count()).select_from(UserSession).where(UserSession.user_id == user.id,
        UserSession.id != current_id, active)) or 0
    rows = list(db.scalars(query.order_by(case((UserSession.id == current_id, 0), else_=1),
        UserSession.last_seen_at.desc(), UserSession.id).offset((page - 1) * PAGE_SIZE).limit(PAGE_SIZE)))
    clients: dict[str, list] = {row.id: [] for row in rows}
    if clients:
        for link, client in db.execute(select(UserSessionClient, ClientApplication)
            .join(ClientApplication, ClientApplication.id == UserSessionClient.client_application_id)
            .where(UserSessionClient.user_session_id.in_(clients)).order_by(ClientApplication.name, ClientApplication.id)):
            clients[link.user_session_id].append({"client": client, "last_login_at": link.last_login_at})
        for identity, client_id in db.execute(select(RefreshToken.user_session_id, RefreshToken.client_id)
            .where(RefreshToken.user_id == user.id, RefreshToken.user_session_id.in_(clients)).distinct()):
            known = {item["client"].client_id for item in clients[identity] if isinstance(item["client"], ClientApplication)}
            if client_id not in known:
                clients[identity].append({"client": {"name": client_id, "login_logo_dark": None}, "last_login_at": None})
    devices = [{"root": row, "current": row.id == current_id,
        "label": browser_description(row.user_agent), "address": masked_ip(row.ip_address),
        "mobile": any(token in (row.user_agent or "") for token in ("iPhone", "iPad", "Android")),
        "clients": clients[row.id]} for row in rows]
    return {"devices": devices, "others_count": others, "history": history,
            "page": page, "has_next": page * PAGE_SIZE < total, "end_sessions_label": end_sessions_label(others)}
