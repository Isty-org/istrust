"""Public service cards and trusted context for hosted authentication screens."""

from __future__ import annotations

import math
from typing import TypedDict

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ClientApplication
from app.services.client_login_branding import ServiceBrand, saved_service_brand
from app.services.oauth_authorization import authorization_from_next, has_login_policy
from app.services.ui_navigation import safe_next


class ServicePosition(TypedDict):
    service: ServiceBrand
    x: float
    y: float
    compact: bool


def prepare_login_presentation(
    request: Request, db: Session, next_path: str | None = None, *,
    client: ClientApplication | None = None, compact: bool = False,
    form_height: int = 620, show_services: bool = True,
) -> None:
    oauth = authorization_from_next(db, safe_next(next_path)) if next_path else None
    if oauth:
        client = db.scalar(select(ClientApplication).where(ClientApplication.client_id == oauth["client_id"]))
    catalog = [saved_service_brand(row) for row in db.scalars(select(ClientApplication).where(
        ClientApplication.is_active.is_(True), ClientApplication.show_on_login.is_(True),
    ).order_by(ClientApplication.login_order, ClientApplication.client_id))] if show_services else []
    selected = saved_service_brand(client) if client else None
    if selected and show_services:
        catalog = [selected, *(service for service in catalog if service.id != selected.id)]
    positions: list[ServicePosition] = []
    for index, service in enumerate(catalog):
        angle = math.radians(-150 + 360 * index / len(catalog))
        x, y = round(720 + 560 * math.cos(angle), 2), round(460 + 330 * math.sin(angle), 2)
        positions.append({"service": service, "x": x, "y": y,
                          "compact": compact or (abs(x - 720) < 360 and abs(y - 460) < form_height / 2 + 66)})
    close_cards = any(
        abs(a["x"] - b["x"]) < 256 and abs(a["y"] - b["y"]) < 148
        for i, a in enumerate(positions) for b in positions[i + 1:]
    )
    if close_cards:
        for position in positions:
            position["compact"] = True
    collision = any(abs(p["x"] - 720) < 306 and abs(p["y"] - 460) < form_height / 2 + 16 for p in positions)
    collision = collision or any(abs(a["x"] - b["x"]) < 148 and abs(a["y"] - b["y"]) < 60
                                for i, a in enumerate(positions) for b in positions[i + 1:])
    collision = collision or bool(selected and show_services)
    request.state.login_presentation = {"login_service": selected, "login_services": catalog,
                                        "local_proof_only": has_login_policy(oauth or {}),
                                        "service_identity_in_catalog": bool(selected and show_services),
                                        "service_positions": positions, "compact_services": compact,
                                        "service_collision": collision}
