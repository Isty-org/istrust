"""Read-only filters and bounded membership projection for the user directory."""

from collections.abc import Mapping
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from app.models import ApplicationUser, ClientApplication, User


@dataclass(frozen=True)
class DirectoryFilter:
    services: tuple[tuple[str, str], ...]
    client_id: str = ""
    view: str = "all"

    def conditions(self) -> tuple[ColumnElement[bool], ...]:
        predicates = []
        if self.client_id:
            predicates.append(User.id.in_(select(ApplicationUser.user_id).where(
                ApplicationUser.client_application_id == self.client_id)))
        if self.view != "all":
            predicates.append(User.is_active.is_(self.view == "active"))
        return tuple(predicates)


def load_directory_filter(db: Session, params: Mapping[str, str]) -> DirectoryFilter:
    services = tuple(db.execute(select(ClientApplication.id, ClientApplication.name)
                               .order_by(ClientApplication.name, ClientApplication.id)).tuples().all())
    candidate = params.get("client", "")
    client_id = candidate if candidate in {item[0] for item in services} else ""
    view = params.get("view", "all")
    return DirectoryFilter(services, client_id, view if view in {"all", "active", "blocked"} else "all")


def membership_names(db: Session, user_ids: list[str]) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    if user_ids:
        rows = db.execute(select(ApplicationUser.user_id, ClientApplication.name)
                          .join(ClientApplication, ClientApplication.id == ApplicationUser.client_application_id)
                          .where(ApplicationUser.user_id.in_(user_ids))
                          .order_by(ClientApplication.name, ClientApplication.id))
        for user_id, name in rows:
            result.setdefault(user_id, []).append(name)
    return result
