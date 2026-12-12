"""Central policy for ISTRUST console roles and per-client grants."""

from __future__ import annotations




from fastapi import HTTPException
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models import ClientAdminAssignment, ClientApplication, User


def managed_clients(db: Session, actor: User) -> list[ClientApplication]:
    query = select(ClientApplication)
    if not actor.is_superuser:
        query = query.join(
            ClientAdminAssignment,
            ClientAdminAssignment.client_application_id == ClientApplication.id,
        ).where(ClientAdminAssignment.user_id == actor.id)
    return list(db.scalars(query.order_by(ClientApplication.created_at.desc())).all())


def managed_client(db: Session, actor: User, client_pk: str, *, lock: bool = False) -> ClientApplication:
    query = select(ClientApplication).where(ClientApplication.id == client_pk)
    if not actor.is_superuser:
        query = query.join(
            ClientAdminAssignment,
            ClientAdminAssignment.client_application_id == ClientApplication.id,
        ).where(ClientAdminAssignment.user_id == actor.id)
    if lock:
        query = query.with_for_update()
    client = db.scalar(query)
    if client is None:
        raise HTTPException(status_code=404, detail="Приложение не найдено")
    return client


def set_client_admin_assignments(
    db: Session, *, actor: User, target: User, client_ids: list[str]
) -> tuple[list[str], list[str]]:
    """Replace one app admin's grants atomically; route owns CSRF/reauth/commit."""
    if not actor.is_active or not actor.is_superuser:
        raise HTTPException(status_code=403, detail="Нужны права суперадминистратора")
    if not target.is_active or target.is_superuser or target.role != "admin":
        raise HTTPException(status_code=400, detail="Назначения доступны только администратору приложений")
    requested = set(client_ids)
    if len(requested) != len(client_ids):
        raise HTTPException(status_code=400, detail="Приложение указано несколько раз")
    existing_clients = set(db.scalars(
        select(ClientApplication.id).where(ClientApplication.id.in_(requested)).with_for_update()
    ).all())
    if requested != existing_clients:
        raise HTTPException(status_code=400, detail="Одно из приложений не найдено")
    current = set(db.scalars(
        select(ClientAdminAssignment.client_application_id)
        .where(ClientAdminAssignment.user_id == target.id)
        .with_for_update()
    ).all())
    added, removed = sorted(requested - current), sorted(current - requested)
    if removed:
        db.execute(delete(ClientAdminAssignment).where(
            ClientAdminAssignment.user_id == target.id,
            ClientAdminAssignment.client_application_id.in_(removed),
        ))
    db.add_all(ClientAdminAssignment(
        user_id=target.id, client_application_id=client_id, granted_by_user_id=actor.id
    ) for client_id in added)
    return added, removed
