
"""One physical account cascade for administrative and owner-authorized deletion."""
from typing import Any

from fastapi import HTTPException, Request
from sqlalchemy import Table, delete, or_, select, update
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from app.audit import record_audit
from app.db import Base
from app.models import User
from app.services.account_locks import confirmed_account_owner, ensure_surviving_superuser, lock_account_administration

Conditions = dict[Table, ColumnElement[bool]]
DEPENDENCY_CONFLICT = "Аккаунт связан с данными, которые нельзя удалить автоматически."


def _cascade_conditions(user_id: str) -> Conditions:
    users = Base.metadata.tables[User.__tablename__]
    conditions: Conditions = {users: users.c.id == user_id}
    for table in Base.metadata.sorted_tables:
        inherited = [column.in_(select(fk.column).where(conditions[fk.column.table]))
            for column in table.columns for fk in column.foreign_keys
            if fk.column.table in conditions and (fk.ondelete or "").upper() == "CASCADE"]
        if inherited:
            conditions[table] = or_(*inherited)
    return conditions


def _check_restricted_references(db: Session, conditions: Conditions) -> None:
    for table in Base.metadata.sorted_tables:
        for column in table.columns:
            for fk in column.foreign_keys:
                if fk.column.table not in conditions or (fk.ondelete or "").upper() == "CASCADE":
                    continue
                if column.nullable and (fk.ondelete or "").upper() in {"", "SET NULL", "RESTRICT", "NO ACTION"}:
                    continue
                statement = select(column).where(column.in_(select(fk.column).where(conditions[fk.column.table])))
                if table in conditions:
                    statement = statement.where(conditions[table].is_not(True))
                if db.execute(statement.limit(1)).first() is not None:
                    raise HTTPException(409, DEPENDENCY_CONFLICT)


def erase_account_rows(db: Session, target: User) -> None:
    """Caller holds the administration/parent locks and owns authorization/commit."""
    db.flush()
    conditions = _cascade_conditions(target.id)
    _check_restricted_references(db, conditions)
    mapped: dict[Table, Any] = {mapper.local_table: mapper.class_ for mapper in Base.registry.mappers
                              if isinstance(mapper.local_table, Table)}
    for table in Base.metadata.sorted_tables:
        for column in table.columns:
            for fk in column.foreign_keys:
                if (fk.column.table not in conditions or not column.nullable
                    or (fk.ondelete or "").upper() not in {"", "SET NULL", "RESTRICT", "NO ACTION"}):
                    continue
                statement = update(mapped.get(table, table)).where(
                    column.in_(select(fk.column).where(conditions[fk.column.table]))).values({column.key: None})
                db.execute(statement, execution_options={"synchronize_session": "fetch"})
    for table in reversed(Base.metadata.sorted_tables):
        if table in conditions:
            db.execute(delete(mapped.get(table, table)).where(conditions[table]),
                       execution_options={"synchronize_session": "fetch"})
    db.flush()
    if target in db:
        db.expunge(target)
    db.expire_all()


def delete_own_account(db: Session, request: Request, user: User, confirm_user_id: str,
                       confirmed: bool) -> str:
    lock_account_administration(db)
    owner = confirmed_account_owner(db, request, user, exclusive=True)
    if not confirmed or confirm_user_id != owner.id:
        raise HTTPException(400, "Подтвердите удаление своего аккаунта.")
    ensure_surviving_superuser(db, owner)
    identity = owner.id

    from app.services.admin_sessions import active_admin_owner_id
    request.state.admin_owner_before_delete = active_admin_owner_id(db, request)
    record_audit(db, action="ui.account.delete", status="success", request=request, actor_user_id=identity)
    erase_account_rows(db, owner)
    return identity


def clear_deleted_identity(request: Request, identity: str) -> None:

    from app.services.admin_sessions import SESSION_KEY
    admin = getattr(request.state, "admin_owner_before_delete", None)
    binding = request.session.get(SESSION_KEY)
    request.session.clear()
    if admin and admin != identity and isinstance(binding, str):
        request.session[SESSION_KEY] = binding
    request.session["account_deleted_notice"] = True
