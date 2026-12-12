"""Bind the migration graph and its physical schema to one installation."""

from __future__ import annotations

import hashlib
import json
import re

from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text
from sqlalchemy.engine import Connection

from app.operator_runtime import component

BASELINE = "core_0001"
# Includes independent schema objects that Alembic's table inspector omits.
OCCUPIED_SQL = """
    SELECT EXISTS (
        SELECT FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname=current_schema() AND c.relkind IN ('r','p','v','m','S','f','c')
        UNION ALL SELECT FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname=current_schema()
        UNION ALL SELECT FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace
        WHERE n.nspname=current_schema() AND t.typtype IN ('d','e','r')
    )
"""
CORE_SHAPES = {
    BASELINE: {"postgresql": "92f1b17d835cc6f021e74cd6e9eed513b19cd322e7e937f214ba6569b0962b0f",
               "sqlite": "e1fa664fcf84fe9d62e8ba67131563f0c6dbaf809968ffb52da6b7f11f6b0e55"},
}

# Reflected definitions alone do not guarantee PostgreSQL is enforcing them.
INACTIVE_DDL = """
    SELECT EXISTS (
        SELECT FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_namespace n ON n.oid=c.connamespace
        WHERE n.nspname=current_schema() AND NOT c.convalidated
        UNION ALL
        SELECT FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class t ON t.oid=i.indrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace
        WHERE n.nspname=current_schema() AND (NOT i.indisvalid OR NOT i.indisready OR NOT i.indislive)
        UNION ALL
        SELECT FROM pg_catalog.pg_trigger x JOIN pg_catalog.pg_class t ON t.oid=x.tgrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace
        WHERE n.nspname=current_schema() AND (
            x.tgenabled NOT IN ('O','A') OR (NOT x.tgisinternal AND x.tgqual IS NOT NULL))
    )
"""


def check_graph(scripts: ScriptDirectory) -> None:
    if (scripts.get_bases() == [BASELINE]) != (component("data") is None):
        raise RuntimeError("Selected operator profile does not match the installed migration graph.")



# pg_restore can expand a varchar[] -> text[] cast into per-literal casts.
# Only match the simple literal lists used by the migration graph's CHECKs.
_TEXT_LITERAL = r"'[A-Za-z0-9_]+'::character varying::text"
_RESTORED_LIST = re.compile(rf"= ANY \(ARRAY\[({_TEXT_LITERAL}(?:, {_TEXT_LITERAL})+)\]\)")


def _postgres_check_sql(sql: str) -> str:
    def array_cast(match: re.Match[str]) -> str:
        items = match[1].replace("::character varying::text", "::character varying")
        return f"= ANY (ARRAY[{items}]::text[])"

    return _RESTORED_LIST.sub(array_cast, sql)


def physical_signature(connection: Connection) -> str:
    """Digest columns, defaults, constraints, indexes and user-defined triggers, independently of row data."""
    inspector = inspect(connection)
    tables = sorted(set(inspector.get_table_names()) - {"alembic_version"})
    records: list = []
    for key, columns in inspector.get_multi_columns(filter_names=tables).items():
        for col in columns:
            records.append(("column", key[1], col["name"], col["type"].compile(dialect=connection.dialect),
                            col["nullable"], col.get("default")))
    for name, lookup in (("primary", inspector.get_multi_pk_constraint), ("unique", inspector.get_multi_unique_constraints),
                         ("foreign", inspector.get_multi_foreign_keys), ("check", inspector.get_multi_check_constraints),
                         ("index", inspector.get_multi_indexes)):
        for key, items in lookup(filter_names=tables).items():
            for item in items if isinstance(items, list) else [items]:
                # The referenced schema is the selected namespace when unqualified.
                row = dict(item)
                if row.get("referred_schema") == inspector.default_schema_name:
                    row["referred_schema"] = None
                if name == "check" and connection.dialect.name == "postgresql":
                    sql = row.get("sqltext")
                    if isinstance(sql, str):
                        row["sqltext"] = _postgres_check_sql(sql)
                records.append((name, key[1], row))
    if connection.dialect.name == "postgresql":
        triggers = connection.execute(text("""
            SELECT c.relname, t.tgname, t.tgtype, t.tgenabled,
                   ARRAY(SELECT a.attname FROM unnest(t.tgattr) col
                         JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid AND a.attnum=col
                         ORDER BY a.attname),
                   encode(t.tgargs, 'hex'), p.proname, p.prosrc, p.prosecdef, l.lanname
            FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
            JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
            JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid JOIN pg_catalog.pg_language l ON l.oid=p.prolang
            WHERE n.nspname=current_schema() AND NOT t.tgisinternal
        """))
    else:
        triggers = connection.exec_driver_sql("SELECT name, sql FROM sqlite_master WHERE type='trigger'")
    records.extend(("trigger", *row) for row in triggers)
    stable = sorted(json.dumps(row, sort_keys=True, ensure_ascii=True, default=str) for row in records)
    return hashlib.sha256("\n".join(stable).encode()).hexdigest()


def check_shape(connection: Connection, revision: str, *, require_contract: bool = False) -> None:
    data = component("data")
    known = data.SCHEMA_SHAPES if data else CORE_SHAPES
    if require_contract and revision not in known:
        raise RuntimeError("Release blocked. The migration head has no physical schema contract.")
    if revision in known:
        expected = known[revision].get(connection.dialect.name)
        if (not expected or physical_signature(connection) != expected or connection.dialect.name == "postgresql"
                and connection.scalar(text(INACTIVE_DDL))):
            raise RuntimeError("Release blocked. Physical database schema does not match its migration revision.")


def check_database(connection: Connection, scripts: ScriptDirectory) -> None:
    check_graph(scripts)
    inspector = inspect(connection)
    tables = inspector.get_table_names()
    if "alembic_version" not in tables:
        if (tables or inspector.get_view_names() or connection.dialect.name == "postgresql"
                and connection.scalar(text(OCCUPIED_SQL))):
            raise RuntimeError("Refusing an unversioned nonempty database schema.")
        return
    revisions = connection.scalars(text("SELECT version_num FROM alembic_version")).all()
    if len(revisions) != 1 or revisions[0] not in {item.revision for item in scripts.walk_revisions()}:
        raise RuntimeError("Release blocked. Incompatible or incomplete database migration history.")
    check_shape(connection, revisions[0], require_contract=revisions[0] == scripts.get_current_head())
