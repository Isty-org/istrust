from __future__ import annotations



from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool, text

from app.config import get_settings
from app.db import Base
import app.models  # noqa: F401
from app.services.schema_profile import BASELINE, OCCUPIED_SQL, check_database, check_graph

config = context.config
config.set_main_option("sqlalchemy.url", get_settings().database_url.replace("%", "%%"))

# Embedded upgrades run inside the application's logging and redaction configuration.
if config.config_file_name is not None and config.cmd_opts is not None:
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    url = config.get_main_option("sqlalchemy.url")
    context.configure(url=url, target_metadata=target_metadata, literal_binds=True, dialect_opts={"paramstyle": "named"})
    with context.begin_transaction():
        check_command()
        if (context.script.get_bases() != [BASELINE] or context.get_starting_revision_argument() not in (None, "base")
                or context.get_context().dialect.name != "postgresql"):
            raise RuntimeError("Offline SQL supports standalone PostgreSQL bootstrap. Existing installations require online schema verification.")
        context.execute(f"""DO $$ BEGIN
            PERFORM set_config('search_path', quote_ident(current_schema()), true);
            PERFORM pg_advisory_xact_lock(hashtextextended('auth-migrations/' || current_schema(), 0));
            IF ({OCCUPIED_SQL}) THEN
                RAISE EXCEPTION 'Refusing a nonempty standalone target schema';
            END IF;
        END $$""")
        context.run_migrations()


def check_command() -> None:
    check_graph(context.script)
    # The same closure is used by both Alembic CLI and Python stamp(), including --purge.
    if context.get_context().opts["fn"].__name__ == "do_stamp":
        raise RuntimeError("Manual revision stamping is disabled. Apply the migration graph.")


def run_migrations_online() -> None:
    connectable = engine_from_config(config.get_section(config.config_ini_section, {}), prefix="sqlalchemy.", poolclass=pool.NullPool)
    with connectable.begin() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            check_command()
            if connection.dialect.name == "postgresql":
                connection.execute(text("SELECT set_config('search_path', quote_ident(current_schema()), true)"))
                connection.execute(text(
                    "SELECT pg_advisory_xact_lock(hashtextextended('auth-migrations/' || current_schema(), 0))"
                ))
            check_database(connection, context.script)
            context.run_migrations()
            check_database(connection, context.script)


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
