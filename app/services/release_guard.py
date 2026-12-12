"""Both the API and worker must see the schema and ownership decisions of this image."""


from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, select, text
from sqlalchemy.orm import Session

from app.models import User
from app.services.schema_profile import check_graph, check_shape


def release_revision(db: Session) -> tuple[str, bool]:
    """Accept only an exact revision from this image's linear migration history."""
    if not inspect(db.connection()).has_table("alembic_version"):
        raise RuntimeError("Release blocked. Missing database schema version.")
    scripts = ScriptDirectory.from_config(Config("alembic.ini"))
    check_graph(scripts)
    target = scripts.get_current_head()
    revisions = list(db.scalars(text("SELECT version_num FROM alembic_version")))
    if not target or len(revisions) != 1 or not any(
        script.revision == revisions[0] for script in scripts.walk_revisions(head=target)
    ):
        raise RuntimeError("Release blocked. Unknown or ambiguous database schema version.")
    return revisions[0], revisions[0] == target


def require_current_schema(db: Session) -> None:
    revision, current = release_revision(db)
    if not current:
        raise RuntimeError("Release blocked. Apply the exact schema of this image before starting.")
    check_shape(db.connection(), revision, require_contract=True)
    if db.scalar(select(User.id).where(User.ownership_state == "legacy").limit(1)):
        raise RuntimeError("Release blocked. Complete the ownership transition before starting.")
