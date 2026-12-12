"""Start the disposable loopback installation with persistent project-scoped keys."""
from __future__ import annotations

import fcntl
from getpass import getpass
import json
import os
from pathlib import Path
import pwd
import secrets
import sys
from tempfile import NamedTemporaryFile
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

CONFIG = Path("/config")
DOCUMENT = CONFIG / "runtime.json"
PG_PASSWORD = Path("/pg-secret/password")
CLIENT = "local-demo"


def publish(path: Path, value: str, mode: int, owner: int) -> None:
    with NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(value)
            out.flush()
            os.fchown(out.fileno(), owner, -1)
            os.fchmod(out.fileno(), mode)
            os.fsync(out.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def prepare() -> None:
    from cryptography.fernet import Fernet

    with (CONFIG / "prepare.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not DOCUMENT.exists():
            if PG_PASSWORD.exists():
                raise SystemExit("Settings and database credentials belong to different volumes.")
            document = {"SECRET_KEY": secrets.token_urlsafe(64), "TOKEN_PEPPER": secrets.token_urlsafe(64),
                        "APP_ENCRYPTION_KEY": Fernet.generate_key().decode(), "DB_PASSWORD": secrets.token_urlsafe(36)}
            publish(DOCUMENT, json.dumps(document), 0o400, pwd.getpwnam("app").pw_uid)
        password = json.loads(DOCUMENT.read_bytes())["DB_PASSWORD"]
        if PG_PASSWORD.exists():
            if PG_PASSWORD.read_text() != password:
                raise SystemExit("Database credentials do not match. Use the original project volumes.")
        else:
            # PostgreSQL reads its own dedicated volume as its package-specific UID.
            publish(PG_PASSWORD, password, 0o444, 0)


def configure() -> None:
    values = json.loads(DOCUMENT.read_bytes())
    password = values.pop("DB_PASSWORD")
    os.environ.update(values, DATABASE_URL=f"postgresql+psycopg://auth:{password}@postgres/auth")


def initialize() -> None:
    from sqlalchemy import select
    from app.db import init_db, SessionLocal
    from app.models import ClientApplication, User
    from app.security import key_store
    from app.services.account_locks import lock_account_administration
    from app.settings_store import ensure_default_settings, get_setting, set_setting

    init_db()
    with SessionLocal.begin() as db:
        lock_account_administration(db)
        callback = os.environ["RP_ORIGIN"] + "/callback"
        origins = {"issuer": os.environ["PUBLIC_BASE_URL"], "callback": callback}
        previous = get_setting(db, "local_demo_origins")
        if previous is None:
            if db.scalar(select(ClientApplication.id).limit(1)) or db.scalar(select(User.id).limit(1)):
                raise SystemExit("Initialization requires an empty local installation.")
            ensure_default_settings(db)
            db.flush()
            set_setting(db, "allow_registration", True)
            set_setting(db, "enabled_auth_methods", ["password", "email_otp", "oauth2_oidc_provider"])
            db.add(ClientApplication(name="Local demo", client_id=CLIENT, client_type="public",
                                     redirect_uris=[callback], scopes=["openid", "email"],
                                     grant_types=["authorization_code"], require_pkce=True))
            set_setting(db, "local_demo_origins", origins)
        elif previous != origins:
            if db.scalar(select(User.id).limit(1)):
                raise SystemExit("Existing accounts use the saved AUTH_PORT and RP_PORT. Reuse them or start a new project.")
            client = db.scalar(select(ClientApplication).where(ClientApplication.client_id == CLIENT))
            if client is None or client.redirect_uris != [previous["callback"]]:
                raise SystemExit("The demo client was edited. Reuse the original ports.")
            client.redirect_uris = [callback]
            set_setting(db, "local_demo_origins", origins)
    key_store.snapshot()
    print("Local registration and the demo application are ready.")


def create_admin() -> None:
    from sqlalchemy import select
    from app.audit import record_audit
    from app.db import SessionLocal
    from app.models import User
    from app.services.account_locks import lock_account_administration
    from app.services.password_assignment import new_password_hash
    from app.services.password_policy import PasswordPolicyError

    if not sys.stdin.isatty():
        raise SystemExit("Open an interactive terminal to set the administrator password.")
    with SessionLocal() as db:
        if db.scalar(select(User.id).where(User.is_superuser).limit(1)):
            print("An administrator already exists.")
            return
    first = getpass("Choose a password for local-admin (hidden): ")
    if first != getpass("Repeat password (hidden): "):
        raise SystemExit("Passwords differ. Run the command again.")
    try:
        hashed = new_password_hash(first, username="local-admin")
    except PasswordPolicyError as exc:
        raise SystemExit(str(exc)) from None
    with SessionLocal.begin() as db:
        lock_account_administration(db)
        if db.scalar(select(User.id).where(User.is_superuser).limit(1)):
            print("An administrator already exists.")
            return
        if db.scalar(select(User.id).where(User.username == "local-admin")):
            raise SystemExit("The local-admin name is already occupied. Existing accounts are never promoted.")
        user = User(username="local-admin", role="admin", is_superuser=True, is_active=True, password_hash=hashed)
        db.add(user)
        db.flush()
        record_audit(db, action="admin.setup", status="success", request=None, actor_user_id=user.id)
    print("Administrator created. Sign in as local-admin at " + os.environ["PUBLIC_BASE_URL"] + "/admin/login")


def main() -> None:
    action = sys.argv[1]
    if action == "prepare":
        prepare()
        return
    if action == "links":
        print("Open the demo: " + os.environ["RP_ORIGIN"])
        print("Read the local code: " + os.environ["MAILPIT_ORIGIN"])
        print("Create the administrator: docker compose exec auth python /quickstart/local.py admin")
        print("Administrator sign-in: " + os.environ["PUBLIC_BASE_URL"] + "/admin/login")
        return
    if action == "worker-health":
        probe = Request("http://auth:8080/ready", headers={"Host": urlsplit(os.environ["PUBLIC_BASE_URL"]).netloc})
        with urlopen(probe, timeout=3) as response:
            raise SystemExit(0 if json.load(response).get("mail_worker") is True else 1)
    configure()
    if action == "init":
        initialize()
    elif action == "admin":
        create_admin()
    elif action == "web":
        os.execvp("uvicorn", ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--no-access-log"])
    elif action == "worker":
        os.execv(sys.executable, [sys.executable, "-m", "app.mail_worker"])
    else:
        raise SystemExit("Unknown local command")


if __name__ == "__main__":
    main()
