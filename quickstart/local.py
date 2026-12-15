"""Start the disposable loopback installation with persistent project-scoped keys."""
from __future__ import annotations

from getpass import getpass
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

CONFIG = Path("/config")
DOCUMENT = CONFIG / "runtime.json"
PG_PASSWORD = Path("/pg-secret/password")
CLIENT = "local-demo"
ID_PROFILE = Path("/data/keys/demo-id/profile.json")
ID_ALGORITHM = os.getenv("DEMO_ID_TOKEN_ALG", "RS256")
if ID_ALGORITHM not in ("RS256", "ML-DSA-44"):
    raise SystemExit("Use RS256 or ML-DSA-44 for DEMO_ID_TOKEN_ALG.")


def publish(path: Path, value: str, mode: int, owner: int | None = None) -> None:
    out = NamedTemporaryFile(mode="w", dir=path.parent, delete=False)
    tmp = Path(out.name)
    try:
        with out:
            out.write(value)
            out.flush()
            if owner is not None:
                os.fchown(out.fileno(), owner, -1)
            if os.name == "posix":
                os.fchmod(out.fileno(), mode)
            os.fsync(out.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def prepare() -> None:
    import fcntl
    import pwd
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


def prepare_id_signing(path: Path, algorithm: str, issuer: str, region: str) -> None:
    """Only initialize owns this local profile. Retain its public key on rollback."""
    directory = path.parent
    enabled = algorithm == "ML-DSA-44"
    if not enabled and not directory.exists():
        return
    if directory.resolve() != directory or path.is_symlink():
        raise SystemExit("The local ID signing directory must not use symbolic links.")
    if not directory.exists():
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey

        key = MLDSA44PrivateKey.generate()
        with TemporaryDirectory(dir=directory.parent) as folder:
            pem = serialization.Encoding.PEM
            private = key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            public = key.public_key().public_bytes(pem, serialization.PublicFormat.SubjectPublicKeyInfo)
            publish(Path(folder) / "id.pem", private.decode("ascii"), 0o400)
            publish(Path(folder) / "id.pub", public.decode("ascii"), 0o400)
            Path(folder).rename(directory)
    if any(key_file.is_symlink() or not key_file.is_file() for key_file in (directory / "id.pem", directory / "id.pub")):
        raise SystemExit("Restore the original local demo ID key pair.")
    kid = "demo-id-" + sha256((directory / "id.pub").read_bytes()).hexdigest()[:24]
    entry = {"kid": kid, "purpose": "id", "clients": [CLIENT], "public_key_file": "id.pub"}
    if enabled:
        entry["private_key_file"] = "id.pem"
    profile = {"version": 1, "issuer": issuer, "region": region, "keys": [entry],
               "active": {"id": {CLIENT: kid} if enabled else {}, "access": {}}}
    publish(path, json.dumps(profile), 0o400)


def use_id_profile(*, initializing: bool = False) -> None:
    if not initializing and (ID_ALGORITHM == "ML-DSA-44" or ID_PROFILE.exists()):
        os.environ["JWT_USER_MLDSA_PROFILE_FILE"] = str(ID_PROFILE)
    else:
        os.environ.pop("JWT_USER_MLDSA_PROFILE_FILE", None)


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
    prepare_id_signing(ID_PROFILE, ID_ALGORITHM, key_store.cfg.public_base_url, key_store.cfg.account_region)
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
    use_id_profile(initializing=action == "init")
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
