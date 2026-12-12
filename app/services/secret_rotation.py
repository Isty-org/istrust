"""Operator transitions for regional symmetric keys. No secret material in receipts."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import secrets
from time import time
from typing import Any, Literal, cast

from cryptography.fernet import Fernet
from sqlalchemy.orm import Session

from app.config import Settings
from app.services.atomic_manifest import flush_directory, manifest_writer, store_document
from app.services.jwt_keys import read_manifest_document
from app.services.secret_versions import KID, PURPOSES, legacy_pin, reader_set, validated_document
from app.session_policy import BROWSER_SESSION_IDLE_SECONDS

# These signed values can live outside PostgreSQL. Start each window only after old writers drain.
STATELESS_LIFETIME = {"cookie": BROWSER_SESSION_IDLE_SECONDS, "preview": 900, "encryption": 600}


class SecretRotationError(ValueError):
    pass


def _initial(cfg: Settings, now: int) -> dict:
    return {
        "version": 1, "region": cfg.account_region,
        "purposes": {p: {"active": "legacy", "legacy": "legacy", "write_format": "legacy",
                         "keys": {"legacy": {"ref": "legacy-setting", "sha256": legacy_pin(cfg, p)}}}
                     for p in PURPOSES},
        "transition": {"updated_at": now, "purposes": {p: {
            "sealed_at": {}, "retired": {}, "issued": ["legacy"]} for p in PURPOSES}},
    }


def _check_history(doc: dict, now: int) -> None:
    history = doc["transition"]
    if type(history["updated_at"]) is not int or now < history["updated_at"] or set(history["purposes"]) != PURPOSES:
        raise SecretRotationError("Check operator clock and rotation history")
    for purpose, spec in doc["purposes"].items():
        entry = history["purposes"][purpose]
        keys, retired, sealed, issued = spec["keys"], entry["retired"], entry["sealed_at"], entry["issued"]
        if (set(keys).intersection(retired) or set(issued) - set(keys) or spec["active"] not in issued
                or set(sealed) - (set(issued) - {spec["active"]})
                or any(type(t) is not int or t < 0 or t > now for t in sealed.values())
                or any(ref["sha256"] in retired.values() for ref in keys.values())):
            raise SecretRotationError("Invalid rotation history")


def dependencies(db: Session | None, purpose: str, kid: str, is_legacy: bool) -> int:
    if purpose in ("cookie", "preview"):
        return 0
    if db is None:
        raise SecretRotationError("A current regional database is required")
    if purpose == "encryption":
        from app.services.ciphertext_rotation import count_ciphertext_key_dependencies
        return count_ciphertext_key_dependencies(db, kid, include_legacy=is_legacy)
    if purpose == "backup":
        from app.backup_codes import count_backup_key_dependencies
        return count_backup_key_dependencies(db, kid, include_legacy=is_legacy)
    from app.services.credential_usage import LEGACY, UNKNOWN, credential_key_usage
    counts = credential_key_usage(db, cast(Literal["token", "otp"], purpose))
    return counts.get(kid, 0) + counts.get(UNKNOWN, 0) + (counts.get(LEGACY, 0) if is_legacy else 0)


def _generate(root: Path, purpose: str, kid: str) -> dict:
    name = f"auth-{purpose}-{kid}.key"
    material = Fernet.generate_key() if purpose == "encryption" else secrets.token_urlsafe(48).encode()
    with os.fdopen(os.open(root / name, os.O_WRONLY | os.O_EXCL | os.O_CREAT, 0o600), "wb") as output:
        output.write(material)
        output.flush()
        os.fsync(output.fileno())
    flush_directory(root)
    return {"ref": "file:" + name, "sha256": hashlib.sha256(material).hexdigest()}


def change(path: Path, cfg: Settings, action: str, *, purpose: str = "", kid: str = "",
           read_set: str | None = None, drained: bool = False, accept_loss: bool = False,
           replacement: str | None = None, db: Session | None = None) -> dict:
    if cfg.auth_secret_ring_file and Path(cfg.auth_secret_ring_file).absolute() != path.absolute():
        raise SecretRotationError("The selected manifest differs from runtime configuration")
    cfg = cfg.model_copy(update={"auth_secret_ring_file": str(path)})
    with manifest_writer(path):
        now = int(time())
        if action == "init":
            if path.exists():
                raise SecretRotationError("Manifest already exists")
            doc = _initial(cfg, now)
        else:
            doc = read_manifest_document(path)
            if doc.get("region") != cfg.account_region:
                raise SecretRotationError("Region mismatch")
            _check_history(doc, now)
            if action != "revoke":
                validated_document(cfg, doc)
        created = None
        try:
            if action not in {"init", "status"}:
                if purpose not in PURPOSES - {"index"} or not KID.fullmatch(kid):
                    raise SecretRotationError("Select a rotatable purpose and a valid key identifier")
                spec = doc["purposes"][purpose]
                entry = doc["transition"]["purposes"][purpose]
                refs, issued, sealed, retired = spec["keys"], entry["issued"], entry["sealed_at"], entry["retired"]
                if action == "prepare":
                    if kid in refs or kid in retired or len(refs) >= 8:
                        raise SecretRotationError("Identifier in use, retired or key limit reached")
                    refs[kid] = _generate(path.parent, purpose, kid)
                    created = path.parent / refs[kid]["ref"][5:]
                elif action in {"activate", "revoke"}:
                    target = replacement if action == "revoke" and kid == spec["active"] else kid
                    if read_set != reader_set(doc) or kid not in refs:
                        raise SecretRotationError("Confirm the prepared reader set in every runtime")
                    if action == "activate" or kid == spec["active"]:
                        if target not in refs or target == spec["active"]:
                            raise SecretRotationError("A distinct prepared replacement is required")
                        spec.update(active=target, write_format="v1")
                        if target not in issued:
                            issued.append(target)
                        sealed.pop(target, None)
                    if action == "revoke" and (not accept_loss or not drained):
                        raise SecretRotationError("Emergency withdrawal requires drained writers and explicit acceptance of loss")
                elif action == "seal":
                    if kid not in issued or kid == spec["active"] or not drained or read_set != reader_set(doc):
                        raise SecretRotationError("Confirm all old writers are drained and the reader set is current")
                    sealed.setdefault(kid, now)
                elif action == "retire":
                    if kid not in refs or kid == spec["active"] or not drained:
                        raise SecretRotationError("Drain writers and select an inactive key")
                    if kid in issued and (kid not in sealed or now < sealed[kid] + STATELESS_LIFETIME.get(purpose, 0) + 60):
                        raise SecretRotationError("Previous issuance window is still open")
                    if dependencies(db, purpose, kid, kid == spec["legacy"]):
                        raise SecretRotationError("Live regional records still depend on this key")
                else:
                    raise SecretRotationError("Unknown transition")
                if action in {"retire", "revoke"}:
                    retired[kid] = refs.pop(kid)["sha256"]
                    sealed.pop(kid, None)
                    if kid in issued:
                        issued.remove(kid)
                    if kid == spec["legacy"]:
                        spec["legacy"] = None
            validated_document(cfg, doc)
            if action != "status":
                doc["transition"]["updated_at"] = now
                _check_history(doc, now)
                store_document(path, doc)
        except Exception:
            # A rename followed by a directory fsync error can leave the new manifest installed.
            if created is not None and (not path.exists() or kid not in read_manifest_document(path)["purposes"][purpose]["keys"]):
                created.unlink(missing_ok=True)
            raise
        active: dict[str, Any] = {p: s["active"] for p, s in doc["purposes"].items()}
        return {"region": doc["region"], "reader_set": reader_set(doc), "active": active}
