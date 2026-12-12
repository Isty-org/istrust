"""Local operator-controlled symmetric keys, with separate purposes and an explicit legacy reader."""

from __future__ import annotations

import base64
from collections.abc import Mapping
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import re
from threading import Lock
from types import MappingProxyType

from cryptography.fernet import Fernet

from app.config import Settings, _weak_secret, get_settings
from app.services.jwt_keys import JwtKeyConfigurationError, read_key_material, read_manifest_document

PURPOSES = frozenset({"encryption", "token", "otp", "cookie", "backup", "preview", "index"})
KID = re.compile(r"[A-Za-z0-9_-]{1,16}")


class SecretConfigurationError(RuntimeError):
    def __init__(self) -> None:
        super().__init__("Authentication key configuration unavailable")


@dataclass(frozen=True)
class PurposeKeys:
    active: str
    keys: Mapping[str, bytes] = field(repr=False)
    legacy: str | None = None
    versioned: bool = False


def _previous(cfg: Settings, purpose: str) -> bytes:
    if purpose == "encryption":
        if cfg.app_encryption_key:
            return cfg.app_encryption_key.encode()
        if cfg.is_production:
            raise SecretConfigurationError()
        return base64.urlsafe_b64encode(hashlib.sha256(cfg.secret_key.encode()).digest())
    if purpose in {"cookie", "preview"}:
        return cfg.secret_key.encode()
    if purpose == "backup":
        return (cfg.backup_code_pepper or cfg.token_pepper).encode()
    return cfg.token_pepper.encode()


def _resolve(root: Path, source: object, cfg: Settings, purpose: str, *, is_legacy: bool) -> bytes:
    if not isinstance(source, dict) or set(source) != {"ref", "sha256"}:
        raise SecretConfigurationError()
    ref, pin = source["ref"], source["sha256"]
    if not isinstance(ref, str) or not isinstance(pin, str) or not re.fullmatch(r"[a-f0-9]{64}", pin):
        raise SecretConfigurationError()
    if ref == "legacy-setting" and is_legacy:
        value = _previous(cfg, purpose)
    elif ref.startswith("file:"):
        value = read_key_material(root, ref[5:]).rstrip(b"\r\n")
    elif ref.startswith("env:") and re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}", ref[4:]):
        value = os.environ[ref[4:]].encode()
    else:
        raise SecretConfigurationError()
    if not hmac.compare_digest(hashlib.sha256(value).hexdigest(), pin):
        raise SecretConfigurationError()
    if purpose == "encryption":
        Fernet(value)
    elif not is_legacy or cfg.is_production:
        if _weak_secret(value.decode(), min_length=48 if cfg.is_production and is_legacy else 32) or len(value) > 4096:
            raise SecretConfigurationError()
    elif not value:
        raise SecretConfigurationError()
    return value


def _load(cfg: Settings, doc: dict) -> Mapping[str, PurposeKeys]:
    assert cfg.auth_secret_ring_file is not None
    path = Path(cfg.auth_secret_ring_file)
    try:
        if (set(doc) - {"version", "region", "purposes", "transition"}
                or type(doc.get("version")) is not int or doc["version"] != 1
                or doc.get("region") != cfg.account_region or set(doc["purposes"]) != PURPOSES):
            raise SecretConfigurationError()
        result: dict[str, PurposeKeys] = {}
        used: dict[bytes, bool] = {}
        for purpose in sorted(PURPOSES):
            spec = doc["purposes"][purpose]
            if not isinstance(spec, dict) or set(spec) != {"active", "keys", "legacy", "write_format"}:
                raise SecretConfigurationError()
            active, legacy, refs = spec["active"], spec["legacy"], spec["keys"]
            if (not isinstance(refs, dict) or not 1 <= len(refs) <= 8 or active not in refs
                    or legacy is not None and legacy not in refs or spec["write_format"] not in {"legacy", "v1"}
                    or spec["write_format"] == "legacy" and active != legacy):
                raise SecretConfigurationError()
            if purpose == "index" and len(refs) != 1:
                raise SecretConfigurationError()
            keys: dict[str, bytes] = {}
            for kid, ref in refs.items():
                if not KID.fullmatch(kid):
                    raise SecretConfigurationError()
                value = _resolve(path.parent, ref, cfg, purpose, is_legacy=kid == legacy)
                if value in keys.values() or value in used and not (kid == legacy and used[value]):
                    raise SecretConfigurationError()
                used[value] = kid == legacy
                keys[kid] = value
            result[purpose] = PurposeKeys(active, MappingProxyType(keys), legacy, spec["write_format"] == "v1")
        return MappingProxyType(result)
    except (OSError, TypeError, ValueError, KeyError, JwtKeyConfigurationError):
        raise SecretConfigurationError() from None


def _tag(path: Path) -> tuple[int, int, int, int, int]:
    s = path.lstat()
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns


@dataclass(frozen=True, repr=False)
class _Snapshot:
    path_tag: tuple
    paths: tuple[Path, ...]
    env: tuple[str, ...]
    refs_tag: tuple
    rings: Mapping[str, PurposeKeys]


_cache: _Snapshot | None = None
_lock = Lock()


def _reference_tag(paths: tuple[Path, ...], env: tuple[str, ...], cfg: Settings) -> tuple:
    return (tuple(_tag(p) for p in paths), tuple(os.environ.get(k) for k in env),
            cfg.secret_key, cfg.token_pepper, cfg.backup_code_pepper, cfg.app_encryption_key)


def _snapshot(cfg: Settings) -> Mapping[str, PurposeKeys]:
    global _cache
    assert cfg.auth_secret_ring_file is not None
    path = Path(cfg.auth_secret_ring_file)
    with _lock:
        try:
            identity = (path, cfg.account_region, cfg.is_production, _tag(path))
            if _cache and _cache.path_tag == identity:
                if _reference_tag(_cache.paths, _cache.env, cfg) != _cache.refs_tag:
                    raise SecretConfigurationError()
                return _cache.rings
            doc = read_manifest_document(path)
            refs = [source["ref"] for spec in doc["purposes"].values() for source in spec["keys"].values()]
            paths = tuple(sorted({path.parent / ref[5:] for ref in refs if ref.startswith("file:")
                                  and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", ref[5:])}))
            env = tuple(sorted({ref[4:] for ref in refs if ref.startswith("env:")}))
            before = _reference_tag(paths, env, cfg)
            rings = _load(cfg, doc)
            if before != _reference_tag(paths, env, cfg) or identity[-1] != _tag(path):
                raise SecretConfigurationError()
            _cache = _Snapshot(identity, paths, env, before, rings)
            logging.getLogger("istrust.keys").info(
                "Authentication readers ready region=%s pid=%d reader_set=%s",
                cfg.account_region, os.getpid(), reader_set(doc),
            )
            return rings
        except (OSError, TypeError, ValueError, KeyError, AttributeError, JwtKeyConfigurationError):
            raise SecretConfigurationError() from None


def keys_for(purpose: str, cfg: Settings | None = None) -> PurposeKeys:
    if purpose not in PURPOSES:
        raise SecretConfigurationError()
    cfg = cfg or get_settings()
    if cfg.auth_secret_ring_file is None:
        return PurposeKeys("legacy", MappingProxyType({"legacy": _previous(cfg, purpose)}), "legacy", False)
    return _snapshot(cfg)[purpose]


def validate_secret_versions(cfg: Settings) -> None:
    if cfg.auth_secret_ring_file is not None:
        _snapshot(cfg)


def validated_document(cfg: Settings, doc: dict) -> Mapping[str, PurposeKeys]:
    """Resolve every candidate reference before an operator publishes it."""
    return _load(cfg, doc)


def legacy_pin(cfg: Settings, purpose: str) -> str:
    return hashlib.sha256(_previous(cfg, purpose)).hexdigest()


def reader_set(doc: dict) -> str:
    readers = {p: [s["legacy"], s["keys"]] for p, s in doc["purposes"].items()}
    data = json.dumps([1, doc["region"], readers], sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()
