"""Local signing keys shared by JWT issuance, verification, discovery and readiness."""


from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from threading import Lock
from types import MappingProxyType
from typing import Any

import jwt
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from app.config import Settings

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_PEM_LIMIT = 64 * 1024
_MANIFEST_LIMIT = 1024 * 1024
_FileTag = tuple[int, int, int, int, int]


class JwtKeyConfigurationError(RuntimeError):
    """The configured key material cannot be used safely."""


def _tag(info: os.stat_result) -> _FileTag:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def checked_directory(directory: Path) -> None:
    for path in (directory, *directory.parents):
        info = path.lstat()
        if _link(info) or not stat.S_ISDIR(info.st_mode):
            raise JwtKeyConfigurationError("Unsafe signing-key directory")


def _regular_file(path: Path) -> os.stat_result:
    info = path.lstat()
    if _link(info) or not stat.S_ISREG(info.st_mode):
        raise JwtKeyConfigurationError("Unsafe signing-key file")
    return info


def _read_file(path: Path, limit: int) -> tuple[bytes, _FileTag]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    # Publication can replace the manifest between lstat and open.
    for _ in range(3):
        info = _regular_file(path)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            initial = os.fstat(stream.fileno())
            if not stat.S_ISREG(initial.st_mode) or _link(initial) or initial.st_size > limit:
                raise JwtKeyConfigurationError("Invalid signing-key file")
            if not os.path.samestat(info, initial):
                continue
            data = stream.read(limit + 1)
            if len(data) <= limit and _tag(os.fstat(stream.fileno())) == _tag(initial):
                return data, _tag(info)
    raise JwtKeyConfigurationError("Signing-key file changed while reading")


def _kid(value: object) -> str:
    if not isinstance(value, str) or not _NAME.fullmatch(value):
        raise JwtKeyConfigurationError("Invalid signing-key identifier")
    return value


def _filename(value: object) -> str:
    name = _kid(value)
    if ".." in name or name.endswith(".") or PureWindowsPath(name).is_reserved():
        raise JwtKeyConfigurationError("Invalid signing-key filename")
    return name


def read_key_material(directory: Path, name: str) -> bytes:
    try:
        checked_directory(directory)
        return _read_file(directory / _filename(name), _PEM_LIMIT)[0]
    except OSError as exc:
        raise JwtKeyConfigurationError("Unable to read configured signing-key material") from exc


def _private_key(data: bytes) -> rsa.RSAPrivateKey:
    loaded = serialization.load_pem_private_key(data, password=None)
    if not isinstance(loaded, rsa.RSAPrivateKey) or loaded.key_size < 2048:
        raise JwtKeyConfigurationError("Signing requires an RSA private key of at least 2048 bits")
    return loaded


def _private_pem(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _jwk(key: rsa.RSAPublicKey, kid: str) -> dict[str, Any]:
    return {**json.loads(RSAAlgorithm.to_jwk(key)), "kid": kid, "use": "sig", "alg": "RS256"}


@dataclass(frozen=True)
class KeySnapshot:
    active_kid: str
    private_key: rsa.RSAPrivateKey = field(repr=False)
    public_keys: Mapping[str, rsa.RSAPublicKey]
    file_tags: Mapping[Path, _FileTag] = field(repr=False)


def validate_manifest(document: dict[str, Any], directory: Path) -> KeySnapshot:
    """Validate a v1 document against local PEM files before publication or use."""
    if (not isinstance(document, dict) or set(document) - {"version", "active_kid", "keys", "rotation"}
            or type(document.get("version")) is not int or document["version"] != 1):
        raise JwtKeyConfigurationError("Invalid signing-key manifest version or fields")
    active = _kid(document.get("active_kid"))
    entries = document.get("keys")
    if not isinstance(entries, list) or not entries:
        raise JwtKeyConfigurationError("Signing-key manifest must contain keys")
    public_keys: dict[str, rsa.RSAPublicKey] = {}
    material: set[rsa.RSAPublicNumbers] = set()
    private = None
    tags: dict[Path, _FileTag] = {}
    try:
        checked_directory(directory)
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) - {"kid", "public_key_file", "private_key_file"}:
                raise JwtKeyConfigurationError("Invalid signing-key entry")
            kid = _kid(entry.get("kid"))
            public_file = directory / _filename(entry.get("public_key_file"))
            pem, tags[public_file] = _read_file(public_file, _PEM_LIMIT)
            public = serialization.load_pem_public_key(pem)
            if not isinstance(public, rsa.RSAPublicKey) or public.key_size < 2048:
                raise JwtKeyConfigurationError("Verification requires an RSA public key of at least 2048 bits")
            numbers = public.public_numbers()
            if kid in public_keys or numbers in material:
                raise JwtKeyConfigurationError("Duplicate signing-key identifier or material")
            public_keys[kid] = public
            material.add(numbers)
            if "private_key_file" in entry:
                private_file = directory / _filename(entry["private_key_file"])
                pem, tags[private_file] = _read_file(private_file, _PEM_LIMIT)
                candidate = _private_key(pem)
                if candidate.public_key().public_numbers() != numbers:
                    raise JwtKeyConfigurationError("Signing-key pair does not match")
                if kid == active:
                    private = candidate
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise JwtKeyConfigurationError("Unable to read configured signing-key material") from exc
    if private is None:
        raise JwtKeyConfigurationError("Active signing key requires a complete key pair")
    return KeySnapshot(active, private, MappingProxyType(public_keys), MappingProxyType(tags))


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, value in pairs:
        if name in result:
            raise JwtKeyConfigurationError("Duplicate signing-key manifest field")
        result[name] = value
    return result


def _document(data: bytes) -> dict[str, Any]:
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_fields)
    except (ValueError, RecursionError) as exc:
        raise JwtKeyConfigurationError("Invalid signing-key manifest JSON") from exc
    if not isinstance(document, dict):
        raise JwtKeyConfigurationError("Invalid signing-key manifest")
    return document


def _parse_manifest(data: bytes, path: Path) -> KeySnapshot:
    return validate_manifest(_document(data), path.parent)


def _read_manifest(path: Path) -> tuple[bytes, _FileTag]:
    try:
        checked_directory(path.parent)
        return _read_file(path, _MANIFEST_LIMIT)
    except OSError as exc:
        raise JwtKeyConfigurationError("Unable to read configured signing-key manifest") from exc


def load_key_ring(manifest_path: Path) -> KeySnapshot:
    data, _ = _read_manifest(manifest_path)
    return _parse_manifest(data, manifest_path)


def read_manifest_document(manifest_path: Path) -> dict[str, Any]:
    data, _ = _read_manifest(manifest_path)
    return _document(data)


def generate_private_key_file(path: Path) -> bool:
    """Publish a fully written 3072-bit private key without replacing an existing key."""
    path.parent.mkdir(parents=True, exist_ok=True)
    checked_directory(path.parent)
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(_private_pem(key))
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temp, path)
        except FileExistsError:
            return False
        if os.name != "nt":
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        return True
    finally:
        os.unlink(temp)


class JwtKeyStore:
    def __init__(self, cfg: Settings):
        self.cfg = cfg
        self._lock = Lock()
        self._private_key: rsa.RSAPrivateKey | None = None
        self._legacy_source: tuple[Path, _FileTag] | None = None
        self._ring_source: tuple[Path, _FileTag, bytes] | None = None
        self._ring: KeySnapshot | None = None

    def _single_key(self) -> KeySnapshot:
        kid = self.cfg.jwt_key_id
        if not kid:
            raise JwtKeyConfigurationError("Legacy signing requires a key identifier")
        path = Path(self.cfg.jwt_private_key_file)
        try:
            if not self.cfg.is_production and not path.exists():
                generate_private_key_file(path)
            # Legacy deployments may mount their explicitly configured PEM through a symlink.
            target = path.resolve(strict=True)
            source = target, _tag(_regular_file(target))
            if self._private_key is None or self._legacy_source != source:
                pem, tag = _read_file(target, _PEM_LIMIT)
                self._private_key = _private_key(pem)
                self._legacy_source = target, tag
        except JwtKeyConfigurationError:
            raise
        except (OSError, RuntimeError, TypeError, ValueError, UnsupportedAlgorithm) as exc:
            raise JwtKeyConfigurationError("Unable to read configured RSA private key") from exc
        return KeySnapshot(kid, self._private_key, MappingProxyType({kid: self._private_key.public_key()}),
                           MappingProxyType({}))

    def snapshot(self) -> KeySnapshot:
        with self._lock:
            if self.cfg.jwt_key_ring_file is None:
                return self._single_key()
            path = Path(self.cfg.jwt_key_ring_file)
            data, tag = _read_manifest(path)
            source = path, tag, data
            if self._ring is None or self._ring_source != source:
                self._ring = _parse_manifest(data, path)
                self._ring_source = source
            else:
                try:
                    if any(_tag(_regular_file(p)) != tag for p, tag in self._ring.file_tags.items()):
                        raise JwtKeyConfigurationError("Signing-key material changed without a manifest update")
                except OSError as exc:
                    raise JwtKeyConfigurationError("Signing-key material is unavailable") from exc
            return self._ring

    def sign(self, claims: dict[str, Any]) -> str:
        current = self.snapshot()
        return jwt.encode(claims, current.private_key, algorithm="RS256",
                          headers={"kid": current.active_kid, "typ": "JWT"})

    def verification_key(self, kid: str) -> rsa.RSAPublicKey:
        key = self.snapshot().public_keys.get(kid)
        if key is None:
            raise jwt.InvalidTokenError("Unknown signing key")
        return key

    def jwks(self) -> dict[str, Any]:
        return {"keys": [_jwk(key, kid) for kid, key in self.snapshot().public_keys.items()]}

    def private_key(self) -> rsa.RSAPrivateKey:
        return self.snapshot().private_key

    def private_pem(self) -> bytes:
        return _private_pem(self.private_key())

    def public_pem(self) -> bytes:
        key = self.private_key().public_key()
        return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def public_jwk(self) -> dict[str, Any]:
        current = self.snapshot()
        return _jwk(current.public_keys[current.active_kid], current.active_kid)
