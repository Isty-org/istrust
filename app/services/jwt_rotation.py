"""Atomic operator transitions for a versioned issuer key set."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
from time import time
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from app.services.jwks_response import JWKS_MAX_AGE
from app.services.atomic_manifest import flush_directory as _flush_directory, manifest_writer as _writer, store_document
from app.services.jwt_keys import read_key_material, read_manifest_document, validate_manifest

# Runtime clamps user, ID and service JWT lifetime to 1,440 minutes.
MAX_JWT_SECONDS = 24 * 3600


class RotationError(ValueError):
    pass


def _name(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value):
        raise RotationError("Invalid key identifier")
    return value


def _store(path: Path, document: dict) -> None:
    validate_manifest(document, path.parent)
    store_document(path, document)


def _public(directory: Path, kid: str, private_name: str | None, public_name: str | None) -> tuple[str, str]:
    if public_name:
        public = serialization.load_pem_public_key(read_key_material(directory, public_name))
    elif private_name:
        private = serialization.load_pem_private_key(read_key_material(directory, private_name), password=None)
        if not isinstance(private, rsa.RSAPrivateKey) or private.key_size < 2048:
            raise RotationError("Expected an RSA issuer key of at least 2048 bits")
        public = private.public_key()
        public_name = "public-" + hashlib.sha256(kid.encode()).hexdigest()[:32] + ".pem"
        pem = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        if (directory / public_name).exists():
            if read_key_material(directory, public_name) != pem:
                raise RotationError("A different public key already uses this name")
        else:
            with (directory / public_name).open("xb") as output:
                output.write(pem)
                output.flush()
                os.fsync(output.fileno())
            _flush_directory(directory)
    else:
        raise RotationError("Supply a public or private PEM file")
    if not isinstance(public, rsa.RSAPublicKey) or public.key_size < 2048:
        raise RotationError("Expected an RSA issuer key of at least 2048 bits")
    jwk = json.loads(RSAAlgorithm.to_jwk(public))
    canonical = json.dumps({k: jwk[k] for k in ("e", "kty", "n")}, sort_keys=True, separators=(",", ":")).encode()
    return public_name, base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).decode().rstrip("=")


def _add(doc: dict, root: Path, kid: str, now: int, private: str | None, public: str | None) -> None:
    state = doc["rotation"]
    if kid in state["keys"] or kid in state["retired"]:
        raise RotationError("The key identifier has already been used")
    name, thumb = _public(root, kid, private, public)
    if thumb in state["retired"].values() or any(row["thumbprint"] == thumb for row in state["keys"].values()):
        raise RotationError("This key material has already been used")
    doc["keys"].append({"kid": kid, "public_key_file": name})
    state["keys"][kid] = {"thumbprint": thumb, "published_at": now, "remove_after": None}


def _activate(doc: dict, kid: str, now: int, private: str, emergency: bool = False) -> None:
    state = doc["rotation"]
    row = state["keys"].get(kid)
    if not row or kid == doc.get("active_kid"):
        raise RotationError("Select an independently published verification key")
    if not emergency and now < row["published_at"] + state["cache_seconds"]:
        raise RotationError("Wait for the recorded verifier cache window")
    old = doc.get("active_kid")
    for key in doc["keys"]:
        if key["kid"] == kid:
            key["private_key_file"] = private
        else:
            key.pop("private_key_file", None)
    if old:
        state["keys"][old]["remove_after"] = now + state["max_token_seconds"] + state["grace_seconds"] + state["cache_seconds"]
    doc["active_kid"] = kid
    row["remove_after"] = None


def change(path: Path, action: str, kid: str, *, private: str | None = None, public: str | None = None,
           replacement: str | None = None, cache_seconds: int | None = None, grace_seconds: int = 300,
           max_token_seconds: int = MAX_JWT_SECONDS) -> dict:
    _name(kid)
    with _writer(path):
        now = int(time())
        if action == "init":
            if (path.exists() or not private or cache_seconds is None
                    or cache_seconds < JWKS_MAX_AGE or grace_seconds < 0 or max_token_seconds < MAX_JWT_SECONDS):
                raise RotationError("Import requires a new manifest, private key and measured cache window")
            doc: dict[str, Any] = {"version": 1, "keys": [], "rotation": {"cache_seconds": cache_seconds,
                                   "grace_seconds": grace_seconds, "max_token_seconds": max_token_seconds,
                                   "keys": {}, "retired": {}, "updated_at": now}}
        else:
            doc = read_manifest_document(path)
            # An emergency withdrawal must still work if the suspect key was quarantined.
            if action != "revoke":
                validate_manifest(doc, path.parent)
            state = doc.get("rotation")
            if (not isinstance(state, dict) or set(state["keys"]) != {r["kid"] for r in doc["keys"]}
                    or set(state["retired"]).intersection(state["keys"])
                    or any(type(state.get(k)) is not int or state[k] < low for k, low in (
                        ("cache_seconds", JWKS_MAX_AGE), ("grace_seconds", 0),
                        ("max_token_seconds", MAX_JWT_SECONDS), ("updated_at", 0)))):
                raise RotationError("Missing operator history")
            if now < state["updated_at"]:
                if action != "revoke":
                    raise RotationError("The operator clock moved backwards")
                now = state["updated_at"]
            # Treat a changed PEM as a new key, even if someone reused the file name.
            for entry in doc["keys"]:
                value = state["keys"][entry["kid"]]
                if (not isinstance(value, dict) or type(value.get("published_at")) is not int
                        or value["published_at"] > state["updated_at"] or "remove_after" not in value
                        or value["remove_after"] is not None and type(value["remove_after"]) is not int
                        or not isinstance(value.get("thumbprint"), str)):
                    raise RotationError("Invalid key publication history")
                if action == "revoke" and entry["kid"] == kid:
                    continue
                _, thumb = _public(path.parent, entry["kid"], None, entry["public_key_file"])
                if state["keys"][entry["kid"]]["thumbprint"] != thumb:
                    raise RotationError("Published key material changed")
        if action in {"init", "publish"}:
            _add(doc, path.parent, kid, now, private, public)
            if action == "init":
                assert private is not None
                _activate(doc, kid, now, private, emergency=True)
        elif action == "activate":
            if not private:
                raise RotationError("A signing key must be supplied")
            _activate(doc, kid, now, private)
        elif action in {"retire", "revoke"}:
            state = doc["rotation"]
            if kid not in state["keys"]:
                raise RotationError("Unknown verification key")
            if kid == doc["active_kid"]:
                if action != "revoke" or not replacement or not private:
                    raise RotationError("Switch signing keys before removing the active key")
                _activate(doc, _name(replacement), now, private, emergency=True)
            row = state["keys"][kid]
            if action == "retire" and (row["remove_after"] is not None and now < row["remove_after"]):
                raise RotationError("An issued credential or verifier cache may still need the key")
            doc["keys"] = [key for key in doc["keys"] if key["kid"] != kid]
            state["retired"][kid] = state["keys"].pop(kid)["thumbprint"]
        else:
            raise RotationError("Unknown transition")
        doc["rotation"]["updated_at"] = now
        _store(path, doc)
        return {"active_kid": doc["active_kid"], "published": [r["kid"] for r in doc["keys"]],
                "retired": sorted(doc["rotation"]["retired"])}
