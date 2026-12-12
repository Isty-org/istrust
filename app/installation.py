"""Verify one installed image and its optional, release-pinned read-only extensions before exec."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import sysconfig


ABI = 1
CORE_SEAL = Path("/usr/local/share/istrust/core.json")
BUNDLE_SEAL = Path("/run/istrust/profile.json")
PACKAGE = Path(sysconfig.get_path("purelib")) / "app"
VERSIONS = "migrations/versions/"
DESCRIPTOR = "app/operator-manifest.json"
_HEX = re.compile(r"[0-9a-f]{64}")


def canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_file(path: Path) -> bytes:
    if path.resolve(strict=True) != path or not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("Expected a regular release file")
    return path.read_bytes()


def file_names(directory: Path) -> set[str]:
    result = set()
    if directory.resolve(strict=True) != directory or not directory.is_dir():
        raise ValueError("Expected an installation directory")
    for path in directory.rglob("*"):
        if path.is_symlink() or (not path.is_dir() and not path.is_file()):
            raise ValueError("Unexpected installation file type")
        if path.is_file():
            result.add(path.relative_to(directory).as_posix())
    return result


def core_inventory(root: Path) -> dict:
    root = root.resolve(strict=True)
    files = {base + "/" + name for base in ("app", "migrations") for name in file_names(root / base)}
    if DESCRIPTOR in files or {name for name in files if name.startswith(VERSIONS)} != {VERSIONS + "core_0001.py"}:
        raise ValueError("Build from the materialized standalone source tree")
    for name in files:
        if "__pycache__" in PurePosixPath(name).parts or name.endswith((".pyc", ".pyo")):
            raise ValueError("Build from a clean source tree")
    inputs = files | {"Dockerfile", "pyproject.toml", "requirements.lock", "requirements-dev.lock", "alembic.ini"}
    hashes = {name: digest(read_file(root / name)) for name in sorted(inputs)}
    return {"abi": ABI, "core": digest(canonical(hashes)), "paths": sorted(files)}


def release_path(name: str) -> PurePosixPath:
    if not isinstance(name, str):
        raise ValueError("Invalid release file path")
    path = PurePosixPath(name)
    if (str(path) != name or not path.parts or
            not all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", part) for part in path.parts)
            or "__pycache__" in path.parts or path.suffix in {".pyc", ".pyo"}):
        raise ValueError("Invalid release file path")
    if name.startswith(VERSIONS) and len(path.parts) == 3 and path.suffix == ".py":
        return path
    # Native extensions and bytecode take precedence over Python source during import.
    if path.parts[0] == "app" and path.suffix in {".py", ".css", ".js", ".json", ".html", ".svg",
                                                    ".png", ".jpg", ".webp", ".txt", ".woff2", ".ttf"}:
        return path
    raise ValueError("Unexpected release destination")


def check_manifest(manifest: dict, core: dict) -> None:
    if (set(manifest) != {"abi", "profile", "core", "head", "files"} or type(manifest["abi"]) is not int
            or manifest["abi"] != ABI or core["abi"] != ABI or manifest["core"] != core["core"]
            or not re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", manifest["profile"]) or manifest["profile"] == "core"
            or not re.fullmatch(r"[a-zA-Z0-9_]{1,64}", manifest["head"])):
        raise ValueError("Incompatible release profile or image")
    files = manifest["files"]
    if not isinstance(files, dict) or DESCRIPTOR not in files or not any(name.startswith(VERSIONS) for name in files):
        raise ValueError("Incomplete extension inventory")
    base = {name.casefold() for name in core["paths"]}
    directories = {parent.as_posix() for name in base for parent in PurePosixPath(name).parents}
    if len(files) != len({name.casefold() for name in files}):
        raise ValueError("Duplicate extension path")
    for name, checksum in files.items():
        path = PurePosixPath(release_path(name).as_posix().casefold())
        if not isinstance(checksum, str) or not _HEX.fullmatch(checksum) or path.as_posix() in base or path.as_posix() in directories:
            raise ValueError("Extension shadows an existing image path or has an invalid checksum")
        for parent in path.parents:
            if parent.as_posix() in base or parent.as_posix() + ".py" in base:
                raise ValueError("Extension shadows an existing image module")
        if path.suffix == ".py" and path.with_suffix("").as_posix() in directories:
            raise ValueError("Extension shadows an existing image package")


def _read_only(path: Path) -> bool:
    if sys.platform != "linux":
        raise ValueError("The installed image requires Linux read-only mounts")
    return bool(os.statvfs(path).f_flag & os.ST_RDONLY)


def preflight() -> None:
    core = json.loads(read_file(CORE_SEAL))
    selected = os.environ.get("AUTH_OPERATOR_PROFILE") or "core"
    expected = os.environ.get("AUTH_OPERATOR_SHA256")
    files = set(core["paths"])
    if selected == "core":
        if expected or BUNDLE_SEAL.exists() or (PACKAGE / "operator-manifest.json").exists():
            raise ValueError("Conflicting core and extension settings")
    else:
        raw = read_file(BUNDLE_SEAL)
        if not expected or not _HEX.fullmatch(expected) or digest(raw) != expected:
            raise ValueError("Extension manifest does not match the trusted release")
        manifest = json.loads(raw)
        check_manifest(manifest, core)
        if manifest["profile"] != selected:
            raise ValueError("Unexpected release profile")
        if not _read_only(BUNDLE_SEAL):
            raise ValueError("Extension manifest must be read-only")
        for name, checksum in manifest["files"].items():
            path = PACKAGE.parent / name if name.startswith("app/") else Path("/app") / name
            if not _read_only(path) or digest(read_file(path)) != checksum:
                raise ValueError("Extension file is writable or differs from the release")
        descriptor = json.loads(read_file(PACKAGE / "operator-manifest.json"))
        if (descriptor["id"] != selected or descriptor["version"] != ABI or
                any(module.replace(".", "/") + ".py" not in manifest["files"] for module in descriptor["components"].values())):
            raise ValueError("Extension descriptor is incomplete")
        files = {name for name in files if not name.startswith(VERSIONS)} | set(manifest["files"])
    observed = {"app/" + name for name in file_names(PACKAGE)}
    observed.update("migrations/" + name for name in file_names(Path("/app/migrations")))
    if files != observed:
        raise ValueError("Installed source or migration inventory differs from the release")


if __name__ == "__main__":
    try:
        runtime = Path(__file__) == Path("/usr/local/bin/istrust-entrypoint.py")
        if not runtime and sys.argv[1:2] == ["digest"]:
            print(core_inventory(Path(sys.argv[2]))["core"])
        elif not runtime and sys.argv[1:2] == ["--seal-build"]:
            root, output = map(Path, sys.argv[2:])
            output.write_bytes(canonical(core_inventory(root)))
        else:
            preflight()
            if len(sys.argv) < 2:
                raise ValueError("Missing runtime command")
            os.execvp(sys.argv[1], sys.argv[1:])
    except (KeyError, TypeError, ValueError, OSError) as error:
        raise SystemExit(f"Installation check failed: {error}") from None
