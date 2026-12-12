"""Select optional operator components shipped with this installation."""

from dataclasses import dataclass
from functools import lru_cache
from importlib import import_module
import json
import os
from pathlib import Path
import re
from types import MappingProxyType, ModuleType
from typing import Mapping


@dataclass(frozen=True)
class OperatorProfile:
    name: str
    components: Mapping[str, str]


CORE = OperatorProfile("core", MappingProxyType({}))
_DESCRIPTOR = Path(__file__).with_name("operator-manifest.json")
_LABEL = re.compile(r"[a-z][a-z0-9_-]{0,47}")
_MODULE = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+")


@lru_cache(maxsize=2)
def _select(requested: str | None, path: Path) -> OperatorProfile:
    if requested == "core":
        return CORE
    if not path.exists():
        if requested is None:
            return CORE
        raise RuntimeError("Requested operator profile is not installed")
    try:
        doc = json.loads(path.read_bytes())
        name, parts = doc["id"], doc["components"]
        if (set(doc) != {"version", "id", "components"} or type(doc["version"]) is not int or doc["version"] != 1
                or not _LABEL.fullmatch(name) or name == "core" or requested not in {None, name}
                or not isinstance(parts, dict) or any(not _LABEL.fullmatch(k) or not _MODULE.fullmatch(v)
                                                      for k, v in parts.items())):
            raise ValueError()
        return OperatorProfile(name, MappingProxyType(parts))
    except (OSError, ValueError, KeyError, TypeError):
        raise RuntimeError("Invalid installed operator profile or incompatible component version") from None


def profile() -> OperatorProfile:
    # Module paths come only from the operator's read-only installation descriptor.
    return _select(os.environ.get("AUTH_OPERATOR_PROFILE"), _DESCRIPTOR)


def enabled(name: str) -> bool:
    return name in profile().components


def component(name: str) -> ModuleType | None:
    module_name = profile().components.get(name)
    return import_module(module_name) if module_name else None


def setting_default(name: str, fallback: str) -> str:
    defaults = component("defaults")
    return defaults.DEFAULTS.get(name, fallback) if defaults else fallback
