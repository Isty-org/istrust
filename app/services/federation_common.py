"""Общие типизированные примитивы федерационного контура."""

from __future__ import annotations





from typing import Any

JsonMapping = dict[str, Any]

PROVIDER_ADAPTERS = {
    "oidc": "external_oidc_adapter",
    "oauth2": "external_oidc_adapter",
    "custom": "external_oidc_adapter",
    "saml": "saml_adapter",
    "esia": "esia_adapter",
    "esia_oidc": "esia_adapter",
    "esia_saml": "esia_adapter",
}


def list_value(value: object, *, default: list[str]) -> list[str]:
    """Нормализует строковый или JSON-массивный параметр в список строк."""

    if value is None:
        return default
    if isinstance(value, str):
        return [item for item in value.split() if item]
    if isinstance(value, list):
        return [str(item) for item in value if str(item)]
    return default


def uses_oidc(provider_type: str, metadata: JsonMapping) -> bool:
    return (provider_type in {"oidc", "esia_oidc"} or metadata.get("provider_type") == "oidc"
            or "openid" in list_value(metadata.get("scopes"), default=["openid"]))


__all__ = ["JsonMapping", "PROVIDER_ADAPTERS", "list_value", "uses_oidc"]
