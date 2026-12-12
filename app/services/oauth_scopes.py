"""Strict scope syntax shared by token issuers and resource servers."""

import re

# RFC 6749 scope-token excludes space, double quote and backslash.
_SCOPE_TOKEN = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")
_USER_ONLY = frozenset({"openid", "profile", "email", "phone", "address", "offline_access", "mfa:write"})

SERVICE_SCOPES = frozenset({
    "mail.send", "mail.bulk", "mail.invite", "subscriptions.write", "campaigns.write", "users.provision",
})


def valid_scope_tokens(tokens: object) -> bool:
    return (isinstance(tokens, list) and bool(tokens)
            and all(isinstance(token, str) and _SCOPE_TOKEN.fullmatch(token) for token in tokens)
            and len(tokens) == len(set(tokens)))


def parse_scope(value: object) -> list[str] | None:
    """Decode an explicit scope claim or parameter without inferring any rights."""
    tokens = value.split(" ") if isinstance(value, str) else None
    return tokens if valid_scope_tokens(tokens) else None


def valid_service_scope_tokens(scopes: object) -> bool:
    """Applications can name their own service permissions within the configured grant."""
    if not isinstance(scopes, list) or not valid_scope_tokens(scopes):
        return False
    return _USER_ONLY.isdisjoint(scopes) and ("mail.bulk" not in scopes or "mail.send" in scopes)
