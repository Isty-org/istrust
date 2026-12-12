"""Project identity data from the actual grant, independent of client defaults."""

from collections.abc import Collection, Mapping

from app.models import User

_ACCESS_FIELDS = frozenset({
    "iss", "sub", "aud", "iat", "nbf", "exp", "jti", "typ", "scope", "sid", "access_version",
})


def identity_claims(user: User, scopes: Collection[str]) -> dict[str, object]:
    """Shared projection for ID tokens and UserInfo. Missing contacts have no verification claim."""
    claims: dict[str, object] = {}
    if "profile" in scopes:
        if user.username:
            claims["preferred_username"] = user.username
        if user.display_name:
            claims["name"] = user.display_name
    if "email" in scopes and user.email:
        claims.update(email=user.email, email_verified=bool(user.email_verified))
    if "phone" in scopes and user.phone:
        claims.update(phone_number=user.phone, phone_number_verified=bool(user.phone_verified))
    return claims


def account_identity(user: User, scopes: Collection[str]) -> dict[str, object]:
    """Use the account API's field names and keep nullable profile fields for its clients."""
    claims = identity_claims(user, scopes)
    result: dict[str, object] = {"id": user.id}
    if "profile" in scopes:
        result.update(username=claims.get("preferred_username"), display_name=claims.get("name"))
    if "email" in claims:
        result.update(email=claims["email"], email_verified=claims["email_verified"])
    if "phone_number" in claims:
        result.update(phone=claims["phone_number"], phone_verified=claims["phone_number_verified"])
    return result


def access_verification(user: User, scopes: Collection[str]) -> dict[str, bool]:
    """Keep the legacy phone_verified spelling in the access-token API."""
    flags = {}
    if "email" in scopes and user.email:
        flags["email_verified"] = bool(user.email_verified)
    if "phone" in scopes and user.phone:
        flags["phone_verified"] = bool(user.phone_verified)
    return flags


def introspection_claims(payload: Mapping[str, object], scopes: Collection[str], *,
                         user: User | None) -> dict[str, object]:
    """Allowlist metadata even for older signed tokens that carried unrequested attributes."""
    fields = {key: payload[key] for key in _ACCESS_FIELDS if key in payload}
    fields["roles"] = ["user"] if user else ["service"]
    if user:
        for name, verified in access_verification(user, scopes).items():
            if isinstance(payload.get(name), bool):
                fields[name] = verified and payload[name] is True
    return fields
