"""Explicit public origins, hostnames and WebAuthn trust for one installation."""

from __future__ import annotations

from ipaddress import ip_address
from functools import lru_cache
import re
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from app.config import Settings


class TrustConfigurationError(ValueError):
    pass


def hostname(value: str) -> str:
    if not isinstance(value, str) or not value or not value.isascii() or "%" in value:
        raise TrustConfigurationError("Invalid host name")
    host = value.lower()
    try:
        return str(ip_address(host))
    except ValueError:
        if (len(host) > 253 or re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]*)", host.split(".")[-1])
                or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                       for label in host.split("."))):
            raise TrustConfigurationError("Invalid host name") from None
        return host


def loopback(host: str) -> bool:
    try:
        address = ip_address(host)
        mapped = getattr(address, "ipv4_mapped", None)
        return address.is_loopback or bool(mapped and mapped.is_loopback)
    except ValueError:
        return host == "localhost" or host.endswith(".localhost")


def authority_host(value: str) -> tuple[str, int | None]:
    match = re.fullmatch(r"(?:\[([0-9A-Fa-f:.]+)\]|([^:\[\]]+))(?::([0-9]{1,5}))?", value, re.ASCII)
    if match is None:
        raise TrustConfigurationError("Invalid authority")
    bracketed, plain, port_text = match.groups()
    host = hostname(bracketed or plain)
    port = int(port_text) if port_text is not None else None
    if bracketed and ":" not in host or port is not None and not 1 <= port <= 65535:
        raise TrustConfigurationError("Invalid authority")
    return host, port


def origin(value: str, *, allow_local_http: bool = False) -> str:
    if (not isinstance(value, str) or not value.isascii() or any(c.isspace() or ord(c) < 32 for c in value)
            or any(c in value for c in ("\\", "@", "?", "#"))):
        raise TrustConfigurationError("Invalid origin")
    try:
        url = urlsplit(value)
        host, port = authority_host(url.netloc)
    except ValueError:
        raise TrustConfigurationError("Invalid origin") from None
    if (url.path not in {"", "/"} or not allow_local_http and (loopback(host) or host == "testserver")
            or url.scheme != "https" and not (
                url.scheme == "http" and allow_local_http and (loopback(host) or host == "testserver"))):
        raise TrustConfigurationError("Origin requires HTTPS or an explicitly local development context")
    authority = f"[{host}]" if ":" in host else host
    if port is not None and port != (443 if url.scheme == "https" else 80):
        authority += f":{port}"
    return f"{url.scheme}://{authority}"


def _csv(value: str) -> list[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


def host_set(cfg: Settings) -> frozenset[str]:
    public = origin(cfg.public_base_url, allow_local_http=not cfg.is_production)
    canonical = hostname(urlsplit(public).hostname or "")
    hosts = {hostname(item) for item in _csv(cfg.auth_trusted_hosts)} if cfg.auth_trusted_hosts else {canonical}
    if canonical not in hosts:
        raise TrustConfigurationError("Canonical issuer must be a trusted host")
    if cfg.is_production and any(loopback(host) or host == "testserver" for host in hosts):
        raise TrustConfigurationError("Production host list contains a development address")
    return frozenset(hosts)


def validate_deployment(cfg: Settings) -> None:
    public = origin(cfg.public_base_url, allow_local_http=not cfg.is_production)
    if cfg.public_base_url != public or cfg.oidc_issuer is not None and cfg.oidc_issuer != public:
        raise TrustConfigurationError("Use one canonical origin for the issuer and all endpoints")
    for value in cfg.cors_origin_list:
        if value != origin(value, allow_local_http=not cfg.is_production):
            raise TrustConfigurationError("Use canonical browser origins for CORS")
    hosts = host_set(cfg)
    if cfg.is_production and not cfg.cookie_secure:
        raise TrustConfigurationError("Production sessions require secure cookies")
    if cfg.cookie_domain and (hostname(cfg.cookie_domain) not in hosts or cfg.cookie_domain != urlsplit(public).hostname):
        raise TrustConfigurationError("Cookie domain must be the exact issuer host or empty")
    from app.operator_runtime import component
    operator = component("defaults")
    if operator and cfg.regional_registration_enabled:
        for value in (cfg.registration_common_origin, cfg.registration_ru_origin, cfg.registration_int_origin):
            if value != origin(value, allow_local_http=not cfg.is_production):
                raise TrustConfigurationError("Use a canonical origin for every regional interface")
    if cfg.webauthn_rp_id or cfg.webauthn_origins:
        webauthn_trust(cfg, {}, list(operator.extra_webauthn_origins(cfg)) if operator else [])


@lru_cache(maxsize=1)
def _public_suffixes():
    # The pinned package includes the ICANN and private rules. No network lookup.
    from publicsuffixlist import PublicSuffixList
    return PublicSuffixList()


def webauthn_trust(cfg: Settings, policy: dict, related: list[str]) -> tuple[str, list[str]]:
    if not isinstance(policy, dict):
        raise TrustConfigurationError("Invalid saved WebAuthn configuration")
    public = origin(cfg.public_base_url, allow_local_http=not cfg.is_production)
    public_host = hostname(urlsplit(public).hostname or "")
    stored_rp = policy.get("rp_id")
    rp = hostname(cfg.webauthn_rp_id or stored_rp or public_host)
    if cfg.webauthn_rp_id and stored_rp and hostname(stored_rp) != rp:
        raise TrustConfigurationError("Stored WebAuthn RP ID differs from deployment configuration")
    if rp != public_host and (not public_host.endswith("." + rp) or "." not in rp
                              or _public_suffixes().privatesuffix(rp) is None):
        raise TrustConfigurationError("RP ID is outside the canonical issuer")
    configured = [origin(v, allow_local_http=not cfg.is_production) for v in _csv(cfg.webauthn_origins or "")]
    if cfg.webauthn_origins and not configured:
        raise TrustConfigurationError("Empty deployment WebAuthn origin list")
    associations = [origin(v, allow_local_http=not cfg.is_production) for v in related]
    stored = policy.get("allowed_origins", configured or [public])
    if not isinstance(stored, (list, tuple)) or not stored:
        raise TrustConfigurationError("At least one explicit WebAuthn origin is required")
    result = []
    for value in (*stored, *associations):
        # A legacy operator record can contain the HTTP spelling of an independently
        # authorized HTTPS related origin. Drop that entry without adding an origin.
        if (cfg.is_production and isinstance(value, str) and value.startswith("http://")
                and "https://" + value[7:] in associations):
            continue
        allowed = origin(value, allow_local_http=not cfg.is_production)
        h = hostname(urlsplit(allowed).hostname or "")
        if allowed not in (configured or [public]) and allowed not in associations:
            raise TrustConfigurationError("Stored WebAuthn origin is not explicitly permitted by the deployment")
        if h != rp and not h.endswith("." + rp) and allowed not in associations:
            raise TrustConfigurationError("Unrelated WebAuthn origin")
        if allowed not in result:
            result.append(allowed)
    if not result:
        raise TrustConfigurationError("No trusted WebAuthn origin remains")
    return rp, result
