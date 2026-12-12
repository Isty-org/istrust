from __future__ import annotations




import ipaddress
import json
import socket
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import HTTPRedirectHandler, Request as UrlRequest, build_opener

from fastapi import HTTPException, status


JSON_CONTENT_TYPES = {
    "application/json",
    "application/jwk-set+json",
    "application/oauth-authz-req+jwt",
}


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_opener = build_opener(_NoRedirectHandler)


@dataclass(frozen=True)
class ExternalHttpPolicy:
    timeout_seconds: int = 10
    max_response_bytes: int = 1024 * 1024
    max_redirects: int = 2
    allowed_hosts: frozenset[str] = frozenset()
    allowed_origins: frozenset[tuple[str, int]] = frozenset()


def https_origin(url: str) -> tuple[str, int]:
    try:
        parsed = urlparse(url)
        hostname, port = parsed.hostname, parsed.port
    except ValueError as exc:
        raise HTTPException(400, "Внешний endpoint задан некорректно") from exc
    if parsed.scheme != "https":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Внешний endpoint должен использовать HTTPS")
    if not hostname or parsed.username is not None or parsed.password is not None or port == 0:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Внешний endpoint задан некорректно")
    return hostname.lower().rstrip("."), 443 if port is None else port


def _is_private_host(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        candidates = [hostname]
    except ValueError:
        try:
            candidates = [str(info[4][0]) for info in socket.getaddrinfo(hostname, None)]
        except socket.gaierror as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Не удалось проверить адрес провайдера") from exc
    for value in candidates:
        ip = ipaddress.ip_address(value)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return True
    return False


def validate_external_url(url: str, policy: ExternalHttpPolicy) -> str:
    origin = https_origin(url)
    hostname = origin[0]
    if policy.allowed_hosts and hostname not in policy.allowed_hosts:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Host внешнего endpoint не входит в allowlist")
    if not policy.allowed_hosts and policy.allowed_origins and origin not in policy.allowed_origins:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Host внешнего endpoint не входит в allowlist")
    if hostname not in policy.allowed_hosts and _is_private_host(hostname):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Внешний endpoint указывает на private/link-local адрес")
    return url


def json_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    policy: ExternalHttpPolicy | None = None,
) -> dict[str, Any]:
    current_policy = policy or ExternalHttpPolicy()
    current_url = validate_external_url(url, current_policy)
    request_headers = {"Accept": "application/json", **(headers or {})}
    # Only public reads can follow redirects. POST bodies and caller-supplied
    # authorization (including custom headers) stay at the configured endpoint.
    public_read = (method.upper() == "GET" and body is None and
                   all(key.lower() in {"accept", "accept-language", "user-agent"} for key in request_headers))
    for hop in range(current_policy.max_redirects + 1):
        req = UrlRequest(current_url, data=body, headers=request_headers, method=method)
        try:
            with _opener.open(req, timeout=current_policy.timeout_seconds) as response:  # noqa: S310
                content_type = response.headers.get_content_type()
                if content_type not in JSON_CONTENT_TYPES and not content_type.endswith("+json"):
                    raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Провайдер вернул не JSON")
                raw = response.read(current_policy.max_response_bytes + 1)
                if len(raw) > current_policy.max_response_bytes:
                    raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="JSON-ответ провайдера слишком большой")
                charset = response.headers.get_content_charset() or "utf-8"
                parsed = json.loads(raw.decode(charset))
                if not isinstance(parsed, dict):
                    raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Провайдер вернул JSON не-объект")
                return parsed
        except HTTPError as exc:
            with exc:
                if exc.code not in {301, 302, 303, 307, 308}:
                    raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Ошибка HTTP от внешнего провайдера") from exc
                if not public_read or hop >= current_policy.max_redirects:
                    raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY,
                                        detail="Перенаправление внешнего запроса запрещено") from None
                location = exc.headers.get("Location")
                if not location:
                    raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Провайдер вернул redirect без Location") from exc
            current_url = validate_external_url(urljoin(current_url, location), current_policy)
        except (URLError, TimeoutError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Не удалось получить JSON от провайдера") from exc
    raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Слишком много redirect от внешнего провайдера")
