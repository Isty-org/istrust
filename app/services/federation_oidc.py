"""Сервисный контур OIDC/OAuth2 для внешней федерации.

Модуль не знает о маршрутах FastAPI: он занимается только сетевым обменом,
проверкой ID token и сбором claims. HTTP-слой передаёт функции-зависимости для
обмена кода и загрузки ключа, поэтому orchestration маршрута остаётся тестируемой
и совместимой с существующими адаптерами.
"""

from __future__ import annotations




import base64
from collections.abc import Callable
from dataclasses import dataclass
from threading import Lock
from time import monotonic
from typing import Any
from urllib.parse import urlencode

import jwt
from fastapi import HTTPException, status

from app.external_http import ExternalHttpPolicy, https_origin, json_request, validate_external_url
from app.models import IdentityProvider, OneTimeToken
from app.secrets import resolve_secret
from app.services.federation_common import JsonMapping, list_value, uses_oidc

RequestJson = Callable[..., JsonMapping]
SigningKeyLoader = Callable[[str, JsonMapping], Any]
CodeExchange = Callable[[IdentityProvider, JsonMapping, OneTimeToken, str], JsonMapping]
UserinfoLoader = Callable[[str, JsonMapping], JsonMapping]
IdTokenVerifier = Callable[[str, JsonMapping, str | None], JsonMapping]

@dataclass(frozen=True)
class _JwksCacheKey:
    issuer: str
    client_id: str
    uri: str
    algorithms: tuple[str, ...]
    transport: ExternalHttpPolicy
    ttl: int


_jwks_cache: dict[_JwksCacheKey, tuple[float, JsonMapping]] = {}
_jwks_lock = Lock()
_MAX_CACHED_KEYSETS = 256


def endpoint_hosts(config: JsonMapping, discovered: JsonMapping | None = None) -> set[str]:
    """Возвращает явно разрешённые узлы внешнего поставщика.

    Параметр ``discovered`` оставлен в контракте для совместимости с прежним
    роутером: автоматически доверять узлам из discovery нельзя.
    """

    del discovered
    explicit = config.get("allowed_endpoint_hosts")
    if isinstance(explicit, list):
        return {str(item).lower().rstrip(".") for item in explicit if str(item).strip()}
    return set()


def http_policy(metadata: JsonMapping, discovered: JsonMapping | None = None, *, endpoint: str | None = None) -> ExternalHttpPolicy:
    hosts = frozenset(endpoint_hosts(metadata, discovered))
    # Only locally configured anchors and an already approved initial endpoint
    # can authorize an origin. Origins pin the HTTPS port and retain DNS checks.
    anchors = [url for url in (metadata.get("issuer"), metadata.get("discovery_url"), endpoint)
               if isinstance(url, str) and url.lower().startswith("https://")]
    return ExternalHttpPolicy(
        timeout_seconds=max(1, int(metadata.get("http_timeout_seconds") or 10)),
        max_response_bytes=max(4096, int(metadata.get("max_response_bytes") or 1024 * 1024)),
        max_redirects=max(0, int(metadata.get("max_redirects", 2))),
        allowed_hosts=hosts,
        allowed_origins=frozenset(https_origin(url) for url in anchors) if not hosts else frozenset(),
    )


def request_json(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    form: dict[str, str] | None = None,
    metadata: JsonMapping | None = None,
) -> JsonMapping:
    body = None
    request_headers = dict(headers or {})
    if form is not None:
        body = urlencode(form).encode("utf-8")
        request_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    current_metadata = metadata or {}
    return json_request(
        str(url),
        method=method,
        headers=request_headers,
        body=body,
        policy=http_policy(current_metadata, endpoint=url),
    )


def discovery(config: JsonMapping, *, request_json_fn: RequestJson = request_json) -> JsonMapping:
    discovery_url = config.get("discovery_url")
    if discovery_url:
        discovered = request_json_fn(str(discovery_url), metadata=config)
        expected_issuer = config.get("issuer")
        if expected_issuer and discovered.get("issuer") != expected_issuer:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Issuer metadata не совпадает с ожидаемым issuer",
            )
        return discovered
    issuer = str(config.get("issuer") or "").rstrip("/")
    if config.get("use_discovery") and issuer:
        discovered = request_json_fn(f"{issuer}/.well-known/openid-configuration", metadata=config)
        if discovered.get("issuer") != config.get("issuer"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Issuer metadata не совпадает с ожидаемым issuer",
            )
        return discovered
    return {}


def provider_metadata(
    provider: IdentityProvider,
    *,
    request_json_fn: RequestJson = request_json,
) -> JsonMapping:
    config = dict(provider.config or {})
    oidc = uses_oidc(provider.provider_type, config)
    if oidc and (config.get("discovery_url") or config.get("use_discovery")) and not config.get("issuer"):
        raise HTTPException(400, "Для discovery нужен ожидаемый issuer")
    discovered = discovery(config, request_json_fn=request_json_fn)
    # Discovery can describe endpoints. It cannot authorize a new local trust policy.
    allowed = {"authorization_endpoint", "token_endpoint", "jwks_uri"}
    if oidc:
        allowed.add("userinfo_endpoint")
    metadata = {**{k: v for k, v in discovered.items() if k in allowed}, **config}
    metadata["provider_type"] = provider.provider_type
    for key in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"):
        if metadata.get(key):
            url = str(metadata[key])
            # A discovered endpoint must already be in the operator's trust boundary.
            validate_external_url(url, http_policy(metadata, endpoint=url if key in config else None))
    return metadata


def client_secret(provider: IdentityProvider) -> str | None:
    return resolve_secret(secret_ref=provider.secret_ref, secret_ciphertext=provider.secret_ciphertext, purpose="identity-provider")


_JWK_TYPES = {
    "RS256": "RSA", "RS384": "RSA", "RS512": "RSA",
    "PS256": "RSA", "PS384": "RSA", "PS512": "RSA",
    "ES256": "EC", "ES384": "EC", "ES512": "EC", "EdDSA": "OKP",
}
_JWK_CURVES = {"ES256": ("P-256",), "ES384": ("P-384",), "ES512": ("P-521",), "EdDSA": ("Ed25519", "Ed448")}


def allowed_algorithms(metadata: JsonMapping) -> list[str]:
    configured = list_value(metadata.get("allowed_jws_algorithms"), default=["RS256"])
    return [algorithm for algorithm in configured if algorithm in _JWK_TYPES]


def _jwks_cache_key(metadata: JsonMapping) -> _JwksCacheKey:
    uri = metadata.get("jwks_uri")
    if not isinstance(uri, str) or not uri:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Провайдер не настроен для проверки id_token",
        )
    return _JwksCacheKey(
        str(metadata.get("issuer") or ""), str(metadata.get("client_id") or ""), uri,
        tuple(sorted(set(allowed_algorithms(metadata)))), http_policy(metadata, endpoint=uri),
        max(60, int(metadata.get("jwks_cache_ttl_seconds") or 3600)),
    )


def jwks(metadata: JsonMapping, *, request_json_fn: RequestJson = request_json) -> JsonMapping:
    key = _jwks_cache_key(metadata)
    with _jwks_lock:
        cached = _jwks_cache.get(key)
        if cached and cached[0] > monotonic():
            return cached[1]
    value = request_json_fn(key.uri, metadata=metadata)
    if not isinstance(value.get("keys"), list):
        raise HTTPException(502, "Некорректный набор ключей провайдера")
    with _jwks_lock:
        now = monotonic()
        current = _jwks_cache.get(key)
        if current is not None and current is not cached and current[0] > now:
            return current[1]
        for old in [old for old, entry in _jwks_cache.items() if entry[0] <= now]:
            del _jwks_cache[old]
        if key not in _jwks_cache and len(_jwks_cache) >= _MAX_CACHED_KEYSETS:
            del _jwks_cache[next(iter(_jwks_cache))]
        _jwks_cache[key] = (now + key.ttl, value)
    return value


def _verification_jwk(keyset: JsonMapping, algorithm: str, kid: str | None) -> jwt.PyJWK | None:
    keys = keyset.get("keys")
    if not isinstance(keys, list):
        raise HTTPException(400, "Некорректный набор ключей провайдера")
    candidates = [
        key for key in keys if isinstance(key, dict) and "d" not in key
        and (kid is None or key.get("kid") == kid)
        and key.get("kty") == _JWK_TYPES[algorithm]
        and (algorithm not in _JWK_CURVES or key.get("crv") in _JWK_CURVES[algorithm])
        and key.get("alg", algorithm) == algorithm and key.get("use", "sig") == "sig"
        and ("key_ops" not in key or (isinstance(key["key_ops"], list) and "verify" in key["key_ops"]))
    ]
    if len(candidates) > 1:
        raise HTTPException(400, "Ключ подписи id_token неоднозначен")
    return jwt.PyJWK.from_dict(candidates[0], algorithm=algorithm) if candidates else None


def signing_key_from_jwks(
    id_token: str,
    metadata: JsonMapping,
    *,
    jwks_loader: Callable[[JsonMapping], JsonMapping] = jwks,
) -> Any:
    header = jwt.get_unverified_header(id_token)
    if {"crit", "jku", "jwk", "x5u"}.intersection(header):
        raise HTTPException(400, "Неподдерживаемый заголовок id_token")
    algorithm = header.get("alg")
    if not isinstance(algorithm, str) or algorithm not in allowed_algorithms(metadata):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Алгоритм подписи id_token не разрешён",
        )
    kid = header.get("kid")
    if "kid" in header and (not isinstance(kid, str) or not kid):
        raise HTTPException(400, "Некорректный идентификатор ключа провайдера")
    cache_key = _jwks_cache_key(metadata)
    with _jwks_lock:
        cached = _jwks_cache.get(cache_key)
    keyset = jwks_loader(metadata)
    key = _verification_jwk(keyset, algorithm, kid)
    if key is None and kid and cached is not None and keyset is cached[1]:
        # A newly rotated key might be missing from a previously cached set.
        with _jwks_lock:
            if _jwks_cache.get(cache_key) is cached:
                del _jwks_cache[cache_key]
        key = _verification_jwk(jwks_loader(metadata), algorithm, kid)
    if key is not None:
        return key
    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Ключ подписи id_token не найден в JWKS",
    )


def valid_oidc_subject(value: object) -> bool:
    return (isinstance(value, str) and 0 < len(value) <= 255 and value.isascii()
            and value.isprintable() and bool(value.strip()))


def _clock_skew(metadata: JsonMapping) -> int:
    try:
        seconds = int(str(metadata.get("clock_skew_seconds", 60)))
        if 0 <= seconds <= 300:
            return seconds
    except (TypeError, ValueError, OverflowError):
        pass
    raise HTTPException(400, "Недопустимое отклонение часов провайдера")


def _validate_id_claims(claims: JsonMapping, client_id: str, nonce: str | None) -> None:
    if not valid_oidc_subject(claims.get("sub")):
        raise HTTPException(400, "Недействительный sub в id_token")
    if not isinstance(nonce, str) or not nonce or claims.get("nonce") != nonce:
        raise HTTPException(400, "Провайдер вернул неверный nonce")
    audiences = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
    if any(not isinstance(aud, str) or not aud for aud in audiences) or len(set(audiences)) != len(audiences):
        raise HTTPException(400, "Недействительная аудитория id_token")
    if ("azp" in claims or len(audiences) > 1) and claims.get("azp") != client_id:
        raise HTTPException(400, "azp в id_token не совпадает с client_id")
    if (any(type(claims[k]) not in (int, float) for k in ("iat", "nbf", "exp") if k in claims)
            or claims["iat"] >= claims["exp"] or ("nbf" in claims and claims["nbf"] >= claims["exp"])):
        raise HTTPException(400, "Недействительное время id_token")


def verify_id_token(
    id_token: str,
    metadata: JsonMapping,
    nonce: str | None,
    *,
    signing_key_loader: SigningKeyLoader = signing_key_from_jwks,
) -> JsonMapping:
    client_id = metadata.get("client_id")
    issuer = metadata.get("issuer")
    if not isinstance(client_id, str) or not client_id or not isinstance(issuer, str) or not issuer:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Провайдер не настроен для проверки id_token",
        )
    signing_key = signing_key_loader(id_token, metadata)
    verified = jwt.decode_complete(
        id_token,
        signing_key,
        algorithms=allowed_algorithms(metadata),
        audience=client_id,
        issuer=issuer,
        options={
            "require": ["iss", "sub", "aud", "exp", "iat"],
            "enforce_minimum_key_length": True,
            "verify_aud": True,
            "verify_exp": True,
            "verify_iat": True,
            "verify_nbf": True,
        },
        leeway=_clock_skew(metadata),
    )
    token_type = verified["header"].get("typ", "JWT")
    if not isinstance(token_type, str) or token_type.lower() not in {"jwt", "application/jwt"}:
        raise HTTPException(400, "Несовместимый тип id_token")
    claims = verified["payload"]
    _validate_id_claims(claims, client_id, nonce)
    return dict(claims)


def fetch_userinfo(
    access_token: str,
    metadata: JsonMapping,
    *,
    request_json_fn: RequestJson = request_json,
) -> JsonMapping:
    userinfo_endpoint = metadata.get("userinfo_endpoint")
    if not userinfo_endpoint:
        return {}
    scheme = str(metadata.get("userinfo_auth_scheme") or "Bearer")
    return request_json_fn(
        str(userinfo_endpoint),
        headers={"Authorization": f"{scheme} {access_token}"},
        metadata=metadata,
    )


def exchange_code(
    provider: IdentityProvider,
    metadata: JsonMapping,
    challenge: OneTimeToken,
    code: str,
    *,
    client_secret_fn: Callable[[IdentityProvider], str | None] = client_secret,
    request_json_fn: RequestJson = request_json,
) -> JsonMapping:
    token_endpoint = metadata.get("token_endpoint")
    client_id = str(metadata.get("client_id") or "")
    if not token_endpoint or not client_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="У провайдера не задан token_endpoint или client_id",
        )
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": str(challenge.extra["redirect_uri"]),
        "client_id": client_id,
    }
    code_verifier = str(challenge.extra.get("code_verifier") or "")
    if code_verifier:
        form["code_verifier"] = code_verifier

    headers: dict[str, str] = {}
    secret = client_secret_fn(provider)
    auth_method = str(metadata.get("token_auth_method") or "client_secret_post")
    if secret and auth_method == "client_secret_basic":
        raw = f"{client_id}:{secret}".encode("utf-8")
        headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
    elif secret:
        form["client_secret"] = secret
    return request_json_fn(str(token_endpoint), method="POST", headers=headers, form=form, metadata=metadata)


def claims_from_provider(
    *,
    provider: IdentityProvider,
    metadata: JsonMapping,
    challenge: OneTimeToken,
    code: str,
    exchange_code_fn: CodeExchange = exchange_code,
    verify_id_token_fn: IdTokenVerifier = verify_id_token,
    fetch_userinfo_fn: UserinfoLoader = fetch_userinfo,
) -> JsonMapping:
    token_response = exchange_code_fn(provider, metadata, challenge, code)
    access_token = token_response.get("access_token")
    if not uses_oidc(provider.provider_type, metadata):
        if not metadata.get("userinfo_endpoint") or not isinstance(access_token, str) or not access_token:
            raise HTTPException(400, "Провайдер не подтвердил внешний профиль")
        return fetch_userinfo_fn(access_token, metadata)
    id_token, nonce = token_response.get("id_token"), challenge.extra.get("nonce")
    if not isinstance(id_token, str) or not id_token or not isinstance(nonce, str) or not nonce:
        raise HTTPException(400, "Провайдер не подтвердил OIDC-вход")
    try:
        claims = verify_id_token_fn(id_token, metadata, nonce)
    except (jwt.PyJWTError, ValueError, TypeError, KeyError, OverflowError):
        raise HTTPException(400, "Ответ OIDC-провайдера не принят") from None
    if metadata.get("fetch_userinfo") is not True:
        return claims
    if not isinstance(access_token, str) or not access_token:
        raise HTTPException(400, "Провайдер не подтвердил внешний профиль")
    return _merge_userinfo(claims, fetch_userinfo_fn(access_token, metadata), metadata)


def _merge_userinfo(claims: JsonMapping, profile: JsonMapping, metadata: JsonMapping) -> JsonMapping:
    if not valid_oidc_subject(profile.get("sub")) or profile["sub"] != claims.get("sub"):
        raise HTTPException(400, "userinfo.sub не совпадает с id_token.sub")
    reserved = {"iss", "sub", "aud", "azp", "nonce", "exp", "nbf", "iat", "auth_time", "acr", "amr",
                "assurance_level", "account_assurance_level", "urn:esia:assurance_level",
                "jti", "at_hash", "c_hash", "s_hash", "sid", "cnf", "scope"}
    mapping = metadata.get("claim_mapping") or {}
    pairs = {("email", "email_verified"), ("phone_number", "phone_number_verified")}
    for field, verified, default in (("email", "email_verified", "email"), ("phone", "phone_verified", "phone_number")):
        pairs.add((mapping.get(field, default), mapping.get(verified, default + "_verified")))
    result = dict(claims)
    for address, flag in pairs:
        reserved.update((address, flag))
        if address not in profile:
            continue
        if address in claims and claims[address] != profile[address]:
            raise HTTPException(400, "Контактные данные провайдера не совпадают")
        result[address] = profile[address]
        if flag in profile:
            result[flag] = profile[flag] is True
        elif address not in claims:
            result.pop(flag, None)
    result.update({k: v for k, v in profile.items() if k not in reserved})
    return result


__all__ = [
    "allowed_algorithms",
    "claims_from_provider",
    "client_secret",
    "discovery",
    "endpoint_hosts",
    "exchange_code",
    "fetch_userinfo",
    "http_policy",
    "jwks",
    "list_value",
    "provider_metadata",
    "request_json",
    "signing_key_from_jwks",
    "verify_id_token",
]
