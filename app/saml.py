from __future__ import annotations



import base64
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Any
from urllib.parse import urlparse

from fastapi import HTTPException, Request, status
from lxml import etree
from onelogin.saml2.auth import OneLogin_Saml2_Auth
from onelogin.saml2.constants import OneLogin_Saml2_Constants
from onelogin.saml2.idp_metadata_parser import OneLogin_Saml2_IdPMetadataParser
from onelogin.saml2.response import OneLogin_Saml2_Response
from onelogin.saml2.settings import OneLogin_Saml2_Settings
from onelogin.saml2.utils import OneLogin_Saml2_Utils
from onelogin.saml2.xml_utils import OneLogin_Saml2_XML

from app.config import get_settings
from app.models import IdentityProvider
from app.secrets import resolve_secret
from app.security import utcnow

SAML_POST_BINDING = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
SAML_REDIRECT_BINDING = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
DEFAULT_NAMEID_FORMAT = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
MAX_SAML_RESPONSE_BYTES = 256 * 1024
_CLOCK_DRIFT_LOCK = Lock()


def saml_provider_config(provider: IdentityProvider) -> dict[str, Any]:
    if provider.provider_type != "saml":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Провайдер не является SAML 2.0")
    return dict(provider.config or {})


def saml_sp_entity_id(provider: IdentityProvider, config: dict[str, Any]) -> str:
    settings = get_settings()
    return str(config.get("sp_entity_id") or f"{settings.public_base_url}/api/v1/federation/{provider.id}/saml/metadata")


def saml_sp_acs_url(provider: IdentityProvider, config: dict[str, Any]) -> str:
    settings = get_settings()
    return str(config.get("sp_acs_url") or f"{settings.public_base_url}/api/v1/federation/{provider.id}/saml/acs")


def saml_sp_metadata_url(provider: IdentityProvider, config: dict[str, Any]) -> str:
    settings = get_settings()
    return str(config.get("sp_metadata_url") or f"{settings.public_base_url}/api/v1/federation/{provider.id}/saml/metadata")


def saml_slo_url(provider: IdentityProvider, config: dict[str, Any]) -> str:
    settings = get_settings()
    return str(config.get("sp_slo_url") or f"{settings.public_base_url}/api/v1/federation/{provider.id}/saml/slo")


def parse_saml_metadata(xml: str) -> dict[str, Any]:
    _reject_dangerous_xml(xml.encode("utf-8"))
    try:
        parsed = OneLogin_Saml2_IdPMetadataParser.parse(xml, required_sso_binding=SAML_REDIRECT_BINDING)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Metadata IdP не разобраны: {exc}") from exc
    idp = parsed.get("idp") or {}
    sso = idp.get("singleSignOnService") or {}
    slo = idp.get("singleLogoutService") or {}
    certificates = _certificates_from_idp(idp)
    return {
        "idp_entity_id": idp.get("entityId"),
        "idp_sso_url": sso.get("url"),
        "idp_slo_url": slo.get("url"),
        "idp_x509_certificates": certificates,
        "metadata_valid_until": _metadata_valid_until(xml),
    }


def saml_settings_dict(provider: IdentityProvider, config: dict[str, Any]) -> dict[str, Any]:
    idp_entity_id = str(config.get("idp_entity_id") or "")
    idp_sso_url = str(config.get("idp_sso_url") or "")
    certs = [str(item).strip() for item in config.get("idp_x509_certificates") or [] if str(item).strip()]
    if not idp_entity_id or not idp_sso_url:
        raise HTTPException(status_code=400, detail="У SAML-провайдера не задан IdP entityID или SSO URL")

    sp: dict[str, Any] = {
        "entityId": saml_sp_entity_id(provider, config),
        "assertionConsumerService": {"url": saml_sp_acs_url(provider, config), "binding": SAML_POST_BINDING},
        "singleLogoutService": {"url": saml_slo_url(provider, config), "binding": SAML_REDIRECT_BINDING},
        "NameIDFormat": str(config.get("nameid_format") or DEFAULT_NAMEID_FORMAT),
    }
    sp_cert = str(config.get("sp_x509_certificate") or "").strip()
    if sp_cert:
        sp["x509cert"] = sp_cert
    private_key = resolve_secret(secret_ref=provider.secret_ref, secret_ciphertext=provider.secret_ciphertext, purpose="identity-provider")
    if private_key:
        sp["privateKey"] = private_key

    idp: dict[str, Any] = {
        "entityId": idp_entity_id,
        "singleSignOnService": {"url": idp_sso_url, "binding": SAML_REDIRECT_BINDING},
    }
    idp_slo_url = str(config.get("idp_slo_url") or "").strip()
    if idp_slo_url:
        idp["singleLogoutService"] = {"url": idp_slo_url, "binding": SAML_REDIRECT_BINDING}
    if len(certs) == 1:
        idp["x509cert"] = certs[0]
    elif len(certs) > 1:
        idp["x509certMulti"] = {"signing": certs, "encryption": certs}

    return {
        "strict": True,
        "debug": False,
        "sp": sp,
        "idp": idp,
        "security": {
            "authnRequestsSigned": bool(config.get("sign_authn_requests", False)),
            "wantMessagesSigned": bool(config.get("want_response_signed", True)),
            "wantAssertionsSigned": bool(config.get("want_assertions_signed", True)),
            "wantAssertionsEncrypted": bool(config.get("want_assertions_encrypted", False)),
            "wantNameId": True,
            "wantAttributeStatement": bool(config.get("want_attribute_statement", False)),
            "requestedAuthnContext": config.get("requested_authn_context", True),
            "signatureAlgorithm": str(
                config.get("signature_algorithm")
                or "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
            ),
            "digestAlgorithm": str(config.get("digest_algorithm") or "http://www.w3.org/2001/04/xmlenc#sha256"),
            "rejectDeprecatedAlgorithm": True,
        },
    }


class _SpResponse(OneLogin_Saml2_Response):
    """Apply the SP-initiated Web SSO profile to the toolkit's verified, decrypted assertion."""

    def __init__(self, settings: OneLogin_Saml2_Settings, response: str) -> None:
        super().__init__(settings, response)
        sp = settings.get_sp_data()
        self.sp_entity = sp["entityId"]
        self.acs = sp["assertionConsumerService"]["url"]
        self.idp_entity = settings.get_idp_data()["entityId"]

    def is_valid(self, request_data: dict[str, Any], request_id: str | None = None, raise_exceptions: bool = False) -> bool:
        if not super().is_valid(request_data, request_id, raise_exceptions):
            return False
        valid = self._matches_request(request_data, request_id)
        if not valid and raise_exceptions:
            raise ValueError("SAML response does not match the current SP request")
        return valid

    def _matches_request(self, request_data: dict[str, Any], request_id: str | None) -> bool:
        document = self.get_xml_document()
        if (not request_id or self.get_in_response_to() != request_id
                or document.get("Destination") != self.acs
                or OneLogin_Saml2_Utils.get_self_url_no_query(request_data) != self.acs):
            return False
        ns = OneLogin_Saml2_Constants.NSMAP
        assertions = document.findall("saml:Assertion", ns)
        if len(assertions) != 1 or assertions[0].get("ID") != self.get_assertion_id():
            return False
        assertion = assertions[0]
        issuer = assertion.find("saml:Issuer", ns)
        if issuer is None or OneLogin_Saml2_XML.element_text(issuer) != self.idp_entity:
            return False
        # SAML Core §2.5.1.4: each restriction must admit this SP independently.
        restrictions = assertion.findall("saml:Conditions/saml:AudienceRestriction", ns)
        if not restrictions or not all(
            any(OneLogin_Saml2_XML.element_text(audience) == self.sp_entity
                for audience in restriction.findall("saml:Audience", ns))
            for restriction in restrictions
        ):
            return False
        # Web Browser SSO §4.1.4.2–3: keep the recipient, request and expiry on the same bearer.
        bearers = [node for node in assertion.findall("saml:Subject/saml:SubjectConfirmation", ns)
                   if node.get("Method") == OneLogin_Saml2_Constants.CM_BEARER]
        for bearer in bearers:
            data = bearer.find("saml:SubjectConfirmationData", ns)
            if (data is None or data.get("InResponseTo") != request_id or data.get("Recipient") != self.acs
                    or "NotBefore" in data.attrib or not data.get("NotOnOrAfter")
                    or OneLogin_Saml2_Utils.parse_SAML_to_time(data.get("NotOnOrAfter")) <= OneLogin_Saml2_Utils.now()):
                return False
        return bool(bearers)


def saml_auth(request: Request, provider: IdentityProvider, config: dict[str, Any], form: dict[str, str] | None = None) -> OneLogin_Saml2_Auth:
    auth = OneLogin_Saml2_Auth(_request_data(request, form), old_settings=saml_settings_dict(provider, config))
    auth.response_class = _SpResponse
    return auth


def saml_metadata_xml(provider: IdentityProvider, config: dict[str, Any]) -> str:
    settings = OneLogin_Saml2_Settings(saml_settings_dict(provider, config), sp_validation_only=True)
    metadata = settings.get_sp_metadata()
    errors = settings.validate_metadata(metadata)
    if errors:
        raise HTTPException(status_code=400, detail={"metadata_errors": errors})
    return metadata


def validate_saml_response_payload(value: str, *, max_encoded_bytes: int = MAX_SAML_RESPONSE_BYTES) -> bytes:
    encoded_size = len(value.encode("utf-8"))
    if encoded_size > max_encoded_bytes:
        raise HTTPException(status_code=413, detail="SAMLResponse слишком большой")
    try:
        xml = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="SAMLResponse должен быть корректным Base64") from exc
    _reject_dangerous_xml(xml)
    return xml


def process_saml_response(auth: OneLogin_Saml2_Auth, *, request_id: str, allowed_clock_skew_seconds: int) -> None:
    if not isinstance(request_id, str) or not request_id.strip():
        raise ValueError("Missing AuthnRequest ID")
    # The toolkit exposes a process-wide clock tolerance. Isolate concurrent provider policies.
    with _CLOCK_DRIFT_LOCK:
        previous = OneLogin_Saml2_Constants.ALLOWED_CLOCK_DRIFT
        OneLogin_Saml2_Constants.ALLOWED_CLOCK_DRIFT = max(0, int(allowed_clock_skew_seconds))
        try:
            auth.process_response(request_id=request_id)
        finally:
            OneLogin_Saml2_Constants.ALLOWED_CLOCK_DRIFT = previous


def saml_claims(auth: OneLogin_Saml2_Auth, config: dict[str, Any]) -> dict[str, Any]:
    attributes = {key: _single_or_list(value) for key, value in auth.get_attributes().items()}
    mapping = dict(config.get("attribute_mapping") or config.get("claim_mapping") or {})
    nameid = auth.get_nameid()
    subject_key = str(mapping.get("external_id") or mapping.get("subject") or "").strip()
    subject = attributes.get(subject_key) if subject_key else None
    if isinstance(subject, list):
        subject = subject[0] if subject else None
    claims: dict[str, Any] = {
        **attributes,
        "sub": str(subject or nameid or ""),
        "nameid": nameid,
        "nameid_format": auth.get_nameid_format(),
        "session_index": auth.get_session_index(),
        "saml_response_id": auth.get_last_message_id(),
        "saml_assertion_id": auth.get_last_assertion_id(),
    }
    for target, source in mapping.items():
        if source in attributes:
            claims[target] = attributes[source]
    if config.get("trust_email") and claims.get("email"):
        claims.setdefault("email_verified", True)
    return claims


def saml_replay_expires_at(auth: OneLogin_Saml2_Auth, config: dict[str, Any]) -> datetime:
    raw = auth.get_last_assertion_not_on_or_after() or auth.get_session_expiration()
    if raw:
        try:
            value = datetime.fromtimestamp(int(raw), timezone.utc).replace(tzinfo=None)
            return value if value > utcnow() else utcnow() + timedelta(minutes=5)
        except (TypeError, ValueError):
            pass
    ttl = int(config.get("assertion_replay_ttl_seconds") or 600)
    return utcnow() + timedelta(seconds=max(60, ttl))


def saml_check_cert_expiration(config: dict[str, Any]) -> dict[str, Any]:
    warnings: list[str] = []
    valid_until = config.get("metadata_valid_until")
    if valid_until:
        expires_at = _parse_iso_datetime(str(valid_until))
        if expires_at:
            days_left = (expires_at - utcnow()).days
            if days_left < 0:
                raise HTTPException(status_code=400, detail="Metadata IdP просрочены")
            if days_left <= 30:
                warnings.append(f"Metadata IdP истекают через {days_left} дн.")
    certificates = [str(item) for item in config.get("idp_x509_certificates") or [] if str(item).strip()]
    if not certificates:
        raise HTTPException(status_code=400, detail="У SAML-провайдера нет сертификата IdP")
    return {"certificates": len(certificates), "warnings": warnings}


def _request_data(request: Request, form: dict[str, str] | None) -> dict[str, Any]:
    public = urlparse(get_settings().public_base_url)
    return {
        "https": "on" if public.scheme == "https" else "off",
        "http_host": public.netloc,
        "script_name": request.url.path,
        "get_data": dict(request.query_params),
        "post_data": form or {},
    }


def _reject_dangerous_xml(xml: bytes) -> None:
    upper = xml[:2048].upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        raise HTTPException(status_code=400, detail="SAML XML с DTD/ENTITY запрещён")
    try:
        etree.fromstring(
            xml,
            parser=etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False),
        )
    except etree.XMLSyntaxError as exc:
        raise HTTPException(status_code=400, detail="SAML XML некорректен") from exc


def _certificates_from_idp(idp: dict[str, Any]) -> list[str]:
    certs: list[str] = []
    if idp.get("x509cert"):
        certs.append(str(idp["x509cert"]))
    multi = idp.get("x509certMulti") or {}
    for key in ("signing", "encryption"):
        for cert in multi.get(key) or []:
            certs.append(str(cert))
    return list(dict.fromkeys(certs))


def _metadata_valid_until(xml: str) -> str | None:
    root = etree.fromstring(
        xml.encode("utf-8"),
        parser=etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False),
    )
    valid_until = root.get("validUntil")
    return str(valid_until) if valid_until else None


def _single_or_list(value: list[Any]) -> Any:
    if len(value) == 1:
        return value[0]
    return value


def _parse_iso_datetime(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is not None:
            return parsed.astimezone(timezone.utc).replace(tzinfo=None)
        return parsed
    except ValueError:
        return None


def redirect_url_with_relay_state(auth: OneLogin_Saml2_Auth, state: str) -> str:
    return auth.login(return_to=state)



def saml_errors(auth: OneLogin_Saml2_Auth) -> dict[str, Any]:
    # The library's free-form reason may contain part of an untrusted assertion.
    errors = [code for code in auth.get_errors() if code in ("invalid_response", "invalid_binding")]
    return {"errors": errors, "reason": "invalid_response"}


__all__ = [
    "OneLogin_Saml2_Utils",
    "parse_saml_metadata",
    "process_saml_response",
    "redirect_url_with_relay_state",
    "saml_auth",
    "saml_check_cert_expiration",
    "saml_claims",
    "saml_errors",
    "saml_metadata_xml",
    "saml_provider_config",
    "saml_replay_expires_at",
    "saml_settings_dict",
    "saml_sp_acs_url",
    "saml_sp_entity_id",
    "saml_sp_metadata_url",
    "validate_saml_response_payload",
]
