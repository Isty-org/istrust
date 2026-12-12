




"""Transactional mail transport. Message content never enters delivery history."""
from __future__ import annotations

import ipaddress
import logging
import smtplib
import socket
import ssl
import uuid
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.headerregistry import Address
from email.utils import parseaddr
from unicodedata import category

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import MailChannel, MailDeliveryEvent, MailTransportCheck, MailTransportRevision
from app.operator_runtime import component
from app.secrets import resolve_secret
from app.security import hash_token
from app.services import smtp_observation
from app.services.ciphertexts import CipherKeyUnavailable
from app.services.mail_dispatch import MailDispatchDeferred, SMTP_DEADLINE_SECONDS

logger = logging.getLogger("istrust.mailer")


@dataclass(frozen=True)
class MailDeliveryResult:
    status: str
    category: str | None
    correlation_id: str
    transport_revision_id: str | None


@dataclass(frozen=True)
class SmtpConfig:
    host: str
    port: int
    tls_mode: str
    username: str | None
    password: str | None = field(repr=False)
    from_address: str
    reply_to: str | None = None
    revision_id: str | None = None


@dataclass(frozen=True)
class MailSender:
    """Trusted sender override for an application mail profile."""

    address: str
    name: str | None = None
    reply_to: str | None = None


class MailTransportFailure(RuntimeError):
    """Safe SMTP outcome classification for retry and uncertainty handling."""

    def __init__(self, category: str, *, retryable: bool, uncertain: bool, channel_failure: bool = False) -> None:
        super().__init__(category)
        self.category = category
        self.retryable = retryable
        self.uncertain = uncertain
        self.channel_failure = channel_failure


def _mask_destination(value: str) -> str:
    if "@" in value:
        name, domain = value.split("@", 1)
        return f"{name[:2]}***@{domain}"
    return "***"


def normalize_mail_display_name(
    value: str | None, *, error_code: str = "invalid_sender_name"
) -> str | None:
    """Normalize a trusted From display name and reject Unicode controls."""
    normalized = (value or "").strip() or None
    if normalized and (
        len(normalized) > 160
        or any(
            category(character).startswith("C") or category(character) in {"Zl", "Zp"}
            for character in normalized
        )
    ):
        raise ValueError(error_code)
    return normalized


def valid_mail_address(value: str) -> bool:
    name, address = parseaddr(value)
    return (
        not name
        and address == value
        and "@" in address
        and not any(c in value for c in "\r\n\x00")
        and len(value) <= 320
    )


def _relay_allowed(address, networks) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.is_unspecified or address.is_multicast or address.is_reserved or address.is_loopback or address.is_link_local:
        return False
    return address.is_global or any(address in network for network in networks)


def _relay_networks():
    return [ipaddress.ip_network(item.strip()) for item in get_settings().smtp_private_relay_allowlist.split(",")
            if item.strip()]


_LOCAL_RELAY_NETWORKS = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))


def _development_relay(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_loopback or any(ip in network for network in _LOCAL_RELAY_NETWORKS)


def _address_for_connection(host: str) -> str:
    settings = get_settings()
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    networks = _relay_networks() if settings.is_production else []
    for info in sorted(infos, key=lambda item: item[0] != socket.AF_INET):
        address = ipaddress.ip_address(info[4][0])
        if not settings.is_production or _relay_allowed(address, networks):
            return str(address)
    raise ValueError("smtp_address_blocked")


class _TrackDataStart:
    plaintext = False

    def __init__(self, *args, **kwargs) -> None:
        self._data_started = False
        self._data_accepted = False
        self._deadline: float | None = None
        self._deadline_timer: threading.Timer | None = None
        super().__init__(*args, **kwargs)

    def data(self, msg):
        # SMTP acceptance becomes uncertain only after the server has been
        # asked to enter DATA. Explicit SMTP replies remain definitive.
        self._data_started = True
        reply = super().data(msg)
        self._data_accepted = 200 <= reply[0] < 300
        return reply

    def _start_deadline(self) -> None:
        self._deadline = time.monotonic() + SMTP_DEADLINE_SECONDS

        def abort() -> None:
            smtp_socket = getattr(self, "sock", None)
            if smtp_socket is not None:
                try:
                    smtp_socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                smtp_socket.close()

        self._deadline_timer = threading.Timer(SMTP_DEADLINE_SECONDS, abort)
        self._deadline_timer.daemon = True
        self._deadline_timer.start()

    def _remaining(self) -> float:
        remaining = (self._deadline or time.monotonic()) - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("smtp_deadline")
        return remaining

    def getreply(self):
        if self._deadline is not None and getattr(self, "sock", None) is not None:
            self.sock.settimeout(self._remaining())
        return super().getreply()

    def send(self, data):
        if self._deadline is not None and getattr(self, "sock", None) is not None:
            self.sock.settimeout(self._remaining())
        return super().send(data)


def _open_pinned_socket(
    connection: _TrackDataStart, host: str, port: int, timeout: float,
    before_connect: Callable[[], None] | None,
) -> socket.socket:
    try:
        address = _address_for_connection(host)
        if connection.plaintext and not _development_relay(address):
            raise ValueError("smtp_address_blocked")
    except ValueError as exc:
        raise MailTransportFailure("configuration", retryable=False, uncertain=False, channel_failure=True) from exc
    if before_connect is not None:
        before_connect()
    connection._start_deadline()
    return socket.create_connection((address, port), min(timeout, connection._remaining()))


class _PinnedSMTP(_TrackDataStart, smtplib.SMTP):
    before_connect: Callable[[], None] | None = None
    _host: str

    def _get_socket(self, host: str, port: int, timeout: float) -> socket.socket:
        return _open_pinned_socket(self, host, port, timeout, self.before_connect)


class _PinnedSMTPSSL(_TrackDataStart, smtplib.SMTP_SSL):
    before_connect: Callable[[], None] | None = None
    _host: str

    def _get_socket(self, host: str, port: int, timeout: float) -> socket.socket:
        raw = _open_pinned_socket(self, host, port, timeout, self.before_connect)
        try:
            raw.settimeout(self._remaining())
            return self.context.wrap_socket(raw, server_hostname=host)
        except Exception:
            raw.close()
            raise


def validate_smtp_config(config: SmtpConfig) -> None:
    settings = get_settings()
    if not config.host or any(c in config.host for c in "\r\n\x00/@") or len(config.host) > 255:
        raise ValueError("invalid_host")
    if not 1 <= config.port <= 65535:
        raise ValueError("invalid_port")
    if config.tls_mode not in {"starttls", "implicit_tls", "none"} or (
        settings.is_production and config.tls_mode == "none"
    ):
        raise ValueError("invalid_tls_mode")
    if not valid_mail_address(config.from_address) or (
        config.reply_to and not valid_mail_address(config.reply_to)
    ):
        raise ValueError("invalid_sender")
    if settings.is_production:
        networks = _relay_networks()
        try:
            address = ipaddress.ip_address(config.host)
        except ValueError:
            if config.host.rstrip(".").casefold().split(".")[-1] == "localhost":
                raise ValueError("smtp_address_blocked") from None
        else:
            if not _relay_allowed(address, networks):
                raise ValueError("smtp_address_blocked")
    if (config.tls_mode == "none" and config.password) or bool(config.username) != bool(config.password):
        raise ValueError("invalid_auth")


def _send(
    config: SmtpConfig,
    to_email: str,
    subject: str,
    text: str,
    *,
    sender: MailSender | None = None,
    message_id: str | None = None,
    before_connect: Callable[[], None] | None = None,
    html: str | None = None,
    feedback_id: str | None = None,
) -> None:
    validate_smtp_config(config)
    if before_connect is None and get_settings().is_production:
        raise ValueError("provider_budget_context_required")
    if not valid_mail_address(to_email) or any(c in subject for c in "\r\n\x00"):
        raise ValueError("invalid_message")
    mail_sender = sender or MailSender(config.from_address)
    sender_name = normalize_mail_display_name(mail_sender.name, error_code="invalid_sender")
    if not valid_mail_address(mail_sender.address):
        raise ValueError("invalid_sender")
    if message_id and (
        len(message_id) > 255
        or any(ord(character) < 32 or ord(character) == 127 for character in message_id)
    ):
        raise ValueError("invalid_message_id")
    message = EmailMessage()
    message["From"] = (
        Address(display_name=sender_name, addr_spec=mail_sender.address)
        if sender_name
        else Address(addr_spec=mail_sender.address)
    )
    message["To"] = to_email
    message["Subject"] = subject
    if feedback_id is not None:
        operator = component("mail")
        if operator is not None:
            operator.add_feedback_header(message, feedback_id)
    if message_id:
        message["Message-ID"] = message_id
    reply_to = mail_sender.reply_to or config.reply_to
    if reply_to:
        if not valid_mail_address(reply_to):
            raise ValueError("invalid_reply_to")
        message["Reply-To"] = reply_to
    message.set_content(text)
    if html is not None:
        message.add_alternative(html, subtype="html")
    tls_context = ssl.create_default_context()
    smtp: smtplib.SMTP | None = None
    try:
        connection: _PinnedSMTP | _PinnedSMTPSSL
        if config.tls_mode == "implicit_tls":
            connection = _PinnedSMTPSSL(timeout=10, context=tls_context)
        else:
            connection = _PinnedSMTP(timeout=10)
        connection.plaintext = config.tls_mode == "none"
        connection.before_connect = before_connect
        connection._host = config.host
        smtp = connection
        # Close on failure without issuing QUIT: a failed TLS handshake must
        # retain its original classification even when the socket is unusable.
        greeting, _ = connection.connect(config.host, config.port)
        if greeting != 220:
            raise smtplib.SMTPConnectError(greeting, b"SMTP greeting refused")
        if config.tls_mode == "starttls":
            connection.starttls(context=tls_context)
        if config.username:
            connection.login(config.username, config.password or "")
        connection.send_message(message)
        connection.quit()
    except (OSError, smtplib.SMTPException, ssl.SSLError) as exc:
        if smtp is not None and getattr(smtp, "_data_accepted", False):
            # A QUIT failure cannot undo an explicit successful DATA reply.
            return
        response_codes = _smtp_response_codes(exc)
        if response_codes:
            retryable = any(400 <= code < 500 for code in response_codes)
            uncertain = False
        elif smtp is not None and getattr(smtp, "_data_started", False):
            retryable = False
            uncertain = True
        else:
            retryable = isinstance(
                exc, (OSError, smtplib.SMTPServerDisconnected)
            ) and not isinstance(exc, (ssl.SSLError, ssl.CertificateError))
            uncertain = False
        raise MailTransportFailure(
            "timeout" if (getattr(smtp, "_deadline", None) is not None
                          and time.monotonic() >= getattr(smtp, "_deadline")) else _failure_category(exc),
            retryable=retryable, uncertain=uncertain,
            channel_failure=(isinstance(exc, (smtplib.SMTPAuthenticationError, smtplib.SMTPConnectError,
                                              smtplib.SMTPServerDisconnected, smtplib.SMTPNotSupportedError,
                                              smtplib.SMTPHeloError)) or not isinstance(exc, smtplib.SMTPException)),
        ) from exc
    finally:
        timer = getattr(smtp, "_deadline_timer", None)
        if timer is not None:
            timer.cancel()
        if smtp is not None:
            smtp.close()


def _environment_config() -> SmtpConfig | None:
    settings = get_settings()
    if not settings.smtp_host or (settings.is_production and settings.effective_smtp_tls_mode == "none"):
        return None
    return SmtpConfig(
        settings.smtp_host,
        settings.smtp_port,
        settings.effective_smtp_tls_mode,
        settings.smtp_username,
        settings.smtp_password,
        settings.smtp_from,
    )


def active_smtp_config(db: Session) -> SmtpConfig | None:
    channel = db.scalar(
        select(MailChannel).where(MailChannel.id == 1).execution_options(populate_existing=True)
    )
    if channel and channel.source == "managed":
        revision = (
            db.get(MailTransportRevision, channel.active_revision_id)
            if channel.active_revision_id
            else None
        )
        if revision is None:
            return None
        return SmtpConfig(
            revision.host,
            revision.port,
            revision.tls_mode,
            revision.username,
            resolve_secret(
                secret_ref=revision.secret_ref, secret_ciphertext=revision.secret_ciphertext, purpose="mail-transport"
            ),
            revision.from_address,
            revision.reply_to,
            revision.id,
        )
    return _environment_config()


def mail_readiness(db: Session) -> str:
    try:
        config = active_smtp_config(db)
        if config is None:
            return "mail_unconfigured"
        validate_smtp_config(config)
    except (ValueError, CipherKeyUnavailable, HTTPException):
        return "mail_configuration_unavailable"
    if smtp_observation.recent_failure(db, config):
        return "mail_transport_failed"
    if config.revision_id is None:
        return "mail_environment_unverified"
    last_check = db.scalar(
        select(MailTransportCheck)
        .where(MailTransportCheck.revision_id == config.revision_id)
        .order_by(MailTransportCheck.created_at.desc(), MailTransportCheck.id.desc())
        .limit(1)
    )
    return "mail_test_failed" if last_check and not last_check.success else "mail_active"


def _failure_category(exc: Exception) -> str:
    if isinstance(exc, MailTransportFailure):
        return exc.category
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return "authentication"
    if isinstance(exc, (ssl.SSLError, ssl.CertificateError)):
        return "tls"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timeout"
    if isinstance(exc, (OSError, smtplib.SMTPException)):
        return "connection"
    return "configuration"


def _smtp_response_codes(exc: Exception) -> tuple[int, ...]:
    if isinstance(exc, smtplib.SMTPResponseException):
        return (exc.smtp_code,)
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return tuple(
            int(reply[0])
            for reply in exc.recipients.values()
            if isinstance(reply, tuple) and reply and isinstance(reply[0], int)
        )
    return ()


def _reserve_test_attempt(db: Session | None, attempt_id: str) -> None:
    operator = component("mail")
    if operator is not None:
        if db is not None:
            operator.reserve_test_attempt(db, attempt_id)
        elif get_settings().is_production:
            raise ValueError("provider_budget_context_required")


def test_smtp_config(
    config: SmtpConfig, recipient: str, *, sender: MailSender | None = None,
    db: Session | None = None,
) -> str | None:
    attempt_id = str(uuid.uuid4())

    try:
        _send(
            config,
            recipient,
            "ISTRUST: проверка почты",
            "Это тестовое письмо ISTRUST.",
            sender=sender,
            before_connect=lambda: _reserve_test_attempt(db, attempt_id),
        )
    except MailDispatchDeferred as exc:
        return exc.reason
    except (ValueError, OSError, smtplib.SMTPException, ssl.SSLError, MailTransportFailure) as exc:
        return _failure_category(exc)
    return None



def send_transactional_email(
    db: Session,
    *,
    to_email: str,
    subject: str,
    text: str,
    event_key: str,
    template_revision_id: str | None = None,
    html: str | None = None,
) -> MailDeliveryResult:
    """Send an explicit test and stage safe history; system mail uses the outbox."""
    correlation_id = str(uuid.uuid4())
    config = None
    revision_id: str | None = None
    status = "unavailable"
    category: str | None = "unconfigured"
    try:
        config = active_smtp_config(db)
        if config:
            revision_id = config.revision_id
            _send(config, to_email, subject, text, html=html,
                  before_connect=lambda: _reserve_test_attempt(db, correlation_id))
            if isinstance(config, SmtpConfig):
                smtp_observation.observe_success(db, config)
            status, category = "accepted", None
    except MailTransportFailure as exc:
        if exc.channel_failure and isinstance(config, SmtpConfig):
            smtp_observation.observe_failure(db, config)
        status, category = "failed", exc.category
        logger.warning(
            "SMTP delivery failed: category=%s correlation_id=%s", category, correlation_id
        )
    except MailDispatchDeferred as exc:
        status, category = "unavailable", exc.reason
    except (
        ValueError,
        OSError,
        smtplib.SMTPException,
        ssl.SSLError,
        RuntimeError,
        HTTPException,
    ) as exc:
        status, category = "failed", _failure_category(exc)
        logger.warning(
            "SMTP delivery failed: category=%s correlation_id=%s", category, correlation_id
        )
    db.add(
        MailDeliveryEvent(
            correlation_id=correlation_id,
            event_key=event_key,
            transport_revision_id=revision_id,
            template_revision_id=template_revision_id,
            recipient_masked=_mask_destination(to_email),
            recipient_hash=hash_token(to_email.casefold()),
            status=status,
            error_category=category,
        )
    )
    return MailDeliveryResult(status, category, correlation_id, revision_id)


def send_sms(phone: str, text: str) -> None:
    logger.warning("DEV SMS to=%s body_omitted=true", _mask_destination(phone))
