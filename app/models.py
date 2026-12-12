
















from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    event,
    false,
    inspect,
)
from sqlalchemy.engine import Connection
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base
from app.model_defaults import utcnow, uuid4str
from app import models_mail_policy  # noqa: F401 - transactional delivery policy tables
from app.operator_runtime import component

_operator_data = component("data")


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class User(Base, TimestampMixin):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    normalized_email: Mapped[str | None] = mapped_column(String(320), nullable=True, index=True)
    phone: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    username: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)

    display_name: Mapped[str | None] = mapped_column(String(100), nullable=True)
    password_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    provisioned_by_client: Mapped[str | None] = mapped_column(String(128), nullable=True)
    provisioned_reference: Mapped[str | None] = mapped_column(String(128), nullable=True)

    role: Mapped[str] = mapped_column(String(32), default="user", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_superuser: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    email_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    ownership_state: Mapped[str] = mapped_column(String(16), default="verified", server_default="legacy", nullable=False)
    phone_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mfa_required: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    session_epoch: Mapped[int] = mapped_column(Integer, CheckConstraint("session_epoch >= 0", name="ck_user_session_epoch"), default=0, server_default="0", nullable=False)

    credentials_revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    mfa_factors: Mapped[list["MfaFactor"]] = relationship(
        back_populates="user", cascade="all,delete-orphan"
    )
    refresh_tokens: Mapped[list["RefreshToken"]] = relationship(
        back_populates="user", cascade="all,delete-orphan"
    )

    __table_args__ = (
        UniqueConstraint("normalized_email", name="uq_users_normalized_email"),
        UniqueConstraint("phone", name="uq_users_phone"),
        UniqueConstraint("username", name="uq_users_username"),
        UniqueConstraint(
            "provisioned_by_client", "provisioned_reference", name="uq_users_provisioned_reference"
        ),
    )



class RegistrationReceipt(Base):
    __tablename__ = "registration_receipts"

    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    region: Mapped[str] = mapped_column(String(3), CheckConstraint("region IN ('RU', 'INT')", name="ck_registration_region"))
    operator: Mapped[str] = mapped_column(String(256))
    policy_revision: Mapped[str] = mapped_column(String(80))
    terms_revision: Mapped[str] = mapped_column(String(80))
    consent_revision: Mapped[str | None] = mapped_column(String(80), nullable=True)
    language: Mapped[str] = mapped_column(String(8))
    accepted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    documents: Mapped[dict[str, Any]] = mapped_column(JSON)


class ClientApplication(Base, TimestampMixin):
    __tablename__ = "client_applications"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    client_id: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    client_secret_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    client_type: Mapped[str] = mapped_column(
        String(32), default="public", nullable=False
    )  # public/confidential
    redirect_uris: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    allowed_origins: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    scopes: Mapped[list[str]] = mapped_column(
        JSON, default=lambda: ["openid", "profile", "email"], nullable=False
    )
    grant_types: Mapped[list[str]] = mapped_column(
        JSON, default=lambda: ["authorization_code", "refresh_token"], nullable=False
    )

    grant_epoch: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    require_pkce: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True
    )

    display_domain: Mapped[str | None] = mapped_column(String(253), nullable=True)
    login_description: Mapped[str | None] = mapped_column(String(240), nullable=True)
    login_logo_dark: Mapped[str | None] = mapped_column(String(255), nullable=True)
    login_logo_light: Mapped[str | None] = mapped_column(String(255), nullable=True)
    show_on_login: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false", nullable=False)
    is_operator_service: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), nullable=False)
    login_order: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)


@event.listens_for(ClientApplication, "after_update")
def _invalidate_client_authentication(_mapper: Any, connection: Connection, client: ClientApplication) -> None:
    """Secret or client type changes can also originate outside the console."""
    fields = inspect(client).attrs
    if any(fields[name].history.has_changes() for name in ("client_type", "client_secret_hash")):
        from app.services.admin_clients import revoke_client_grants
        revoke_client_grants(connection, client.client_id)


class ApplicationUser(Base):
    """Permanent membership of a user in one connected application's audience."""

    __tablename__ = "application_users"

    client_application_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("client_applications.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    source: Mapped[str] = mapped_column(String(24), nullable=False)

    __table_args__ = (
        CheckConstraint(
            "source IN ('oauth', 'direct_auth', 'provisioning')", name="ck_application_users_source"
        ),
        Index("ix_application_users_user_id", "user_id"),
    )



class UserConsent(Base):
    __tablename__ = "user_consents"

    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    client_application_id: Mapped[str] = mapped_column(String(36), ForeignKey("client_applications.id", ondelete="CASCADE"), primary_key=True)
    scopes: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    granted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    access_version: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    __table_args__ = (CheckConstraint("access_version >= 0", name="ck_user_consent_access_version"),)


class ClientAdminAssignment(Base):
    """Service-console access to one client; never an OAuth/client role."""

    __tablename__ = "client_admin_assignments"

    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    client_application_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("client_applications.id", ondelete="CASCADE"), primary_key=True
    )
    granted_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    __table_args__ = (Index("ix_client_admin_assignments_client", "client_application_id"),)


class RefreshToken(Base, TimestampMixin):
    __tablename__ = "refresh_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    client_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    family_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False, default=uuid4str)
    family_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    authenticated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    issuance_channel: Mapped[str | None] = mapped_column(String(12), nullable=True)
    client_auth_method: Mapped[str | None] = mapped_column(String(32), nullable=True)
    scopes: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    access_version: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)

    user_session_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("user_sessions.id", ondelete="CASCADE", name="fk_refresh_tokens_user_session"), index=True)
    session_epoch: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    replaced_by_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)

    user: Mapped[User] = relationship(back_populates="refresh_tokens")


class AuthCode(Base, TimestampMixin):
    __tablename__ = "auth_codes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    code_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    client_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    redirect_uri: Mapped[str] = mapped_column(Text, nullable=False)
    code_challenge: Mapped[str] = mapped_column(String(256), nullable=False)
    code_challenge_method: Mapped[str] = mapped_column(String(16), default="S256", nullable=False)
    scope: Mapped[str] = mapped_column(Text, default="openid profile email", nullable=False)
    nonce: Mapped[str | None] = mapped_column(String(256), nullable=True)
    access_version: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)

    user_session_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("user_sessions.id", ondelete="CASCADE", name="fk_auth_codes_user_session"), index=True)
    ui_nonce_hash: Mapped[str | None] = mapped_column(String(128))
    session_epoch: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class OneTimeToken(Base, TimestampMixin):
    __tablename__ = "one_time_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    purpose: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    destination: Mapped[str] = mapped_column(String(320), index=True, nullable=False)
    token_hash: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    extra: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    __table_args__ = (Index("ix_one_time_tokens_purpose_hash", "purpose", "token_hash"),)


class MfaFactor(Base, TimestampMixin):
    __tablename__ = "mfa_factors"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    factor_type: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # totp/webauthn/backup_code
    name: Mapped[str] = mapped_column(String(128), default="Основной фактор", nullable=False)
    secret_ciphertext: Mapped[str | None] = mapped_column(Text, nullable=True)
    public_id: Mapped[str | None] = mapped_column(String(256), nullable=True)
    credential: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_totp_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)

    user: Mapped[User] = relationship(back_populates="mfa_factors")


class BackupCode(Base):
    __tablename__ = "backup_codes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    code_hash: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    set_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    used_user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)

    __table_args__ = (
        UniqueConstraint("user_id", "code_hash", name="uq_backup_codes_user_hash"),
        Index("ix_backup_codes_user_set", "user_id", "set_id"),
    )


class SmsProvider(Base, TimestampMixin):
    __tablename__ = "sms_providers"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    published: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    priority: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    environment: Mapped[str] = mapped_column(String(32), default="test", nullable=False)
    adapter_type: Mapped[str] = mapped_column(String(32), default="json_post", nullable=False)
    api_base_url: Mapped[str] = mapped_column(Text, nullable=False)
    sender_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    template_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    auth_method: Mapped[str] = mapped_column(String(32), default="bearer", nullable=False)
    secret_ref: Mapped[str | None] = mapped_column(String(512), nullable=True)
    secret_ciphertext: Mapped[str | None] = mapped_column(Text, nullable=True)
    allowed_regions: Mapped[list[str]] = mapped_column(JSON, default=lambda: ["RU"], nullable=False)
    daily_budget_limit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    per_message_cost_limit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=10, nullable=False)
    retry_policy: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    circuit_breaker: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    config_schema_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("ix_sms_providers_enabled_published", "enabled", "published"),
        Index("ix_sms_providers_priority", "priority"),
    )


class SmsDeliveryEvent(Base):
    __tablename__ = "sms_delivery_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    provider_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("sms_providers.id", ondelete="SET NULL"), nullable=True
    )
    destination_hash: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    destination_masked: Mapped[str] = mapped_column(String(32), nullable=False)
    purpose: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    provider_message_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    correlation_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    cost: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    __table_args__ = (
        Index("ix_sms_delivery_events_provider_created", "provider_id", "created_at"),
        Index("ix_sms_delivery_events_status_created", "status", "created_at"),
    )


class MailChannel(Base):
    __tablename__ = "mail_channels"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    source: Mapped[str] = mapped_column(String(16), default="environment", nullable=False)
    active_revision_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("mail_transport_revisions.id")
    )
    version: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class MailTransportRevision(Base):
    __tablename__ = "mail_transport_revisions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    version: Mapped[int] = mapped_column(Integer, nullable=False, unique=True)
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    tls_mode: Mapped[str] = mapped_column(String(16), nullable=False)
    username: Mapped[str | None] = mapped_column(String(320))
    from_address: Mapped[str] = mapped_column(String(320), nullable=False)
    reply_to: Mapped[str | None] = mapped_column(String(320))
    secret_ref: Mapped[str | None] = mapped_column(String(512))
    secret_ciphertext: Mapped[str | None] = mapped_column(Text)
    created_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class MailTransportCheck(Base):
    __tablename__ = "mail_transport_checks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    revision_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("mail_transport_revisions.id"), nullable=False, index=True
    )
    recipient_masked: Mapped[str] = mapped_column(String(320), nullable=False)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False)
    error_category: Mapped[str | None] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class MailDeliveryEvent(Base):
    __tablename__ = "mail_delivery_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    correlation_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    event_key: Mapped[str] = mapped_column(String(64), nullable=False)
    transport_revision_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("mail_transport_revisions.id")
    )
    template_revision_id: Mapped[str | None] = mapped_column(String(36))
    recipient_masked: Mapped[str] = mapped_column(String(320), nullable=False)
    recipient_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    error_category: Mapped[str | None] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class MailPayload(Base):
    """Encrypted, immutable message content shared by one or more outbox rows."""

    __tablename__ = "mail_payloads"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    event_key: Mapped[str] = mapped_column(String(64), nullable=False)
    category: Mapped[str] = mapped_column(String(16), nullable=False)
    subject_ciphertext: Mapped[str | None] = mapped_column(Text, nullable=True)
    text_ciphertext: Mapped[str | None] = mapped_column(Text, nullable=True)
    html_ciphertext: Mapped[str | None] = mapped_column(Text, nullable=True)
    reply_to: Mapped[str | None] = mapped_column(String(320), nullable=True)
    from_address: Mapped[str | None] = mapped_column(String(320), nullable=True)
    from_name: Mapped[str | None] = mapped_column(String(160), nullable=True)
    template_revision_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("mail_template_revisions.id", ondelete="SET NULL"), nullable=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    __table_args__ = (
        *(_operator_data.mail_payload_categories() if _operator_data else (
            CheckConstraint("category = 'security'", name="ck_mail_payload_category"),
        )),
        CheckConstraint(
            event_key.in_(("email_verify", "password_reset", "magic_link", "email_otp",
                           "mfa_backup_code_used", "mfa_factor_changed", "step_up",
                           *(_operator_data.mail_payload_events if _operator_data else ()))),
            name="ck_mail_payload_event_key",
        ),
        Index("ix_mail_payloads_expires_at", "expires_at"),
    )


class MailOutboxMessage(Base):
    """One leased delivery to one user, optionally linked to an expiring token."""

    __tablename__ = "mail_outbox_messages"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    correlation_id: Mapped[str] = mapped_column(
        String(36), unique=True, nullable=False, default=uuid4str
    )
    payload_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("mail_payloads.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )
    if TYPE_CHECKING:
        # The operator may extend this mapper with its delivery associations.
        application_job_id: Mapped[str | None]
        invitation_id: Mapped[str | None]
        addressed_permission_id: Mapped[str | None]
    one_time_token_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("one_time_tokens.id", ondelete="CASCADE"), nullable=True
    )
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    priority: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    wait_reason: Mapped[str | None] = mapped_column(String(48), nullable=True)
    # Persistent evidence that this recipient has entered SMTP at least once.
    smtp_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Evidence scoped to the current lease; expired leases are uncertain only when set.
    smtp_attempt_started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    lease_owner: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'retrying', 'accepted', 'failed', 'skipped', 'uncertain', 'cancelled')",
            name="ck_mail_outbox_message_status",
        ),
        CheckConstraint("attempts >= 0", name="ck_mail_outbox_message_attempts"),
        CheckConstraint(
            "one_time_token_id IS NULL OR valid_until IS NOT NULL",
            name="ck_mail_outbox_token_expiry",
        ),
        UniqueConstraint("one_time_token_id", name="uq_mail_outbox_token"),
        Index("ix_mail_outbox_pick", "status", "priority", "next_attempt_at", "created_at"),
        Index("ix_mail_outbox_lease", "status", "lease_expires_at"),
    )


class MailWorkerHeartbeat(Base):
    """Last-seen state for a mail worker process, used by readiness checks."""

    __tablename__ = "mail_worker_heartbeats"

    worker_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    stopped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (Index("ix_mail_worker_heartbeats_seen", "last_seen_at"),)


class PhoneDenylist(Base):
    __tablename__ = "phone_denylist"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    phone_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    phone_masked: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AdminConfigEvent(Base):
    __tablename__ = "admin_config_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    actor_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    entity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    entity_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    diff_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    __table_args__ = (
        Index("ix_admin_config_events_entity_created", "entity_type", "entity_id", "created_at"),
        Index("ix_admin_config_events_actor_created", "actor_user_id", "created_at"),
    )


class MailTemplateRevision(Base):
    """Immutable content revision for one transactional mail event and locale."""

    __tablename__ = "mail_template_revisions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    event_key: Mapped[str] = mapped_column(String(64), nullable=False)
    locale: Mapped[str] = mapped_column(String(2), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    subject: Mapped[str] = mapped_column(String(200), nullable=False)
    text_body: Mapped[str] = mapped_column(Text, nullable=False)
    author_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    __table_args__ = (
        CheckConstraint(
            "event_key IN ('email_verify', 'password_reset', 'magic_link', 'email_otp', "
            "'mfa_backup_code_used', 'mfa_factor_changed', 'step_up')",
            name="ck_mail_template_revision_event_key",
        ),
        CheckConstraint("locale IN ('ru', 'en')", name="ck_mail_template_revision_locale"),
        UniqueConstraint(
            "event_key", "locale", "version", name="uq_mail_template_revision_version"
        ),
        UniqueConstraint(
            "id", "event_key", "locale", name="uq_mail_template_revision_identity_scope"
        ),
        Index("ix_mail_template_revision_scope_created", "event_key", "locale", "created_at"),
    )


class MailTemplateSlot(Base):
    """Mutable pointers and optimistic version for one event/locale slot."""

    __tablename__ = "mail_template_slots"

    event_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    locale: Mapped[str] = mapped_column(String(2), primary_key=True)
    draft_revision_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    published_revision_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)

    __table_args__ = (
        CheckConstraint(
            "event_key IN ('email_verify', 'password_reset', 'magic_link', 'email_otp', "
            "'mfa_backup_code_used', 'mfa_factor_changed', 'step_up')",
            name="ck_mail_template_slot_event_key",
        ),
        ForeignKeyConstraint(
            ["draft_revision_id", "event_key", "locale"],
            [
                "mail_template_revisions.id",
                "mail_template_revisions.event_key",
                "mail_template_revisions.locale",
            ],
            name="fk_mail_template_slot_draft_scope",
        ),
        ForeignKeyConstraint(
            ["published_revision_id", "event_key", "locale"],
            [
                "mail_template_revisions.id",
                "mail_template_revisions.event_key",
                "mail_template_revisions.locale",
            ],
            name="fk_mail_template_slot_published_scope",
        ),
        CheckConstraint("locale IN ('ru', 'en')", name="ck_mail_template_slot_locale"),
        CheckConstraint("version >= 1", name="ck_mail_template_slot_version"),
    )


class CryptoProfile(Base, TimestampMixin):
    __tablename__ = "crypto_profiles"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    profile_type: Mapped[str] = mapped_column(String(32), nullable=False)
    provider_name: Mapped[str] = mapped_column(String(128), nullable=False)
    certification_info: Mapped[str | None] = mapped_column(Text, nullable=True)
    key_ref: Mapped[str | None] = mapped_column(String(512), nullable=True)
    certificate_ref: Mapped[str | None] = mapped_column(String(512), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    environment: Mapped[str] = mapped_column(String(32), default="production", nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    __table_args__ = (
        Index("ix_crypto_profiles_type_enabled", "profile_type", "enabled"),
        UniqueConstraint("name", "environment", name="uq_crypto_profiles_name_environment"),
    )


class SigningKeyRef(Base, TimestampMixin):
    __tablename__ = "signing_key_refs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    profile_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("crypto_profiles.id", ondelete="CASCADE"), nullable=False
    )
    kid: Mapped[str] = mapped_column(String(128), nullable=False)
    alg: Mapped[str] = mapped_column(String(64), nullable=False)
    use: Mapped[str] = mapped_column(String(32), default="sig", nullable=False)
    key_ref: Mapped[str] = mapped_column(String(512), nullable=False)
    certificate_ref: Mapped[str | None] = mapped_column(String(512), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint("profile_id", "kid", name="uq_signing_key_refs_profile_kid"),
        Index("ix_signing_key_refs_profile_active", "profile_id", "active"),
    )


class SignedOperation(Base):
    __tablename__ = "signed_operations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    profile_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("crypto_profiles.id", ondelete="RESTRICT"), nullable=False
    )
    operation_type: Mapped[str] = mapped_column(String(96), nullable=False)
    actor_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    subject_id: Mapped[str] = mapped_column(String(160), nullable=False)
    nonce: Mapped[str] = mapped_column(String(128), nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    payload_hash_algorithm: Mapped[str] = mapped_column(
        String(64), default="SHA-256-CANONICAL-JSON", nullable=False
    )
    signed_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    signature: Mapped[str] = mapped_column(Text, nullable=False)
    certificate_subject: Mapped[str | None] = mapped_column(String(512), nullable=True)
    certificate_thumbprint: Mapped[str | None] = mapped_column(String(160), nullable=True)
    verification_status: Mapped[str] = mapped_column(String(32), nullable=False)
    verification_details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    __table_args__ = (
        UniqueConstraint("profile_id", "nonce", name="uq_signed_operations_profile_nonce"),
        Index("ix_signed_operations_actor_created", "actor_user_id", "created_at"),
        Index("ix_signed_operations_operation_type", "operation_type"),
    )


class CryptoProviderCheck(Base):
    __tablename__ = "crypto_provider_checks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    profile_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("crypto_profiles.id", ondelete="CASCADE"), nullable=False
    )
    check_type: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    checked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    __table_args__ = (Index("ix_crypto_provider_checks_profile_id", "profile_id"),)


class IdentityProvider(Base, TimestampMixin):
    __tablename__ = "identity_providers"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    provider_type: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # oidc/oauth2/saml/esiam/custom
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    secret_ref: Mapped[str | None] = mapped_column(String(512), nullable=True)
    secret_ciphertext: Mapped[str | None] = mapped_column(Text, nullable=True)
    environment: Mapped[str] = mapped_column(String(32), default="production", nullable=False)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    published: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    schema_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)


class ExternalIdentity(Base, TimestampMixin):
    __tablename__ = "external_identities"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    provider_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("identity_providers.id", ondelete="CASCADE"), nullable=False
    )
    provider_subject: Mapped[str] = mapped_column(String(256), nullable=False)

    binding_protocol: Mapped[str] = mapped_column(String(12), server_default="legacy", nullable=False)
    binding_issuer: Mapped[str | None] = mapped_column(Text)
    binding_region: Mapped[str | None] = mapped_column(String(3))
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    claims: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint(
            "provider_id", "provider_subject", name="uq_external_identities_provider_subject"
        ),
        Index("ix_external_identities_user_id", "user_id"),
    )


class IdentityProviderCheck(Base):
    __tablename__ = "identity_provider_checks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    provider_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("identity_providers.id", ondelete="CASCADE"), nullable=False
    )
    check_type: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    checked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    __table_args__ = (Index("ix_identity_provider_checks_provider_id", "provider_id"),)


class ExternalIdentityEvent(Base):
    __tablename__ = "external_identity_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    provider_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("identity_providers.id", ondelete="CASCADE"), nullable=False
    )
    identity_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("external_identities.id", ondelete="SET NULL"), nullable=True
    )
    user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    __table_args__ = (
        Index("ix_external_identity_events_provider_id", "provider_id"),
        Index("ix_external_identity_events_user_id", "user_id"),
    )


class SamlAssertionReplay(Base):
    __tablename__ = "saml_assertion_replays"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    provider_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("identity_providers.id", ondelete="CASCADE"), nullable=False
    )
    assertion_id: Mapped[str] = mapped_column(String(256), nullable=False)
    response_id: Mapped[str | None] = mapped_column(String(256), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    __table_args__ = (
        UniqueConstraint("provider_id", "assertion_id", name="uq_saml_replay_provider_assertion"),
        Index("ix_saml_assertion_replays_expires_at", "expires_at"),
    )


class SystemSetting(Base, TimestampMixin):
    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True, nullable=False
    )
    actor_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    request_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)


if TYPE_CHECKING:
    from app.models_application_mail import (  # noqa: F401 - existing hosted model exports
        ApplicationMailDraft, ApplicationMailGrant, ApplicationMailJob, ApplicationMailProfile,
        ApplicationMailProfileCheck, ApplicationMailQuotaDay,
    )
    from app.models_invitations import ApplicationInvitation, ApplicationInvitationPolicy  # noqa: F401
    from app.models_mail_budget import MailProviderBudget, MailProviderReservation, MailProviderWindow  # noqa: F401

if _operator_data:
    globals().update(_operator_data.register_models(ClientApplication, MailOutboxMessage))

from app.models_device_sessions import UserSession, UserSessionClient  # noqa: E402,F401

from app.models_admin_sessions import AdminSession, revoke_owner_sessions  # noqa: E402,F401


@event.listens_for(User, "after_update")
def _invalidate_admin_authority(_mapper: Any, connection: Connection, user: User) -> None:
    """The User update already holds its lock. Restoring a role cannot revive old sessions."""
    fields = inspect(user).attrs
    if any(fields[name].history.has_changes() for name in ("role", "is_superuser", "is_active", "must_change_password")):
        connection.execute(revoke_owner_sessions(user.id))
