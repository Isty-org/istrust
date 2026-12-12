from __future__ import annotations




from datetime import datetime
from typing import Any, Literal

from fastapi import HTTPException
from pydantic import BaseModel, EmailStr, Field, field_validator, model_validator


class AccountIdentityOut(BaseModel):

    id: str
    username: str | None = None
    display_name: str | None = None
    email: str | None = None
    email_verified: bool | None = None
    phone: str | None = None
    phone_verified: bool | None = None


class UserOut(BaseModel):
    id: str
    email: str | None = None
    phone: str | None = None
    username: str | None = None
    display_name: str | None = None
    role: str
    is_active: bool
    email_verified: bool
    phone_verified: bool
    mfa_required: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class UserWithBackupCodesOut(UserOut):
    backup_codes: list[str] = []
    backup_codes_set_id: str | None = None
    backup_codes_expires_at: datetime | None = None


class RegisterRequest(BaseModel):

    display_name: str | None = Field(default=None, max_length=2048)
    email: EmailStr | None = None
    phone: str | None = Field(default=None, max_length=32)
    username: str | None = Field(default=None, min_length=3, max_length=64)
    password: str | None = Field(default=None, min_length=1, max_length=1024)
    client_id: str | None = None
    documents_version: str | None = Field(default=None, min_length=64, max_length=64)
    consent_personal_data: bool = Field(
        default=False, description="Подтверждение правового основания/согласия на обработку ПДн"
    )

    @field_validator("username")
    @classmethod
    def normalize_username(cls, value: str | None) -> str | None:
        return value.lower().strip() if value else value



class DirectClientRequest(BaseModel):
    scope: str | None = None

    @model_validator(mode="before")
    @classmethod
    def validate_client_parameters(cls, data: Any) -> Any:
        # Avoid returning submitted credentials as part of a validation error.
        if isinstance(data, dict) and "client_secret" in data:
            raise HTTPException(422, "invalid_client")
        if isinstance(data, dict) and "scope" in data and not isinstance(data["scope"], str):
            raise HTTPException(400, "invalid_scope")
        return data


class LoginRequest(DirectClientRequest):
    identifier: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=1024)
    client_id: str | None = None


class TokenResponse(BaseModel):
    token_type: Literal["Bearer"] = "Bearer"
    access_token: str
    expires_in: int
    refresh_token: str | None = None
    refresh_expires_in: int | None = None
    id_token: str | None = None
    scope: str = "openid profile email"


class LoginResponse(BaseModel):
    token_type: Literal["Bearer"] | None = "Bearer"
    access_token: str | None = None
    expires_in: int | None = None
    refresh_token: str | None = None
    refresh_expires_in: int | None = None
    id_token: str | None = None
    scope: str | None = None
    mfa_required: bool = False
    challenge_token: str | None = None


class RefreshRequest(DirectClientRequest):
    refresh_token: str = Field(min_length=20)
    client_id: str | None = None


class MagicLinkRequest(DirectClientRequest):
    email: EmailStr
    client_id: str | None = None
    redirect_to: str | None = None


class MagicLinkConfirmRequest(DirectClientRequest):
    token: str = Field(min_length=20)
    client_id: str | None = None


class OtpRequest(DirectClientRequest):
    bind_attempt: bool = Field(default=False, strict=True)
    destination: str = Field(min_length=5, max_length=320)
    channel: Literal["email", "sms"] = "email"
    client_id: str | None = None


class OtpConfirmRequest(DirectClientRequest):
    attempt_id: str | None = Field(default=None, min_length=32, max_length=128)
    destination: str = Field(min_length=5, max_length=320)
    code: str = Field(min_length=4, max_length=12)
    channel: Literal["email", "sms"] = "email"
    client_id: str | None = None


class PasswordResetRequest(BaseModel):
    email: EmailStr


class EmailVerificationRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirmRequest(BaseModel):
    token: str = Field(min_length=20)
    new_password: str = Field(min_length=1, max_length=1024)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=1, max_length=1024)


class MfaTotpSetupResponse(BaseModel):
    factor_id: str
    secret: str
    provisioning_uri: str


class MfaTotpConfirmRequest(BaseModel):
    factor_id: str
    code: str = Field(min_length=6, max_length=8)


class MfaLoginVerifyRequest(DirectClientRequest):
    challenge_token: str = Field(min_length=20)
    code: str = Field(min_length=6, max_length=32)
    factor_type: Literal["totp", "backup_code"] = "totp"
    client_id: str | None = None


class MfaConfirmationRequest(BaseModel):
    current_password: str | None = Field(default=None, min_length=1, max_length=1024)
    mfa_code: str | None = Field(default=None, min_length=6, max_length=8)


class BackupCodesGenerateRequest(MfaConfirmationRequest):
    pass


class BackupCodesGenerateResponse(BaseModel):
    set_id: str
    codes: list[str]
    expires_at: datetime


class BackupCodesStatusResponse(BaseModel):
    created: bool
    remaining_count: int = 0
    total_count: int = 0
    last_generated_at: datetime | None = None
    last_used_at: datetime | None = None
    expires_at: datetime | None = None
    low_remaining: bool = False


class BackupCodesRevokeRequest(MfaConfirmationRequest):
    pass


class BackupCodesRevokeResponse(BaseModel):
    revoked_count: int


class WebAuthnRegisterOptionsRequest(BaseModel):
    name: str | None = Field(default=None, max_length=128)


class WebAuthnOptionsResponse(BaseModel):
    challenge_token: str
    public_key: dict[str, Any]


class WebAuthnRegisterVerifyRequest(BaseModel):
    challenge_token: str = Field(min_length=20)
    credential: dict[str, Any]
    name: str | None = Field(default=None, max_length=128)


class WebAuthnLoginOptionsRequest(DirectClientRequest):
    identifier: str | None = Field(default=None, min_length=3, max_length=320)
    client_id: str | None = None


class WebAuthnLoginVerifyRequest(DirectClientRequest):
    challenge_token: str = Field(min_length=20)
    credential: dict[str, Any]
    client_id: str | None = None


class WebAuthnCredentialOut(BaseModel):
    id: str
    name: str
    credential_id: str | None = None
    transports: list[str] = []
    aaguid: str | None = None
    backup_eligible: bool | None = None
    backup_state: bool | None = None
    user_verified_required: bool = True
    created_at: datetime
    last_used_at: datetime | None = None


class WebAuthnCredentialUpdateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)


class ClientOut(BaseModel):
    id: str
    name: str
    client_id: str
    client_type: str
    redirect_uris: list[str]
    scopes: list[str]
    grant_types: list[str]
    require_pkce: bool
    is_active: bool

    model_config = {"from_attributes": True}


class ErrorResponse(BaseModel):
    detail: str | dict[str, Any]
