"""Pydantic request/response schemas for users + auth."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.models.user import User, UserRole

_RW_PHONE_RE = __import__("re").compile(r"^07[2-9]\d{7}$")


def _validate_rw_phone(v: str) -> str:
    v = v.strip().replace(" ", "")
    if not _RW_PHONE_RE.match(v):
        raise ValueError(
            "Phone number must be exactly 10 digits and start with 07 "
            "(e.g. 0781234567 for MTN or 0721234567 for Airtel)"
        )
    return v


class UserBase(BaseModel):
    # Optional — mobile customers sign up with phone only; web admins use email.
    email: EmailStr | None = None
    full_name: str = Field(min_length=2, max_length=120)
    phone: str | None = Field(default=None, max_length=20)


class UserCreate(UserBase):
    """Used by mobile registration. Role is always 'user' (set server-side).
    Phone is the primary identifier and is required. Password is optional —
    mobile customers are passwordless and authenticate with a PIN."""

    phone: str = Field(min_length=10, max_length=10)
    password: str | None = Field(default=None, min_length=6, max_length=128)

    @field_validator("phone")
    @classmethod
    def validate_phone(cls, v: str) -> str:
        return _validate_rw_phone(v)


class UserCreateAdmin(UserCreate):
    """Used by admin endpoints to create analysts / admins on the web side."""

    role: UserRole = UserRole.USER
    national_id: str | None = Field(default=None, min_length=5, max_length=50)


class UserLogin(BaseModel):
    email: EmailStr
    password: str


class ProfileUpdateRequest(BaseModel):
    """Fields a customer may edit on their own profile."""

    full_name: str | None = Field(default=None, min_length=2, max_length=120)
    phone: str | None = Field(default=None, max_length=20)


class UserResponse(UserBase):
    model_config = ConfigDict(from_attributes=True)

    id: str
    role: str
    registration_status: str
    rejection_reason: str | None = None
    id_document_url: str | None = None
    is_active: bool
    is_verified: bool
    avatar_url: str | None = None
    created_at: datetime
    # True if this account is the env-configured BOOTSTRAP_ADMIN_EMAIL. Only
    # the super admin can mint other admins or promote users to admin — the
    # UI uses this flag to hide controls.
    is_super_admin: bool = False


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int  # seconds until expiry
    user: UserResponse
    # Set by login: True if this user *role* needs TOTP before admin access
    mfa_required: bool = False
    # True if the user already enrolled TOTP previously (skip QR, go straight to OTP input)
    mfa_enrolled: bool = False
    # True once /totp/verify has been called this session
    mfa_verified: bool = False


class TokenPayload(BaseModel):
    """Decoded JWT claims."""

    sub: str          # user id
    role: UserRole
    exp: int


def to_user_response(user: User) -> UserResponse:
    """Build a UserResponse with `is_super_admin` populated.

    Import lives inside the function to avoid a circular import at module
    load (services.super_admin imports models.user which imports this module
    via the admin schemas chain).
    """
    from app.services.super_admin import is_super_admin

    dto = UserResponse.model_validate(user)
    dto.is_super_admin = is_super_admin(user)
    return dto
