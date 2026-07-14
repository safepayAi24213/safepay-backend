"""Forgot-password flow schemas."""

from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, EmailStr, Field


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ForgotPasswordResponse(BaseModel):
    sent: bool
    expires_in: int
    debug_code: Optional[str] = None


class ResetPasswordRequest(BaseModel):
    email: EmailStr
    code: str
    new_password: str


class ResetPasswordPhoneRequest(BaseModel):
    """Phone-based reset for mobile customers (no email on file)."""

    phone: str
    code: str
    new_password: str


class ResetPinPhoneRequest(BaseModel):
    """Phone-based PIN reset for mobile customers: verifies the OTP, sets PIN."""

    phone: str
    code: str
    pin: str = Field(min_length=4, max_length=6, pattern=r"^\d+$")


class ResetPasswordResponse(BaseModel):
    reset: bool


class ChangePasswordRequest(BaseModel):
    """Self-service password change for an authenticated user."""

    current_password: str
    new_password: str


class ChangePasswordResponse(BaseModel):
    changed: bool
