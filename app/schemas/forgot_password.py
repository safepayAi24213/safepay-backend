"""Forgot-password flow schemas."""

from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, EmailStr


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


class ResetPasswordResponse(BaseModel):
    reset: bool


class ChangePasswordRequest(BaseModel):
    """Self-service password change for an authenticated user."""

    current_password: str
    new_password: str


class ChangePasswordResponse(BaseModel):
    changed: bool
