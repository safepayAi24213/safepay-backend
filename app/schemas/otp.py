"""Pydantic schemas for OTP send + verify."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from app.models.otp import OtpPurpose


class OtpSendRequest(BaseModel):
    phone: str = Field(min_length=4, max_length=40)
    purpose: OtpPurpose = OtpPurpose.REGISTER


class OtpSendResponse(BaseModel):
    sent: bool
    purpose: OtpPurpose
    phone: str
    expires_at: datetime
    # Only populated in dev (when SMS provider isn't configured) — gives the
    # caller the raw code so the mobile app can demo without SMS.
    debug_code: str | None = None


class OtpVerifyRequest(BaseModel):
    phone: str = Field(min_length=4, max_length=40)
    code: str = Field(min_length=4, max_length=8)
    purpose: OtpPurpose = OtpPurpose.REGISTER


class OtpVerifyResponse(BaseModel):
    verified: bool
    purpose: OtpPurpose
    phone: str
