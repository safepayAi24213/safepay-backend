"""Pydantic schemas for the TOTP (Google Authenticator) flow."""

from __future__ import annotations

from pydantic import BaseModel


class TotpSetupResponse(BaseModel):
    enrolled: bool
    secret: str
    otpauth_uri: str
    qr_svg: str
    account: str
    issuer: str


class TotpVerifyRequest(BaseModel):
    code: str


class TotpVerifyResponse(BaseModel):
    verified: bool
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    mfa_enrolled: bool
