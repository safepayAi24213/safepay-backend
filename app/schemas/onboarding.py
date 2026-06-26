"""Schemas for the post-register onboarding steps:
Verify ID, Create PIN, Link mobile money account.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field

from app.models.transaction import MoneySource


class VerifyIdRequest(BaseModel):
    id_type: str = Field(pattern="^(national_id|passport)$")
    national_id: str = Field(min_length=4, max_length=40)


class VerifyIdResponse(BaseModel):
    id_type: str
    national_id: str
    id_verified_at: datetime


class SetPinRequest(BaseModel):
    pin: str = Field(min_length=4, max_length=6, pattern=r"^\d+$")


class SetPinResponse(BaseModel):
    set: bool


class VerifyPinRequest(BaseModel):
    pin: str = Field(min_length=4, max_length=6, pattern=r"^\d+$")


class VerifyPinResponse(BaseModel):
    verified: bool


class LoginPinRequest(BaseModel):
    """Mobile primary login: phone number + transaction PIN."""

    phone: str = Field(min_length=6, max_length=20)
    pin: str = Field(min_length=4, max_length=6, pattern=r"^\d+$")


class LinkMoneyRequest(BaseModel):
    source: MoneySource
    account_number: str = Field(min_length=4, max_length=40)
    label: Optional[str] = Field(default=None, max_length=80)


class LinkedMoneyAccountDTO(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    source: MoneySource
    account_number: str
    label: str
    linked_at: datetime
