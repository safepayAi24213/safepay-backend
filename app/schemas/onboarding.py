"""Schemas for the post-register onboarding steps:
Verify ID, Create PIN, Link mobile money account.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.transaction import MoneySource
from app.schemas.user import _validate_rw_phone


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

    phone: str = Field(min_length=10, max_length=10)
    pin: str = Field(min_length=4, max_length=6, pattern=r"^\d+$")

    @field_validator("phone")
    @classmethod
    def validate_phone(cls, v: str) -> str:
        return _validate_rw_phone(v)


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
