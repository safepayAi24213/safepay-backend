"""Schemas for sessions / login history / trusted devices."""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict

from app.models.login_event import LoginStatus


class SessionDTO(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    device_name: Optional[str]
    platform: Optional[str]
    location: Optional[str]
    ip_address: Optional[str]
    is_current: bool
    created_at: datetime
    last_seen_at: datetime
    revoked_at: Optional[datetime]


class SessionListResponse(BaseModel):
    items: list[SessionDTO]


class LoginEventDTO(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    status: LoginStatus
    device_name: Optional[str]
    platform: Optional[str]
    location: Optional[str]
    ip_address: Optional[str]
    reason: Optional[str]
    created_at: datetime


class LoginEventListResponse(BaseModel):
    items: list[LoginEventDTO]


class TrustedDeviceDTO(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    device_id: str
    device_name: str
    platform: Optional[str]
    model: Optional[str]
    is_current: bool
    last_used_at: datetime
    created_at: datetime
    revoked_at: Optional[datetime]


class TrustedDeviceListResponse(BaseModel):
    items: list[TrustedDeviceDTO]


class RegisterDeviceRequest(BaseModel):
    device_id: str
    device_name: str
    platform: Optional[str] = None
    model: Optional[str] = None


class DeviceContext(BaseModel):
    """Sent by the mobile client on login/register so we can record the device."""

    device_id: Optional[str] = None
    device_name: Optional[str] = None
    platform: Optional[str] = None
    model: Optional[str] = None
