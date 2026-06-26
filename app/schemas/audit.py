"""Audit-log read schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict

from app.models.audit_log import AuditAction


class AuditLogDTO(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    actor_user_id: Optional[str]
    actor_email: Optional[str]
    actor_role: Optional[str]
    action: AuditAction
    entity_type: Optional[str]
    entity_id: Optional[str]
    before: Optional[dict[str, Any]]
    after: Optional[dict[str, Any]]
    extra: Optional[dict[str, Any]]
    ip_address: Optional[str]
    user_agent: Optional[str]
    created_at: datetime


class AuditLogListResponse(BaseModel):
    items: list[AuditLogDTO]
    total: int
