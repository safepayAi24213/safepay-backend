"""Schemas for the case-files admin endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict

from app.models.case_file import CasePriority, CaseStatus


class CaseDTO(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    subject_user_id: str
    subject_user_email: Optional[str] = None
    subject_user_name: Optional[str] = None
    title: str
    summary: Optional[str]
    status: CaseStatus
    priority: CasePriority
    opened_by_id: Optional[str]
    opened_by_email: Optional[str] = None
    assigned_to_id: Optional[str]
    assigned_to_email: Optional[str] = None
    related_alert_id: Optional[str]
    related_transaction_id: Optional[str]
    created_at: datetime
    updated_at: datetime
    closed_at: Optional[datetime]


class CaseListResponse(BaseModel):
    items: list[CaseDTO]
    total: int
    by_status: dict[str, int]


class CaseCreate(BaseModel):
    subject_user_id: str
    title: str
    summary: Optional[str] = None
    priority: CasePriority = CasePriority.MEDIUM
    assigned_to_id: Optional[str] = None
    related_alert_id: Optional[str] = None
    related_transaction_id: Optional[str] = None


class CaseUpdate(BaseModel):
    title: Optional[str] = None
    summary: Optional[str] = None
    status: Optional[CaseStatus] = None
    priority: Optional[CasePriority] = None
    assigned_to_id: Optional[str] = None
