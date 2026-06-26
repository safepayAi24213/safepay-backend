"""Audit log read endpoints — mounted under /admin/audit-logs.

Admins and compliance officers can read; analysts cannot (their own actions
appear here, but they don't get to inspect the trail).
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.auth.dependencies import require_role
from app.database import get_db
from app.models.audit_log import AuditAction, AuditLog
from app.models.user import User, UserRole
from app.schemas.audit import AuditLogDTO, AuditLogListResponse

router = APIRouter()

AdminOrCompliance = require_role(UserRole.ADMIN, UserRole.COMPLIANCE)


@router.get(
    "/audit-logs",
    response_model=AuditLogListResponse,
    summary="List audit-log entries (newest first)",
)
def list_audit_logs(
    action: Optional[AuditAction] = Query(default=None),
    entity_type: Optional[str] = Query(default=None),
    entity_id: Optional[str] = Query(default=None),
    actor_email: Optional[str] = Query(default=None),
    since: Optional[datetime] = Query(default=None),
    q: Optional[str] = Query(default=None, description="Free-text on actor email or entity id"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(AdminOrCompliance),
) -> AuditLogListResponse:
    query = db.query(AuditLog)

    if action:
        query = query.filter(AuditLog.action == action)
    if entity_type:
        query = query.filter(AuditLog.entity_type == entity_type)
    if entity_id:
        query = query.filter(AuditLog.entity_id == entity_id)
    if actor_email:
        query = query.filter(AuditLog.actor_email == actor_email)
    if since:
        query = query.filter(AuditLog.created_at >= since)
    if q:
        needle = f"%{q.strip().lower()}%"
        query = query.filter(
            or_(
                AuditLog.actor_email.ilike(needle),
                AuditLog.entity_id.ilike(needle),
            )
        )

    total = query.count()
    rows = (
        query.order_by(AuditLog.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return AuditLogListResponse(
        items=[AuditLogDTO.model_validate(r) for r in rows],
        total=total,
    )
