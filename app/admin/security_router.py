"""Security & Access admin endpoints.

Surfaces auth session counts and an audit feed derived from the existing
login_events table. Designed to back the Security & Access dashboard
module which also renders a static role permission matrix, MFA /
encryption summary, and compliance checklist.

All routes are gated to analyst/admin via require_role.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.dependencies import require_role
from app.database import get_db
from app.models.login_event import LoginEvent, LoginStatus
from app.models.session import AuthSession
from app.models.trusted_device import TrustedDevice
from app.models.user import User, UserRole

router = APIRouter()

AnalystOrAdmin = require_role(UserRole.ANALYST, UserRole.ADMIN)


# ─── Schemas ──────────────────────────────────────────────────────────────


class SessionsSummary(BaseModel):
    active_sessions: int
    revoked_sessions: int
    total_devices: int


class AuditEntry(BaseModel):
    id: str
    when: datetime
    category: str  # "login" | "login_failed" | "blocked"
    subject: str
    detail: str


class AuditList(BaseModel):
    items: list[AuditEntry]
    total: int


# ─── Routes ───────────────────────────────────────────────────────────────


@router.get(
    "/security/sessions/summary",
    response_model=SessionsSummary,
    summary="Auth session counts (active / revoked) and trusted device total",
)
def sessions_summary(
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
) -> SessionsSummary:
    active = db.scalar(
        select(func.count(AuthSession.id)).where(AuthSession.revoked_at.is_(None))
    ) or 0
    revoked = db.scalar(
        select(func.count(AuthSession.id)).where(AuthSession.revoked_at.is_not(None))
    ) or 0
    devices = db.scalar(select(func.count(TrustedDevice.id))) or 0
    return SessionsSummary(
        active_sessions=int(active),
        revoked_sessions=int(revoked),
        total_devices=int(devices),
    )


def _category_for(status: LoginStatus) -> str:
    if status == LoginStatus.SUCCESS:
        return "login"
    if status == LoginStatus.BLOCKED:
        return "blocked"
    return "login_failed"


@router.get(
    "/security/audit",
    response_model=AuditList,
    summary="Normalized audit feed (last 100 by default) — currently login events",
)
def audit_feed(
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
    limit: int = Query(100, le=500),
    category: Optional[str] = Query(
        None, description="Filter: 'login', 'login_failed' or 'blocked'"
    ),
) -> AuditList:
    stmt = select(LoginEvent).order_by(LoginEvent.created_at.desc()).limit(limit)
    count_stmt = select(func.count(LoginEvent.id))

    if category == "login":
        stmt = stmt.where(LoginEvent.status == LoginStatus.SUCCESS)
        count_stmt = count_stmt.where(LoginEvent.status == LoginStatus.SUCCESS)
    elif category == "blocked":
        stmt = stmt.where(LoginEvent.status == LoginStatus.BLOCKED)
        count_stmt = count_stmt.where(LoginEvent.status == LoginStatus.BLOCKED)
    elif category == "login_failed":
        stmt = stmt.where(LoginEvent.status == LoginStatus.FAILURE)
        count_stmt = count_stmt.where(LoginEvent.status == LoginStatus.FAILURE)

    rows = db.execute(stmt).scalars().all()
    total = db.scalar(count_stmt) or 0

    user_ids = {e.user_id for e in rows if e.user_id}
    user_map: dict[str, str] = {}
    if user_ids:
        user_rows = db.execute(
            select(User.id, User.email).where(User.id.in_(user_ids))
        ).all()
        user_map = {uid: email for uid, email in user_rows}

    items: list[AuditEntry] = []
    for e in rows:
        subject = (
            user_map.get(e.user_id) if e.user_id else None
        ) or e.email_attempted or "(unknown)"
        detail_parts: list[str] = []
        if e.platform:
            detail_parts.append(e.platform)
        if e.device_name:
            detail_parts.append(e.device_name)
        if e.ip_address:
            detail_parts.append(e.ip_address)
        if e.location:
            detail_parts.append(e.location)
        if e.reason:
            detail_parts.append(e.reason)
        detail = " · ".join(detail_parts) if detail_parts else "—"
        items.append(
            AuditEntry(
                id=e.id,
                when=e.created_at,
                category=_category_for(e.status),
                subject=subject,
                detail=detail,
            )
        )

    return AuditList(items=items, total=int(total))
