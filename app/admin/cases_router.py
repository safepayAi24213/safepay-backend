"""Case Files admin endpoints — investigation records per subscriber."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.auth.dependencies import require_role
from app.database import get_db
from app.models.audit_log import AuditAction
from app.models.case_file import CaseFile, CasePriority, CaseStatus
from app.models.user import User, UserRole
from app.schemas.cases import (
    CaseCreate,
    CaseDTO,
    CaseListResponse,
    CaseUpdate,
)
from app.services.audit import log_audit

router = APIRouter()

StaffAccess = require_role(UserRole.ANALYST, UserRole.ADMIN, UserRole.COMPLIANCE)
AnalystOrAdmin = require_role(UserRole.ANALYST, UserRole.ADMIN)


def _hydrate(db: Session, case: CaseFile) -> CaseDTO:
    """Attach denormalised user emails/names for display."""
    dto = CaseDTO.model_validate(case)
    user_ids = {case.subject_user_id, case.opened_by_id, case.assigned_to_id}
    user_ids.discard(None)
    if user_ids:
        rows = db.execute(
            select(User.id, User.email, User.full_name).where(User.id.in_(user_ids))
        ).all()
        by_id = {uid: (email, name) for uid, email, name in rows}
        if case.subject_user_id in by_id:
            dto.subject_user_email, dto.subject_user_name = by_id[case.subject_user_id]
        if case.opened_by_id and case.opened_by_id in by_id:
            dto.opened_by_email = by_id[case.opened_by_id][0]
        if case.assigned_to_id and case.assigned_to_id in by_id:
            dto.assigned_to_email = by_id[case.assigned_to_id][0]
    return dto


@router.get(
    "/cases",
    response_model=CaseListResponse,
    summary="List case files",
)
def list_cases(
    db: Session = Depends(get_db),
    user: User = Depends(StaffAccess),
    status_filter: Optional[CaseStatus] = Query(None, alias="status"),
    priority: Optional[CasePriority] = None,
    assigned_to_me: bool = Query(False),
    assignee: Optional[str] = Query(None, description="Filter by assigned staff user id"),
    date_basis: str = Query("opened", description="Which date the period applies to: opened|updated|closed"),
    start: Optional[datetime] = Query(None, description="Period start, inclusive (ISO 8601)"),
    end: Optional[datetime] = Query(None, description="Period end, exclusive (ISO 8601)"),
    sort: str = Query("newest", description="newest|oldest|priority|updated"),
    q: Optional[str] = Query(None, description="Search title / summary"),
    limit: int = Query(50, le=200),
    offset: int = 0,
) -> CaseListResponse:
    date_col = {
        "opened": CaseFile.created_at,
        "updated": CaseFile.updated_at,
        "closed": CaseFile.closed_at,
    }.get(date_basis, CaseFile.created_at)

    # Filters shared by the item list AND the per-status tallies — everything
    # except the status filter itself, so the KPI counts reflect the active
    # period/priority/assignee while still showing every status column.
    base_filters = []
    if priority:
        base_filters.append(CaseFile.priority == priority)
    if assigned_to_me:
        base_filters.append(CaseFile.assigned_to_id == user.id)
    elif assignee:
        base_filters.append(CaseFile.assigned_to_id == assignee)
    if start is not None:
        base_filters.append(date_col >= start)
    if end is not None:
        base_filters.append(date_col < end)
    if q:
        like = f"%{q}%"
        base_filters.append((CaseFile.title.ilike(like)) | (CaseFile.summary.ilike(like)))

    stmt = select(CaseFile)
    count_stmt = select(func.count(CaseFile.id))
    for f in base_filters:
        stmt = stmt.where(f)
        count_stmt = count_stmt.where(f)
    if status_filter:
        stmt = stmt.where(CaseFile.status == status_filter)
        count_stmt = count_stmt.where(CaseFile.status == status_filter)

    # Ordering. "priority" ranks critical → low, newest as a tie-breaker.
    priority_rank = case(
        (CaseFile.priority == CasePriority.CRITICAL, 0),
        (CaseFile.priority == CasePriority.HIGH, 1),
        (CaseFile.priority == CasePriority.MEDIUM, 2),
        (CaseFile.priority == CasePriority.LOW, 3),
        else_=4,
    )
    if sort == "oldest":
        stmt = stmt.order_by(CaseFile.created_at.asc())
    elif sort == "priority":
        stmt = stmt.order_by(priority_rank.asc(), CaseFile.created_at.desc())
    elif sort == "updated":
        stmt = stmt.order_by(CaseFile.updated_at.desc())
    else:  # newest
        stmt = stmt.order_by(CaseFile.created_at.desc())

    total = db.scalar(count_stmt) or 0
    rows = db.execute(stmt.limit(limit).offset(offset)).scalars().all()
    items = [_hydrate(db, c) for c in rows]

    # Per-status tallies, scoped to the same base filters (minus status).
    by_status_stmt = select(CaseFile.status, func.count(CaseFile.id))
    for f in base_filters:
        by_status_stmt = by_status_stmt.where(f)
    by_status_rows = db.execute(by_status_stmt.group_by(CaseFile.status)).all()
    by_status = {s.value: c for s, c in by_status_rows}
    for st in CaseStatus:
        by_status.setdefault(st.value, 0)

    return CaseListResponse(items=items, total=total, by_status=by_status)


@router.get(
    "/cases/{case_id}",
    response_model=CaseDTO,
    summary="Get a single case file",
)
def get_case(
    case_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(StaffAccess),
) -> CaseDTO:
    case = db.get(CaseFile, case_id)
    if not case:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")
    return _hydrate(db, case)


@router.post(
    "/cases",
    response_model=CaseDTO,
    status_code=status.HTTP_201_CREATED,
    summary="Open a new case file (analyst / admin only)",
)
def create_case(
    payload: CaseCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(AnalystOrAdmin),
) -> CaseDTO:
    # Subject must be a real user
    subject = db.get(User, payload.subject_user_id)
    if not subject:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="subject_user_id does not match any user",
        )
    case = CaseFile(
        subject_user_id=payload.subject_user_id,
        title=payload.title.strip(),
        summary=(payload.summary or "").strip() or None,
        priority=payload.priority,
        opened_by_id=user.id,
        assigned_to_id=payload.assigned_to_id or user.id,
        related_alert_id=payload.related_alert_id,
        related_transaction_id=payload.related_transaction_id,
        status=CaseStatus.OPEN,
    )
    db.add(case)
    db.flush()
    log_audit(
        db,
        request=request,
        actor=user,
        action=AuditAction.CASE_OPENED,
        entity_type="case",
        entity_id=case.id,
        after={
            "title": case.title,
            "priority": case.priority.value,
            "status": case.status.value,
            "subject_user_id": case.subject_user_id,
        },
        extra={"subject_email": subject.email},
    )
    db.commit()
    db.refresh(case)
    return _hydrate(db, case)


@router.patch(
    "/cases/{case_id}",
    response_model=CaseDTO,
    summary="Update a case (status, priority, assignment, content)",
)
def update_case(
    case_id: str,
    payload: CaseUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(AnalystOrAdmin),
) -> CaseDTO:
    case = db.get(CaseFile, case_id)
    if not case:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")

    before = {
        "title": case.title,
        "summary": case.summary,
        "priority": case.priority.value,
        "status": case.status.value,
        "assigned_to_id": case.assigned_to_id,
    }

    if payload.title is not None:
        case.title = payload.title.strip() or case.title
    if payload.summary is not None:
        case.summary = payload.summary.strip() or None
    if payload.priority is not None:
        case.priority = payload.priority
    if payload.assigned_to_id is not None:
        case.assigned_to_id = payload.assigned_to_id or None

    closed_now = False
    reopened = False
    if payload.status is not None and payload.status != case.status:
        if payload.status == CaseStatus.CLOSED:
            closed_now = True
        elif case.status == CaseStatus.CLOSED:
            reopened = True
        case.status = payload.status
        if payload.status == CaseStatus.CLOSED and case.closed_at is None:
            case.closed_at = datetime.now(timezone.utc)
        if payload.status != CaseStatus.CLOSED:
            case.closed_at = None

    after = {
        "title": case.title,
        "summary": case.summary,
        "priority": case.priority.value,
        "status": case.status.value,
        "assigned_to_id": case.assigned_to_id,
    }
    action = (
        AuditAction.CASE_CLOSED if closed_now
        else AuditAction.CASE_OPENED if reopened
        else AuditAction.CASE_UPDATED
    )
    log_audit(
        db,
        request=request,
        actor=user,
        action=action,
        entity_type="case",
        entity_id=case.id,
        before=before,
        after=after,
    )

    db.commit()
    db.refresh(case)
    return _hydrate(db, case)
