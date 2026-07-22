"""Admin & Analyst (web) endpoints — system-wide visibility.

All routes require role analyst OR admin. Admin-only actions (e.g. promote
user) require role admin.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from app.auth.dependencies import require_role
from app.database import get_db
from app.models.audit_log import AuditAction
from app.models.case_file import CaseFile, CasePriority, CaseStatus
from app.models.fraud_alert import AlertStatus, FraudAlert
from app.models.login_event import LoginEvent
from app.models.transaction import Transaction, TransactionStatus
from app.models.user import User, UserRole, RegistrationStatus, role_value
from app.models.wallet import Wallet
from app.models.role import Role, Permission
from app.services.audit import log_audit
from app.schemas.admin import (
    AdminAlertDTO,
    AdminAlertDetailDTO,
    AdminAlertListResponse,
    AdminLoginEventDTO,
    AdminLoginEventListResponse,
    AdminTransactionDTO,
    AdminTransactionListResponse,
    AdminUserDTO,
    AdminUserListResponse,
    AlertCaseFileResponse,
    AlertDecisionRequest,
    AlertDecisionResponse,
    CaseSubscriberDTO,
    RiskAttributionDTO,
    RiskExplanationResponse,
    OverviewKPIs,
    OverviewResponse,
    SearchResponse,
    SearchResultItem,
    TrendPoint,
)
from app.schemas.transaction import TransactionCreate
from app.schemas.user import UserCreateAdmin
from app.services.risk_engine import score as risk_score
from app.services.security import hash_password
from app.services.super_admin import is_super_admin


def _user_dto(user: User) -> AdminUserDTO:
    """Build an AdminUserDTO with the runtime-computed is_super_admin flag."""
    dto = AdminUserDTO.model_validate(user)
    dto.is_super_admin = is_super_admin(user)
    dto.mfa_enrolled = bool(user.totp_secret) and bool(user.totp_enrolled_at)
    return dto

router = APIRouter()

AnalystOrAdmin = require_role(UserRole.ANALYST, UserRole.ADMIN)
AdminOnly = require_role(UserRole.ADMIN)
# Global search is intentionally permissive — compliance also needs to look
# users / cases up without seeing the same internals as analysts/admins.
AnyStaff = require_role(UserRole.ANALYST, UserRole.ADMIN, UserRole.COMPLIANCE)


# ─── Overview ─────────────────────────────────────────────────────────────


@router.get(
    "/overview",
    response_model=OverviewResponse,
    summary="System-wide KPIs + 14-day trend",
)
def overview(
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
) -> OverviewResponse:
    now = datetime.now(timezone.utc)
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    yesterday_start = today_start - timedelta(days=1)
    fourteen_d = today_start - timedelta(days=13)

    users_total = db.scalar(select(func.count(User.id))) or 0
    users_new_24h = db.scalar(
        select(func.count(User.id)).where(User.created_at >= yesterday_start)
    ) or 0

    transactions_total = db.scalar(select(func.count(Transaction.id))) or 0
    transactions_today = db.scalar(
        select(func.count(Transaction.id)).where(Transaction.created_at >= today_start)
    ) or 0

    volume_today = db.scalar(
        select(func.coalesce(func.sum(Transaction.total), 0))
        .where(Transaction.created_at >= today_start)
        .where(Transaction.status != TransactionStatus.BLOCKED)
    ) or Decimal("0")

    alerts_total = db.scalar(select(func.count(FraudAlert.id))) or 0
    alerts_pending = db.scalar(
        select(func.count(FraudAlert.id)).where(FraudAlert.status == "pending")
    ) or 0

    blocked_today = db.scalar(
        select(func.count(Transaction.id))
        .where(Transaction.created_at >= today_start)
        .where(Transaction.status == TransactionStatus.BLOCKED)
    ) or 0

    # Build 14-day trend — single GROUP BY each, not a 14-iteration loop.
    # (Was 42+ sequential queries; now 2.)
    tx_day = func.date_trunc("day", Transaction.created_at).label("d")
    tx_rows = db.execute(
        select(
            tx_day,
            func.count(Transaction.id),
            func.coalesce(
                func.sum(
                    case(
                        (Transaction.status != TransactionStatus.BLOCKED, Transaction.total),
                        else_=0,
                    )
                ),
                0,
            ),
        )
        .where(Transaction.created_at >= fourteen_d)
        .group_by(tx_day)
    ).all()
    tx_by_day: dict[str, tuple[int, Decimal]] = {}
    for d, count, vol in tx_rows:
        if d is not None:
            tx_by_day[d.strftime("%Y-%m-%d")] = (count or 0, vol or Decimal("0"))

    alert_day = func.date_trunc("day", FraudAlert.created_at).label("d")
    alert_rows = db.execute(
        select(alert_day, func.count(FraudAlert.id))
        .where(FraudAlert.created_at >= fourteen_d)
        .group_by(alert_day)
    ).all()
    alerts_by_day: dict[str, int] = {
        d.strftime("%Y-%m-%d"): count or 0 for d, count in alert_rows if d is not None
    }

    trend: list[TrendPoint] = []
    for i in range(14):
        day = fourteen_d + timedelta(days=i)
        key = day.strftime("%Y-%m-%d")
        tx_count, vol = tx_by_day.get(key, (0, Decimal("0")))
        trend.append(TrendPoint(
            date=key,
            transactions=tx_count,
            alerts=alerts_by_day.get(key, 0),
            volume=vol,
        ))

    return OverviewResponse(
        kpis=OverviewKPIs(
            users_total=users_total,
            users_new_24h=users_new_24h,
            transactions_today=transactions_today,
            transactions_total=transactions_total,
            volume_today=volume_today,
            alerts_pending=alerts_pending,
            alerts_total=alerts_total,
            blocked_today=blocked_today,
        ),
        trend_14d=trend,
    )


# ─── Users ────────────────────────────────────────────────────────────────


@router.get(
    "/users",
    response_model=AdminUserListResponse,
    summary="List all users (admin/analyst)",
)
def list_users(
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
    q: Optional[str] = Query(None, description="Search email / phone / name"),
    role: Optional[str] = None,
    registration_status: Optional[RegistrationStatus] = None,
    is_active: Optional[bool] = Query(None, description="Account active vs suspended"),
    is_verified: Optional[bool] = Query(None, description="KYC verified vs not"),
    sort: str = Query("joined", description="joined | name | status"),
    order: str = Query("desc", description="asc | desc"),
    limit: int = Query(50, le=200),
    offset: int = 0,
) -> AdminUserListResponse:
    stmt = select(User)
    count_stmt = select(func.count(User.id))
    if q:
        like = f"%{q}%"
        cond = or_(User.email.ilike(like), User.phone.ilike(like), User.full_name.ilike(like))
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)
    if role is not None:
        stmt = stmt.where(User.role == role)
        count_stmt = count_stmt.where(User.role == role)
    if registration_status is not None:
        stmt = stmt.where(User.registration_status == registration_status)
        count_stmt = count_stmt.where(User.registration_status == registration_status)
    if is_active is not None:
        stmt = stmt.where(User.is_active == is_active)
        count_stmt = count_stmt.where(User.is_active == is_active)
    if is_verified is not None:
        stmt = stmt.where(User.is_verified == is_verified)
        count_stmt = count_stmt.where(User.is_verified == is_verified)
    total = db.scalar(count_stmt) or 0
    sort_col = {
        "joined": User.created_at,
        "name": User.full_name,
        "status": User.registration_status,
    }.get(sort, User.created_at)
    ordering = sort_col.asc() if order == "asc" else sort_col.desc()
    rows = db.execute(
        stmt.order_by(ordering).limit(limit).offset(offset)
    ).scalars().all()
    return AdminUserListResponse(
        items=[_user_dto(u) for u in rows],
        total=total,
    )


@router.get(
    "/users/{user_id}",
    response_model=AdminUserDTO,
    summary="Get a single user (admin/analyst)",
)
def get_user(
    user_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
) -> AdminUserDTO:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return _user_dto(user)


class StatementTxnDTO(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    reference: str
    created_at: datetime
    kind: str
    recipient_name: str
    recipient_phone: str
    source: str
    amount: Decimal
    fee: Decimal
    total: Decimal
    status: str
    direction: str = "out"  # "out" = sent, "in" = received
    counterparty: str = ""  # who the money went to (out) or came from (in)


class StatementSummary(BaseModel):
    count: int
    total_in: Decimal
    total_out: Decimal
    total_fees: Decimal
    net: Decimal


class StatementSubscriber(BaseModel):
    id: str
    full_name: str
    phone: Optional[str]
    registration_status: str
    is_verified: bool
    national_id: Optional[str] = None
    member_since: datetime


class UserStatementResponse(BaseModel):
    subscriber: StatementSubscriber
    start: datetime
    end: datetime
    transactions: list[StatementTxnDTO]
    summary: StatementSummary


@router.get(
    "/users/{user_id}/statement",
    response_model=UserStatementResponse,
    summary="Account statement for a subscriber over a date range (service desk)",
)
def user_statement(
    user_id: str,
    request: Request,
    start: datetime = Query(..., description="Range start (ISO 8601)"),
    end: datetime = Query(..., description="Range end (ISO 8601)"),
    db: Session = Depends(get_db),
    actor: User = Depends(AnalystOrAdmin),
) -> UserStatementResponse:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    # Statements are only issued for approved (verified) accounts.
    reg = str(getattr(user.registration_status, "value", user.registration_status))
    if reg != RegistrationStatus.approved.value:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Statements are only available for approved accounts.",
        )

    def _dto(t: Transaction, direction: str, counterparty: str) -> StatementTxnDTO:
        dto = StatementTxnDTO.model_validate(t)
        dto.direction = direction
        dto.counterparty = counterparty
        return dto

    # Sent (money out).
    sent_rows = db.execute(
        select(Transaction).where(
            Transaction.sender_id == user_id,
            Transaction.created_at >= start,
            Transaction.created_at < end,
        )
    ).scalars().all()

    # Received (money in) — transactions whose recipient phone matches this
    # subscriber (match on the last 9 digits so +250… and 0… both hit).
    digits = "".join(c for c in (user.phone or "") if c.isdigit())
    last9 = digits[-9:] if len(digits) >= 9 else digits
    recv_rows: list[Transaction] = []
    if last9:
        recv_rows = db.execute(
            select(Transaction).where(
                Transaction.recipient_phone.like(f"%{last9}%"),
                Transaction.sender_id != user_id,
                Transaction.created_at >= start,
                Transaction.created_at < end,
            )
        ).scalars().all()

    # Look up sender names for the received rows (counterparty).
    sender_ids = {t.sender_id for t in recv_rows}
    sender_map: dict[str, str] = {}
    if sender_ids:
        sender_map = {
            sid: name
            for sid, name in db.execute(
                select(User.id, User.full_name).where(User.id.in_(sender_ids))
            ).all()
        }

    txns = [_dto(t, "out", t.recipient_name) for t in sent_rows]
    txns += [_dto(t, "in", sender_map.get(t.sender_id, "Unknown")) for t in recv_rows]
    txns.sort(key=lambda d: d.created_at)

    total_out = sum((t.total for t in sent_rows), Decimal(0))
    total_in = sum((t.amount for t in recv_rows), Decimal(0))
    summary = StatementSummary(
        count=len(txns),
        total_in=total_in,
        total_out=total_out,
        total_fees=sum((t.fee for t in sent_rows), Decimal(0)),
        net=total_in - total_out,
    )

    # A statement is a data export — log who generated it, for whom, and the range.
    log_audit(
        db,
        request=request,
        actor=actor,
        action=AuditAction.REPORT_GENERATED,
        entity_type="user",
        entity_id=user_id,
        extra={"kind": "account_statement", "start": start.isoformat(), "end": end.isoformat(), "count": len(txns)},
    )
    db.commit()

    return UserStatementResponse(
        subscriber=StatementSubscriber(
            id=user.id,
            full_name=user.full_name,
            phone=user.phone,
            registration_status=str(getattr(user.registration_status, "value", user.registration_status)),
            is_verified=user.is_verified,
            national_id=user.national_id,
            member_since=user.created_at,
        ),
        start=start,
        end=end,
        transactions=txns,
        summary=summary,
    )


@router.post(
    "/users",
    response_model=AdminUserDTO,
    status_code=status.HTTP_201_CREATED,
    summary="Create a staff user (analyst / admin / compliance) — admin only",
)
def create_user(
    payload: UserCreateAdmin,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(AdminOnly),
) -> AdminUserDTO:
    # Only the super admin (bootstrap account) can mint other admins.
    # Regular admins are restricted to analyst + compliance to prevent lateral
    # privilege escalation.
    if payload.role == UserRole.ADMIN and not is_super_admin(actor):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the super admin can create another admin account.",
        )
    # Mobile users (role=user) must register through /auth/register so the
    # onboarding flow runs correctly — block silent creation here.
    if payload.role == UserRole.USER:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Mobile (user) accounts must self-register via the app.",
        )

    # Reject duplicate email or phone before we hit the DB constraint so the
    # error message is user-friendly.
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email already exists.",
        )
    if payload.phone and db.query(User).filter(User.phone == payload.phone).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this phone already exists.",
        )

    user = User(
        email=payload.email,
        full_name=payload.full_name.strip(),
        phone=(payload.phone or None),
        national_id=(payload.national_id or None),
        hashed_password=hash_password(payload.password),
        role=payload.role,
        # Staff accounts created here are immediately usable; mobile users
        # would normally start unverified, but the admin-creation flow is the
        # "manually onboarded" path so trust the actor.
        is_verified=payload.role != UserRole.USER,
    )
    db.add(user)
    db.flush()
    log_audit(
        db,
        request=request,
        actor=actor,
        action=AuditAction.USER_ROLE_CHANGED,  # treat creation as "set initial role"
        entity_type="user",
        entity_id=user.id,
        after={"email": user.email, "role": user.role.value if hasattr(user.role, "value") else str(user.role), "is_active": user.is_active},
        extra={"created": True, "by_email": actor.email},
    )
    db.commit()
    db.refresh(user)
    return _user_dto(user)


@router.post(
    "/users/{user_id}/role",
    response_model=AdminUserDTO,
    summary="Change a user's role (admin only)",
)
def change_role(
    user_id: str,
    new_role: UserRole,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(AdminOnly),
) -> AdminUserDTO:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    # Guard: the super admin's role cannot be changed (recovery lockout).
    if is_super_admin(user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="The super admin's role is locked — rotate via BOOTSTRAP_ADMIN_EMAIL instead.",
        )
    # Guard: only the super admin can grant admin to anyone.
    if new_role == UserRole.ADMIN and not is_super_admin(actor):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the super admin can promote a user to admin.",
        )
    # Guard: admins are not allowed to demote each other. A regular admin
    # downgrading another admin would also be a privilege manoeuvre — keep it
    # to the super admin too.
    if role_value(user.role) == UserRole.ADMIN.value and not is_super_admin(actor):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the super admin can change another admin's role.",
        )

    old_role = user.role
    user.role = new_role
    log_audit(
        db,
        request=request,
        actor=actor,
        action=AuditAction.USER_ROLE_CHANGED,
        entity_type="user",
        entity_id=user.id,
        before={"role": old_role.value if hasattr(old_role, "value") else (str(old_role) if old_role else None)},
        after={"role": new_role.value if hasattr(new_role, "value") else str(new_role)},
        extra={"target_email": user.email},
    )
    db.commit()
    db.refresh(user)
    return _user_dto(user)


@router.post(
    "/users/{user_id}/activate",
    response_model=AdminUserDTO,
    summary="Activate or disable a user account",
)
def set_active(
    user_id: str,
    is_active: bool,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(AdminOnly),
) -> AdminUserDTO:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    # Guard: the super admin can never be disabled — otherwise nobody can
    # restore admin access without a database edit.
    if is_super_admin(user) and not is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="The super admin cannot be disabled.",
        )
    # Guard: a user cannot disable themselves — easy way to lock yourself out.
    if user.id == actor.id and not is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot disable your own account.",
        )
    # Guard: only the super admin can disable another admin.
    if role_value(user.role) == UserRole.ADMIN.value and not is_super_admin(actor) and not is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the super admin can disable another admin.",
        )

    old_active = user.is_active
    user.is_active = is_active
    log_audit(
        db,
        request=request,
        actor=actor,
        action=AuditAction.USER_ACTIVATED if is_active else AuditAction.USER_DEACTIVATED,
        entity_type="user",
        entity_id=user.id,
        before={"is_active": old_active},
        after={"is_active": is_active},
        extra={"target_email": user.email},
    )
    db.commit()
    db.refresh(user)
    return _user_dto(user)


# ─── Transactions ─────────────────────────────────────────────────────────


@router.get(
    "/transactions",
    response_model=AdminTransactionListResponse,
    summary="System-wide transactions (filterable)",
)
def list_transactions(
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
    risk_level: Optional[str] = None,
    status_filter: Optional[str] = Query(None, alias="status"),
    kind: Optional[str] = None,
    q: Optional[str] = Query(None, description="Search recipient / reference"),
    date_from: Optional[date] = Query(None, description="Start date (YYYY-MM-DD)"),
    date_to: Optional[date] = Query(None, description="End date (YYYY-MM-DD)"),
    limit: int = Query(50, le=200),
    offset: int = 0,
) -> AdminTransactionListResponse:
    from datetime import date

    stmt = select(Transaction)
    count_stmt = select(func.count(Transaction.id))
    if risk_level:
        stmt = stmt.where(Transaction.risk_level == risk_level)
        count_stmt = count_stmt.where(Transaction.risk_level == risk_level)
    if status_filter:
        stmt = stmt.where(Transaction.status == status_filter)
        count_stmt = count_stmt.where(Transaction.status == status_filter)
    if kind:
        stmt = stmt.where(Transaction.kind == kind)
        count_stmt = count_stmt.where(Transaction.kind == kind)
    if date_from:
        start_dt = datetime.combine(date_from, datetime.min.time(), tzinfo=timezone.utc)
        stmt = stmt.where(Transaction.created_at >= start_dt)
        count_stmt = count_stmt.where(Transaction.created_at >= start_dt)
    if date_to:
        end_dt = datetime.combine(date_to, datetime.max.time(), tzinfo=timezone.utc)
        stmt = stmt.where(Transaction.created_at <= end_dt)
        count_stmt = count_stmt.where(Transaction.created_at <= end_dt)
    if q:
        like = f"%{q}%"
        cond = or_(
            Transaction.recipient_name.ilike(like),
            Transaction.recipient_phone.ilike(like),
            Transaction.reference.ilike(like),
        )
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)
    total = db.scalar(count_stmt) or 0
    rows = db.execute(
        stmt.order_by(Transaction.created_at.desc()).limit(limit).offset(offset)
    ).scalars().all()
    sender_ids = {t.sender_id for t in rows}
    sender_map: dict[str, str] = {}
    if sender_ids:
        sender_rows = db.execute(
            select(User.id, User.full_name).where(User.id.in_(sender_ids))
        ).all()
        sender_map = {sid: name for sid, name in sender_rows}

    items: list[AdminTransactionDTO] = []
    for t in rows:
        dto = AdminTransactionDTO.model_validate(t)
        dto.sender_name = sender_map.get(t.sender_id)
        items.append(dto)
    return AdminTransactionListResponse(items=items, total=total)


# ─── Alerts ───────────────────────────────────────────────────────────────


@router.get(
    "/alerts",
    response_model=AdminAlertListResponse,
    summary="System-wide fraud alerts",
)
def list_alerts(
    db: Session = Depends(get_db),
    user: User = Depends(AnalystOrAdmin),
    status_filter: Optional[str] = Query(None, alias="status"),
    level: Optional[str] = None,
    mine: bool = Query(False, description="When true, only alerts on transactions the caller sent"),
    start: Optional[datetime] = Query(None, description="Range start (ISO 8601)"),
    end: Optional[datetime] = Query(None, description="Range end (ISO 8601)"),
    limit: int = Query(50, le=200),
    offset: int = 0,
) -> AdminAlertListResponse:
    stmt = select(FraudAlert)
    count_stmt = select(func.count(FraudAlert.id))
    if status_filter:
        stmt = stmt.where(FraudAlert.status == status_filter)
        count_stmt = count_stmt.where(FraudAlert.status == status_filter)
    if level:
        stmt = stmt.where(FraudAlert.level == level)
        count_stmt = count_stmt.where(FraudAlert.level == level)
    if start is not None:
        stmt = stmt.where(FraudAlert.created_at >= start)
        count_stmt = count_stmt.where(FraudAlert.created_at >= start)
    if end is not None:
        stmt = stmt.where(FraudAlert.created_at < end)
        count_stmt = count_stmt.where(FraudAlert.created_at < end)
    if mine:
        # Scope to alerts where the caller is the subscriber the alert is about.
        # (As the case-files feature lands we'll add an assignee_id and prefer it
        # here when set.)
        stmt = stmt.where(FraudAlert.user_id == user.id)
        count_stmt = count_stmt.where(FraudAlert.user_id == user.id)
    total = db.scalar(count_stmt) or 0
    rows = db.execute(
        stmt.order_by(FraudAlert.created_at.desc()).limit(limit).offset(offset)
    ).scalars().all()

    user_ids = {a.user_id for a in rows}
    user_map: dict[str, tuple[str | None, str | None, str | None]] = {}
    if user_ids:
        user_rows = db.execute(
            select(User.id, User.email, User.full_name, User.phone).where(User.id.in_(user_ids))
        ).all()
        user_map = {uid: (email, name, phone) for uid, email, name, phone in user_rows}

    items: list[AdminAlertDTO] = []
    for a in rows:
        dto = AdminAlertDTO.model_validate(a)
        email, name, phone = user_map.get(a.user_id, (None, None, None))
        dto.user_email = email
        dto.user_name = name
        dto.user_phone = phone
        items.append(dto)
    return AdminAlertListResponse(items=items, total=total)


def _txn_dto(db: Session, txn: Transaction) -> AdminTransactionDTO:
    dto = AdminTransactionDTO.model_validate(txn)
    sender = db.get(User, txn.sender_id)
    dto.sender_name = sender.full_name if sender else None
    return dto


@router.get(
    "/alerts/{alert_id}",
    response_model=AlertCaseFileResponse,
    summary="Alert detail / case file — everything needed to make a decision",
)
def alert_case_file(
    alert_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
) -> AlertCaseFileResponse:
    alert = db.get(FraudAlert, alert_id)
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    subscriber_user = db.get(User, alert.user_id)
    if not subscriber_user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subscriber not found")

    # Subscriber risk context
    total_tx = db.scalar(
        select(func.count(Transaction.id)).where(Transaction.sender_id == subscriber_user.id)
    ) or 0
    total_al = db.scalar(
        select(func.count(FraudAlert.id)).where(FraudAlert.user_id == subscriber_user.id)
    ) or 0
    prior_fraud = db.scalar(
        select(func.count(FraudAlert.id)).where(
            FraudAlert.user_id == subscriber_user.id,
            FraudAlert.status == AlertStatus.REPORTED,
        )
    ) or 0

    subscriber = CaseSubscriberDTO.model_validate(subscriber_user)
    subscriber.total_transactions = int(total_tx)
    subscriber.total_alerts = int(total_al)
    subscriber.prior_fraud_reports = int(prior_fraud)

    # Triggering transaction
    txn_dto = None
    if alert.transaction_id:
        txn = db.get(Transaction, alert.transaction_id)
        if txn:
            txn_dto = _txn_dto(db, txn)

    # Subscriber's recent transactions
    recent = db.execute(
        select(Transaction)
        .where(Transaction.sender_id == subscriber_user.id)
        .order_by(Transaction.created_at.desc())
        .limit(6)
    ).scalars().all()
    recent_dtos = [_txn_dto(db, t) for t in recent]

    # Prior alerts on the same subscriber (excluding this one)
    prior = db.execute(
        select(FraudAlert)
        .where(FraudAlert.user_id == subscriber_user.id, FraudAlert.id != alert.id)
        .order_by(FraudAlert.created_at.desc())
        .limit(8)
    ).scalars().all()
    prior_dtos = []
    for a in prior:
        d = AdminAlertDTO.model_validate(a)
        d.user_email = subscriber_user.email
        prior_dtos.append(d)

    alert_dto = AdminAlertDetailDTO.model_validate(alert)
    alert_dto.user_email = subscriber_user.email

    return AlertCaseFileResponse(
        alert=alert_dto,
        subscriber=subscriber,
        transaction=txn_dto,
        recent_transactions=recent_dtos,
        prior_alerts=prior_dtos,
    )


@router.post(
    "/alerts/{alert_id}/decision",
    response_model=AlertDecisionResponse,
    summary="Analyst decision: confirm fraud, release the hold, or escalate",
)
def alert_decision(
    alert_id: str,
    payload: AlertDecisionRequest,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(AnalystOrAdmin),
) -> AlertDecisionResponse:
    alert = db.get(FraudAlert, alert_id)
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    now = datetime.now(timezone.utc)
    before_status = str(alert.status.value if hasattr(alert.status, "value") else alert.status)
    case_id: Optional[str] = None

    if payload.action == "confirm_fraud":
        alert.status = AlertStatus.REPORTED
        alert.resolved_at = now
        message = "Marked as confirmed fraud."
    elif payload.action == "release":
        alert.status = AlertStatus.CONFIRMED
        alert.resolved_at = now
        message = "Hold released — transaction cleared as legitimate."
    else:  # escalate
        new_case = CaseFile(
            subject_user_id=alert.user_id,
            title=f"Escalated alert: {alert.summary[:160]}",
            summary=payload.note,
            status=CaseStatus.ESCALATED,
            priority=CasePriority.HIGH,
            opened_by_id=actor.id,
            related_alert_id=alert.id,
            related_transaction_id=alert.transaction_id,
        )
        db.add(new_case)
        db.flush()
        case_id = new_case.id
        message = "Escalated to a senior officer — a case file has been opened."

    if payload.action == "escalate":
        log_audit(
            db, request=request, actor=actor, action=AuditAction.CASE_OPENED,
            entity_type="case", entity_id=case_id,
            extra={"alert_id": alert.id, "note": payload.note},
        )
    else:
        log_audit(
            db, request=request, actor=actor, action=AuditAction.ALERT_STATUS_CHANGED,
            entity_type="alert", entity_id=alert.id,
            before={"status": before_status},
            after={"status": alert.status.value, "action": payload.action},
            extra={"note": payload.note},
        )

    db.commit()
    db.refresh(alert)

    dto = AdminAlertDetailDTO.model_validate(alert)
    sub = db.get(User, alert.user_id)
    dto.user_email = sub.email if sub else None
    return AlertDecisionResponse(alert=dto, case_id=case_id, message=message)


# ─── Risk score explanation ────────────────────────────────────────────────


@router.get(
    "/risk/explain/{txn_id}",
    response_model=RiskExplanationResponse,
    summary="Transparent feature attributions for a scored transaction",
)
def explain_transaction(
    txn_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
) -> RiskExplanationResponse:
    txn = db.get(Transaction, txn_id)
    if not txn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Transaction not found")
    sender = db.get(User, txn.sender_id)
    if not sender:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sender not found")

    # Re-run the (pure, side-effect-free) scorer to recover the attributions.
    payload = TransactionCreate(
        kind=txn.kind,
        recipient_name=txn.recipient_name,
        recipient_phone=txn.recipient_phone,
        destination_label=txn.destination_label,
        source=txn.source,
        amount=txn.amount,
        note=txn.note,
    )
    decision = risk_score(db, sender, payload)
    signals = sorted(decision.signals, key=lambda s: s.weight, reverse=True)

    return RiskExplanationResponse(
        transaction=_txn_dto(db, txn),
        level=decision.level.value,
        score=float(decision.score),
        confidence=float(decision.confidence),
        summary=decision.summary,
        rule_score=float(decision.rule_score) if decision.rule_score is not None else None,
        ml_probability=float(decision.ml_probability) if decision.ml_probability is not None else None,
        signals=[
            RiskAttributionDTO(code=s.code, label=s.label, weight=float(s.weight)) for s in signals
        ],
    )


# ─── Login events ─────────────────────────────────────────────────────────


@router.get(
    "/login-events",
    response_model=AdminLoginEventListResponse,
    summary="System-wide login event audit",
)
def list_login_events(
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
    status_filter: Optional[str] = Query(None, alias="status"),
    limit: int = Query(100, le=500),
    offset: int = 0,
) -> AdminLoginEventListResponse:
    stmt = select(LoginEvent)
    count_stmt = select(func.count(LoginEvent.id))
    if status_filter:
        stmt = stmt.where(LoginEvent.status == status_filter)
        count_stmt = count_stmt.where(LoginEvent.status == status_filter)
    total = db.scalar(count_stmt) or 0
    rows = db.execute(
        stmt.order_by(LoginEvent.created_at.desc()).limit(limit).offset(offset)
    ).scalars().all()

    user_ids = {e.user_id for e in rows if e.user_id}
    user_map: dict[str, str] = {}
    if user_ids:
        user_rows = db.execute(
            select(User.id, User.email).where(User.id.in_(user_ids))
        ).all()
        user_map = {uid: email for uid, email in user_rows}

    items: list[AdminLoginEventDTO] = []
    for e in rows:
        dto = AdminLoginEventDTO.model_validate(e)
        dto.user_email = user_map.get(e.user_id) if e.user_id else None
        items.append(dto)
    return AdminLoginEventListResponse(items=items, total=total)


# ─── Global search ───────────────────────────────────────────────────────


@router.get(
    "/search",
    response_model=SearchResponse,
    summary="Global search across users, transactions, alerts",
)
def search(
    q: str = Query("", min_length=0, max_length=120),
    limit_per_kind: int = Query(5, ge=1, le=20),
    db: Session = Depends(get_db),
    _: User = Depends(AnyStaff),
) -> SearchResponse:
    needle = q.strip()
    if len(needle) < 2:
        return SearchResponse(query=needle, results=[], counts={"user": 0, "transaction": 0, "alert": 0})

    like = f"%{needle}%"
    results: list[SearchResultItem] = []

    # ── Users ──
    user_rows = db.execute(
        select(User)
        .where(
            or_(
                User.email.ilike(like),
                User.phone.ilike(like),
                User.full_name.ilike(like),
            )
        )
        .order_by(User.created_at.desc())
        .limit(limit_per_kind)
    ).scalars().all()
    for u in user_rows:
        results.append(SearchResultItem(
            kind="user",
            id=u.id,
            label=u.full_name,
            detail=f"{u.email}{(' · ' + u.phone) if u.phone else ''}",
            href=f"/users?q={u.email}",
        ))

    # ── Transactions ──
    txn_rows = db.execute(
        select(Transaction)
        .where(
            or_(
                Transaction.reference.ilike(like),
                Transaction.recipient_name.ilike(like),
                Transaction.recipient_phone.ilike(like),
            )
        )
        .order_by(Transaction.created_at.desc())
        .limit(limit_per_kind)
    ).scalars().all()
    for t in txn_rows:
        amount = float(t.total) if t.total is not None else 0.0
        results.append(SearchResultItem(
            kind="transaction",
            id=t.id,
            label=f"{t.recipient_name} · RWF {amount:,.0f}",
            detail=f"{t.reference} · {t.recipient_phone}",
            href=f"/transactions?q={t.reference}",
        ))

    # ── Alerts ──
    alert_rows = db.execute(
        select(FraudAlert)
        .where(FraudAlert.summary.ilike(like))
        .order_by(FraudAlert.created_at.desc())
        .limit(limit_per_kind)
    ).scalars().all()
    for a in alert_rows:
        results.append(SearchResultItem(
            kind="alert",
            id=a.id,
            label=a.summary,
            detail=f"{a.level} · score {float(a.score):.0f}",
            href=f"/alerts?level={a.level}",
        ))

    counts = {
        "user": sum(1 for r in results if r.kind == "user"),
        "transaction": sum(1 for r in results if r.kind == "transaction"),
        "alert": sum(1 for r in results if r.kind == "alert"),
    }
    return SearchResponse(query=needle, results=results, counts=counts)


# ─── Geographic fraud map ──────────────────────────────────────────────────
class GeoPoint(BaseModel):
    latitude: float
    longitude: float
    count: int
    fraud_count: int
    total_amount: float


class GeoResponse(BaseModel):
    points: list[GeoPoint]
    total: int


@router.get(
    "/analytics/geo",
    response_model=GeoResponse,
    summary="Transaction locations clustered (~11 km cells) for the fraud heat map",
)
def analytics_geo(
    db: Session = Depends(get_db),
    _: User = Depends(AnyStaff),
    start: Optional[datetime] = Query(None, description="Range start (ISO 8601)"),
    end: Optional[datetime] = Query(None, description="Range end (ISO 8601)"),
) -> GeoResponse:
    # Cluster to 1-decimal cells (~11 km) so nearby transactions group together.
    lat = func.round(Transaction.latitude, 1)
    lng = func.round(Transaction.longitude, 1)
    fraud = func.sum(
        case((Transaction.risk_level.in_(["high", "blocked"]), 1), else_=0)
    )
    stmt = (
        select(
            lat.label("lat"),
            lng.label("lng"),
            func.count(Transaction.id),
            fraud,
            func.coalesce(func.sum(Transaction.amount), 0),
        )
        .where(Transaction.latitude.isnot(None))
        .where(Transaction.longitude.isnot(None))
        .group_by(lat, lng)
    )
    if start is not None:
        stmt = stmt.where(Transaction.created_at >= start)
    if end is not None:
        stmt = stmt.where(Transaction.created_at < end)
    rows = db.execute(stmt).all()

    points = [
        GeoPoint(
            latitude=float(r[0]),
            longitude=float(r[1]),
            count=int(r[2]),
            fraud_count=int(r[3] or 0),
            total_amount=float(r[4] or 0),
        )
        for r in rows
    ]
    return GeoResponse(points=points, total=sum(p.count for p in points))


class SourceVolume(BaseModel):
    source: str
    volume: Decimal


class PeriodSummaryResponse(BaseModel):
    start: datetime
    end: datetime
    transactions: int
    volume: Decimal
    alerts: int
    high_risk: int
    new_users: int
    flagged_rate: float
    # Period-scoped breakdowns for the dashboard visuals.
    risk_dist: dict[str, int]
    alerts_by_level: dict[str, int]
    source_mix: list[SourceVolume]


@router.get(
    "/analytics/period-summary",
    response_model=PeriodSummaryResponse,
    summary="KPI summary + breakdowns for a date range (dashboard period filter)",
)
def period_summary(
    start: datetime = Query(..., description="Range start, inclusive (ISO 8601)"),
    end: datetime = Query(..., description="Range end, exclusive (ISO 8601)"),
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
) -> PeriodSummaryResponse:
    tx_range = (Transaction.created_at >= start) & (Transaction.created_at < end)
    al_range = (FraudAlert.created_at >= start) & (FraudAlert.created_at < end)

    transactions = db.scalar(select(func.count(Transaction.id)).where(tx_range)) or 0
    volume = db.scalar(
        select(func.coalesce(func.sum(Transaction.amount), 0)).where(tx_range)
    ) or 0
    alerts = db.scalar(select(func.count(FraudAlert.id)).where(al_range)) or 0
    high_risk = db.scalar(
        select(func.count(FraudAlert.id)).where(
            al_range, FraudAlert.level.in_(["high", "blocked"])
        )
    ) or 0
    new_users = db.scalar(
        select(func.count(User.id)).where(
            User.created_at >= start, User.created_at < end
        )
    ) or 0
    flagged_rate = round((alerts / transactions) * 100, 1) if transactions else 0.0

    levels = ["low", "medium", "high", "blocked"]

    # Transactions by risk level (in range).
    risk_dist = {lvl: 0 for lvl in levels}
    for lvl, cnt in db.execute(
        select(Transaction.risk_level, func.count(Transaction.id))
        .where(tx_range, Transaction.risk_level.isnot(None))
        .group_by(Transaction.risk_level)
    ).all():
        if lvl in risk_dist:
            risk_dist[lvl] = int(cnt)

    # Alerts by severity (in range).
    alerts_by_level = {lvl: 0 for lvl in levels}
    for lvl, cnt in db.execute(
        select(FraudAlert.level, func.count(FraudAlert.id))
        .where(al_range)
        .group_by(FraudAlert.level)
    ).all():
        key = lvl.value if hasattr(lvl, "value") else str(lvl)
        if key in alerts_by_level:
            alerts_by_level[key] = int(cnt)

    # Volume by source (in range), largest first.
    source_mix = [
        SourceVolume(source=str(src), volume=Decimal(vol or 0))
        for src, vol in db.execute(
            select(Transaction.source, func.coalesce(func.sum(Transaction.amount), 0))
            .where(tx_range)
            .group_by(Transaction.source)
            .order_by(func.coalesce(func.sum(Transaction.amount), 0).desc())
        ).all()
    ]

    return PeriodSummaryResponse(
        start=start,
        end=end,
        transactions=int(transactions),
        volume=Decimal(volume),
        alerts=int(alerts),
        high_risk=int(high_risk),
        new_users=int(new_users),
        flagged_rate=flagged_rate,
        risk_dist=risk_dist,
        alerts_by_level=alerts_by_level,
        source_mix=source_mix,
    )


class SeriesPoint(BaseModel):
    bucket: datetime
    transactions: int
    alerts: int
    volume: Decimal


class PeriodSeriesResponse(BaseModel):
    bucket: str  # "hour" | "day"
    points: list[SeriesPoint]


@router.get(
    "/analytics/period-series",
    response_model=PeriodSeriesResponse,
    summary="Transactions/alerts time-series for a date range (dashboard trend)",
)
def period_series(
    start: datetime = Query(..., description="Range start (ISO 8601)"),
    end: datetime = Query(..., description="Range end (ISO 8601)"),
    bucket: str = Query("day", description="'hour' or 'day'"),
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
) -> PeriodSeriesResponse:
    unit = "hour" if bucket == "hour" else "day"
    step = timedelta(hours=1) if unit == "hour" else timedelta(days=1)

    def key(dt: datetime) -> datetime:
        dt = dt.astimezone(timezone.utc)
        if unit == "hour":
            return dt.replace(minute=0, second=0, microsecond=0)
        return dt.replace(hour=0, minute=0, second=0, microsecond=0)

    # Bucket in Python (from raw timestamps) so the axis keys always align.
    tx_map: dict[datetime, tuple[int, Decimal]] = {}
    for created_at, amount in db.execute(
        select(Transaction.created_at, Transaction.amount).where(
            Transaction.created_at >= start, Transaction.created_at < end
        )
    ).all():
        k = key(created_at)
        cnt, vol = tx_map.get(k, (0, Decimal(0)))
        tx_map[k] = (cnt + 1, vol + Decimal(amount or 0))

    al_map: dict[datetime, int] = {}
    for (created_at,) in db.execute(
        select(FraudAlert.created_at).where(
            FraudAlert.created_at >= start, FraudAlert.created_at < end
        )
    ).all():
        k = key(created_at)
        al_map[k] = al_map.get(k, 0) + 1

    # Continuous axis from the truncated start to end.
    points: list[SeriesPoint] = []
    cur = key(start)
    guard = 0
    while cur < end and guard < 1500:
        cnt, vol = tx_map.get(cur, (0, Decimal(0)))
        points.append(
            SeriesPoint(bucket=cur, transactions=cnt, alerts=al_map.get(cur, 0), volume=vol)
        )
        cur = cur + step
        guard += 1

    return PeriodSeriesResponse(bucket=unit, points=points)


# ─── User Approvals & Reject ──────────────────────────────────────────────────

class RejectUserRequest(BaseModel):
    rejection_reason: str = Field(..., min_length=1, max_length=500)


@router.post(
    "/users/{user_id}/approve",
    response_model=AdminUserDTO,
    summary="Approve a user's mobile registration (admin only)",
)
def approve_user(
    user_id: str,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(AdminOnly),
) -> AdminUserDTO:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    user.registration_status = RegistrationStatus.approved
    user.is_verified = True
    user.rejection_reason = None

    log_audit(
        db,
        request=request,
        actor=actor,
        action=AuditAction.USER_ROLE_CHANGED,
        entity_type="user",
        entity_id=user.id,
        after={"registration_status": "approved"},
        extra={"target_email": user.email},
    )
    db.commit()
    db.refresh(user)
    return _user_dto(user)


@router.post(
    "/users/credit-by-phone",
    summary="Add money to a user's wallet by phone number (admin only)",
)
def credit_by_phone(
    phone: str,
    amount: Decimal = Decimal("5000"),
    db: Session = Depends(get_db),
    actor: User = Depends(AdminOnly),
) -> dict:
    user = db.query(User).filter(User.phone == phone.strip()).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No user found with phone {phone}",
        )

    wallets = db.execute(
        select(Wallet).where(Wallet.user_id == user.id)
    ).scalars().all()

    if not wallets:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="This user has no linked wallet yet. Ask them to link a money account first.",
        )

    credited = []
    for wallet in wallets:
        wallet.balance += amount
        credited.append({
            "source": wallet.source.value,
            "new_balance": float(wallet.balance),
        })

    db.commit()

    return {
        "phone": phone,
        "full_name": user.full_name,
        "amount_credited": float(amount),
        "currency": "RWF",
        "wallets": credited,
    }


@router.post(
    "/users/{user_id}/reject",
    response_model=AdminUserDTO,
    summary="Reject a user's mobile registration (admin only)",
)
def reject_user(
    user_id: str,
    payload: RejectUserRequest,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(AdminOnly),
) -> AdminUserDTO:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    user.registration_status = RegistrationStatus.rejected
    user.rejection_reason = payload.rejection_reason.strip()

    log_audit(
        db,
        request=request,
        actor=actor,
        action=AuditAction.USER_ROLE_CHANGED,
        entity_type="user",
        entity_id=user.id,
        after={"registration_status": "rejected", "rejection_reason": user.rejection_reason},
        extra={"target_email": user.email},
    )
    db.commit()
    db.refresh(user)
    return _user_dto(user)


# ─── Custom Role Management (RBAC) ──────────────────────────────────────────

class RoleCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=50)
    description: Optional[str] = Field(default=None, max_length=255)
    permissions: list[str] = []


class RoleResponse(BaseModel):
    id: str
    name: str
    description: Optional[str] = None
    permissions: list[str] = []


def _role_dto(role: Role) -> RoleResponse:
    return RoleResponse(
        id=role.id,
        name=role.name,
        description=role.description,
        permissions=[p.name for p in role.permissions]
    )


@router.get(
    "/roles",
    response_model=list[RoleResponse],
    summary="List all roles (admin only)",
)
def list_roles(
    db: Session = Depends(get_db),
    _: User = Depends(AdminOnly),
) -> list[RoleResponse]:
    roles = db.execute(select(Role)).scalars().all()
    return [_role_dto(r) for r in roles]


@router.post(
    "/roles",
    response_model=RoleResponse,
    summary="Create a custom role (admin only)",
)
def create_custom_role(
    payload: RoleCreate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(AdminOnly),
) -> RoleResponse:
    name_clean = payload.name.strip().lower()
    existing = db.execute(select(Role).where(Role.name == name_clean)).scalars().first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A role with this name already exists"
        )

    role = Role(name=name_clean, description=payload.description)
    db.add(role)
    db.flush()

    if payload.permissions:
        perms = db.execute(
            select(Permission).where(Permission.name.in_(payload.permissions))
        ).scalars().all()
        role.permissions = perms

    log_audit(
        db,
        request=request,
        actor=actor,
        action=AuditAction.USER_ROLE_CHANGED,
        entity_type="role",
        entity_id=role.id,
        after={"name": role.name, "permissions": [p.name for p in role.permissions]},
    )
    db.commit()
    db.refresh(role)
    return _role_dto(role)


@router.get(
    "/permissions",
    response_model=list[str],
    summary="List all available system permissions (admin only)",
)
def list_permissions_endpoint(
    db: Session = Depends(get_db),
    _: User = Depends(AdminOnly),
) -> list[str]:
    perms = db.execute(select(Permission)).scalars().all()
    return [p.name for p in perms]


@router.get(
    "/roles/{role_id}",
    response_model=RoleResponse,
    summary="Get a specific role details (admin only)",
)
def get_role(
    role_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(AdminOnly),
) -> RoleResponse:
    role = db.execute(select(Role).where(Role.id == role_id)).scalars().first()
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")
    return _role_dto(role)


@router.put(
    "/roles/{role_id}",
    response_model=RoleResponse,
    summary="Update a role (admin only)",
)
def update_role(
    role_id: str,
    payload: RoleCreate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(AdminOnly),
) -> RoleResponse:
    role = db.execute(select(Role).where(Role.id == role_id)).scalars().first()
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")
    
    system_roles = ["admin", "analyst", "compliance", "user"]
    name_clean = payload.name.strip().lower()
    if role.name in system_roles and name_clean != role.name:
        raise HTTPException(
            status_code=403,
            detail=f"System-reserved role '{role.name}' cannot be renamed."
        )
        
    name_clean = payload.name.strip().lower()
    if name_clean != role.name:
        existing = db.execute(select(Role).where(Role.name == name_clean)).scalars().first()
        if existing:
            raise HTTPException(
                status_code=409,
                detail="A role with this name already exists"
            )
        role.name = name_clean
        
    role.description = payload.description
    
    if payload.permissions is not None:
        perms = db.execute(
            select(Permission).where(Permission.name.in_(payload.permissions))
        ).scalars().all()
        role.permissions = perms
        
    log_audit(
        db,
        request=request,
        actor=actor,
        action=AuditAction.USER_ROLE_CHANGED,
        entity_type="role",
        entity_id=role.id,
        after={"name": role.name, "permissions": [p.name for p in role.permissions]},
    )
    db.commit()
    db.refresh(role)
    return _role_dto(role)


@router.delete(
    "/roles/{role_id}",
    summary="Delete a custom role (admin only)",
)
def delete_role(
    role_id: str,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(AdminOnly),
):
    role = db.execute(select(Role).where(Role.id == role_id)).scalars().first()
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")
        
    system_roles = ["admin", "analyst", "compliance", "user"]
    if role.name in system_roles:
        raise HTTPException(
            status_code=403,
            detail=f"System-reserved role '{role.name}' cannot be deleted."
        )
        
    assigned_users = db.execute(select(User).where(User.role == role.name)).scalars().first()
    if assigned_users:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot delete role '{role.name}' because it is assigned to one or more staff members."
        )
        
    log_audit(
        db,
        request=request,
        actor=actor,
        action=AuditAction.USER_ROLE_CHANGED,
        entity_type="role",
        entity_id=role.id,
        before={"name": role.name, "permissions": [p.name for p in role.permissions]},
    )
    
    role.permissions = []
    db.delete(role)
    db.commit()
    return {"success": True, "message": f"Role '{role.name}' deleted successfully."}
