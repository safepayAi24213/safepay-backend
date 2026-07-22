"""Admin behavioural profile viewer.

Wraps the per-user BehavioralProfile (rolling stats consumed by the risk
engine) with a derived confidence_score and the user's most recent
transactions so analysts can spot deviations.
"""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.dependencies import require_role
from app.database import get_db
from app.models.transaction import Transaction
from app.models.user import User, UserRole
from app.services.behavioral import get_or_create_profile

router = APIRouter()

AnalystOrAdmin = require_role(UserRole.ANALYST, UserRole.ADMIN)

# Confidence reaches 1.0 after the user accumulates this many transactions.
_CONFIDENCE_SATURATION = 20


# ─── Schemas ──────────────────────────────────────────────────────────────


class ProfileUserSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: Optional[str] = None
    full_name: str
    phone: Optional[str] = None
    role: UserRole
    is_active: bool
    is_verified: bool
    created_at: datetime


class ProfileTransactionDTO(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    reference: str
    kind: str
    recipient_name: str
    recipient_phone: str
    source: str
    amount: Decimal
    fee: Decimal
    total: Decimal
    status: str
    risk_score: Optional[Decimal] = None
    risk_level: Optional[str] = None
    created_at: datetime


class BehavioralProfileDTO(BaseModel):
    """Wraps the BehavioralProfile row plus a derived confidence_score
    (0..1, saturating after 20 transactions) and the user's last 20 txns.
    """

    user: ProfileUserSummary

    num_transactions: int
    total_amount: Decimal
    avg_amount: Decimal
    max_amount: Decimal

    common_hours: dict[str, Any] = Field(default_factory=dict)
    common_recipients: dict[str, Any] = Field(default_factory=dict)
    frequent_billers: dict[str, Any] = Field(default_factory=dict)

    flagged_count: int
    blocked_count: int

    last_transaction_at: Optional[datetime] = None
    updated_at: datetime

    confidence_score: float = Field(
        ..., ge=0, le=1,
        description="min(1, num_transactions / 20)",
    )
    recent_transactions: list[ProfileTransactionDTO]


# ─── Routes ───────────────────────────────────────────────────────────────


@router.get(
    "/profiles/{user_id}",
    response_model=BehavioralProfileDTO,
    summary="Behavioural profile for a given user (analyst/admin)",
)
def get_profile(
    user_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
    recent_limit: int = Query(20, ge=1, le=100),
) -> BehavioralProfileDTO:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    profile = get_or_create_profile(db, user)

    confidence = min(
        1.0,
        (profile.num_transactions or 0) / float(_CONFIDENCE_SATURATION),
    )

    recent_rows = db.execute(
        select(Transaction)
        .where(Transaction.sender_id == user.id)
        .order_by(Transaction.created_at.desc())
        .limit(recent_limit)
    ).scalars().all()

    return BehavioralProfileDTO(
        user=ProfileUserSummary.model_validate(user),
        num_transactions=profile.num_transactions or 0,
        total_amount=profile.total_amount or Decimal("0"),
        avg_amount=profile.avg_amount or Decimal("0"),
        max_amount=profile.max_amount or Decimal("0"),
        common_hours=dict(profile.common_hours or {}),
        common_recipients=dict(profile.common_recipients or {}),
        frequent_billers=dict(profile.frequent_billers or {}),
        flagged_count=profile.flagged_count or 0,
        blocked_count=profile.blocked_count or 0,
        last_transaction_at=profile.last_transaction_at,
        updated_at=profile.updated_at,
        confidence_score=round(confidence, 4),
        recent_transactions=[
            ProfileTransactionDTO.model_validate(t) for t in recent_rows
        ],
    )
