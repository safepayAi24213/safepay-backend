"""Anomaly Detection endpoints — operational/analyst view over FraudAlert.

Extends the alerts list with per-signal-code aggregations and a feedback
endpoint that lets an analyst mark an alert as a false positive (flips status
to 'confirmed' and writes a FraudFeedback row).

All routes require analyst OR admin role.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.dependencies import require_role
from app.database import get_db
from app.models.fraud_alert import AlertStatus, FraudAlert
from app.models.fraud_feedback import FraudFeedback
from app.models.user import User, UserRole
from app.schemas.admin import AdminAlertDTO

router = APIRouter()

AnalystOrAdmin = require_role(UserRole.ANALYST, UserRole.ADMIN)


# ─── Schemas ──────────────────────────────────────────────────────────────


class AnomalyListResponse(BaseModel):
    items: list[AdminAlertDTO]
    total: int
    by_code: dict[str, int]
    rule_count: int
    ml_count: int


class FalsePositiveRequest(BaseModel):
    note: Optional[str] = None


class FalsePositiveResponse(BaseModel):
    alert_id: str
    feedback_id: str
    new_status: str
    recorded_at: datetime


# ─── Helpers ──────────────────────────────────────────────────────────────


# Signal codes the engine emits when an ML model contributes to the score.
# An alert with any of these signals is treated as "ML-blended"; otherwise
# it's considered rule-based only.
ML_SIGNAL_CODES: frozenset[str] = frozenset({
    "ml_high_risk",
    "ml_medium_risk",
    "ml_anomaly",
    "ml_blend",
    "ml_probability",
    "model_alert",
})


def _signal_codes(alert: FraudAlert) -> list[str]:
    """Extract list of signal `code` strings from the alert JSON column."""
    raw: Any = alert.signals or []
    codes: list[str] = []
    if isinstance(raw, list):
        for entry in raw:
            if isinstance(entry, dict):
                code = entry.get("code")
                if isinstance(code, str) and code:
                    codes.append(code)
    return codes


def _is_ml_blended(codes: list[str]) -> bool:
    return any(c in ML_SIGNAL_CODES for c in codes)


# ─── Routes ───────────────────────────────────────────────────────────────


@router.get(
    "/anomalies",
    response_model=AnomalyListResponse,
    summary="Real-time anomaly feed with per-signal-code aggregations",
)
def list_anomalies(
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
    status_filter: Optional[str] = Query(None, alias="status"),
    level: Optional[str] = None,
    mode: Optional[str] = Query(
        None,
        description="'rule' = alerts with no ML signal codes, 'ml' = alerts with at least one ML signal code",
    ),
    limit: int = Query(100, le=500),
    offset: int = 0,
) -> AnomalyListResponse:
    stmt = select(FraudAlert)
    count_stmt = select(func.count(FraudAlert.id))
    if status_filter:
        stmt = stmt.where(FraudAlert.status == status_filter)
        count_stmt = count_stmt.where(FraudAlert.status == status_filter)
    if level:
        stmt = stmt.where(FraudAlert.level == level)
        count_stmt = count_stmt.where(FraudAlert.level == level)

    # We over-fetch a bit before mode filtering (mode is in JSON, so we filter
    # in Python). For the dashboard's live feed this is fine — analysts cap at
    # a few hundred recent alerts.
    fetch_limit = max(limit * 4, 200) if mode else limit
    rows = db.execute(
        stmt.order_by(FraudAlert.created_at.desc()).limit(fetch_limit).offset(offset)
    ).scalars().all()

    # Per-signal-code counts and rule/ml split — always computed from the full
    # filtered-by-status/level pool the analyst is looking at (pre-mode-filter).
    by_code: dict[str, int] = {}
    rule_count = 0
    ml_count = 0
    for a in rows:
        codes = _signal_codes(a)
        for c in codes:
            by_code[c] = by_code.get(c, 0) + 1
        if _is_ml_blended(codes):
            ml_count += 1
        else:
            rule_count += 1

    if mode == "ml":
        rows = [a for a in rows if _is_ml_blended(_signal_codes(a))]
    elif mode == "rule":
        rows = [a for a in rows if not _is_ml_blended(_signal_codes(a))]

    rows = rows[:limit]

    from app.models.user import User as _U

    user_ids = {a.user_id for a in rows}
    user_map: dict[str, str] = {}
    if user_ids:
        user_rows = db.execute(
            select(_U.id, _U.email).where(_U.id.in_(user_ids))
        ).all()
        user_map = {uid: email for uid, email in user_rows}

    total = db.scalar(count_stmt) or 0

    items: list[AdminAlertDTO] = []
    for a in rows:
        dto = AdminAlertDTO.model_validate(a)
        dto.user_email = user_map.get(a.user_id)
        items.append(dto)

    return AnomalyListResponse(
        items=items,
        total=total,
        by_code=by_code,
        rule_count=rule_count,
        ml_count=ml_count,
    )


@router.post(
    "/anomalies/{alert_id}/false-positive",
    response_model=FalsePositiveResponse,
    summary="Mark an alert as a false positive and record analyst feedback",
)
def mark_false_positive(
    alert_id: str,
    payload: Optional[FalsePositiveRequest] = None,
    db: Session = Depends(get_db),
    user: User = Depends(AnalystOrAdmin),
) -> FalsePositiveResponse:
    alert = db.get(FraudAlert, alert_id)
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found"
        )

    alert.status = AlertStatus.CONFIRMED
    alert.resolved_at = datetime.now(timezone.utc)

    feedback = FraudFeedback(
        alert_id=alert.id,
        kind="false_positive",
        recorded_by=user.id,
        note=(payload.note if payload else None),
    )
    db.add(feedback)
    db.commit()
    db.refresh(feedback)

    return FalsePositiveResponse(
        alert_id=alert.id,
        feedback_id=feedback.id,
        new_status=alert.status.value,
        recorded_at=feedback.created_at,
    )
