"""Feedback & Learning admin endpoints.

Module 10 of the SafePayAI admin web dashboard: surfaces the feedback loop
(confirmed fraud cases vs false positives), exposes ML model version metadata,
and lets admins trigger a (currently stubbed) retraining run.

All routes require analyst+ for read endpoints; retraining is admin-only.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.dependencies import require_role
from app.database import get_db
from app.models.fraud_alert import AlertStatus, FraudAlert
from app.models.user import User, UserRole
from app.services.ml_scorer import get_ml_scorer

router = APIRouter()

AnalystOrAdmin = require_role(UserRole.ANALYST, UserRole.ADMIN)
AdminOnly = require_role(UserRole.ADMIN)


# ─── In-memory retraining state (resets on process restart) ────────────────
# Real retraining lives elsewhere; this counter only exists so the UI has a
# truthful piece of state to show after the user hits the button.

_retrain_state: dict[str, Any] = {
    "version_counter": 1,
    "current_version": "v1",
    "last_triggered_at": None,
    "last_triggered_by": None,
    "trigger_count": 0,
}


# ─── Schemas ───────────────────────────────────────────────────────────────


class FeedbackAlertDTO(BaseModel):
    id: str
    user_id: str
    user_email: Optional[str] = None
    transaction_id: Optional[str] = None
    level: str
    score: str
    confidence: str
    summary: str
    status: str
    created_at: str
    resolved_at: Optional[str] = None


class FeedbackCasesResponse(BaseModel):
    reported: list[FeedbackAlertDTO]
    confirmed: list[FeedbackAlertDTO]
    reported_total: int
    confirmed_total: int


class ProgressPoint(BaseModel):
    date: str
    reported_count: int
    confirmed_count: int


class ProgressResponse(BaseModel):
    series: list[ProgressPoint]
    reported_total: int
    confirmed_total: int


class ModelVersion(BaseModel):
    version: str
    is_current: bool
    loaded: bool
    trained_at: Optional[str] = None
    note: str


class VersionsResponse(BaseModel):
    current_version: str
    ml_loaded: bool
    versions: list[ModelVersion]
    trigger_count: int
    last_triggered_at: Optional[str] = None


class RetrainResponse(BaseModel):
    triggered: bool
    version: str
    triggered_at: str
    trigger_count: int
    note: str


class MarkFraudRequest(BaseModel):
    alert_id: str


# ─── Helpers ───────────────────────────────────────────────────────────────


def _serialize(alert: FraudAlert, email_map: dict[str, str]) -> FeedbackAlertDTO:
    return FeedbackAlertDTO(
        id=alert.id,
        user_id=alert.user_id,
        user_email=email_map.get(alert.user_id),
        transaction_id=alert.transaction_id,
        level=alert.level.value if hasattr(alert.level, "value") else str(alert.level),
        score=str(alert.score),
        confidence=str(alert.confidence),
        summary=alert.summary,
        status=alert.status.value if hasattr(alert.status, "value") else str(alert.status),
        created_at=alert.created_at.isoformat() if alert.created_at else "",
        resolved_at=alert.resolved_at.isoformat() if alert.resolved_at else None,
    )


def _email_map(db: Session, alerts: list[FraudAlert]) -> dict[str, str]:
    ids = {a.user_id for a in alerts if a.user_id}
    if not ids:
        return {}
    rows = db.execute(select(User.id, User.email).where(User.id.in_(ids))).all()
    return {uid: email for uid, email in rows}


# ─── Endpoints ─────────────────────────────────────────────────────────────


@router.get(
    "/feedback/cases",
    response_model=FeedbackCasesResponse,
    summary="Confirmed-fraud and false-positive alert feeds",
)
def feedback_cases(
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
) -> FeedbackCasesResponse:
    reported_rows = db.execute(
        select(FraudAlert)
        .where(FraudAlert.status == AlertStatus.REPORTED)
        .order_by(FraudAlert.created_at.desc())
        .limit(50)
    ).scalars().all()

    confirmed_rows = db.execute(
        select(FraudAlert)
        .where(FraudAlert.status == AlertStatus.CONFIRMED)
        .order_by(FraudAlert.created_at.desc())
        .limit(50)
    ).scalars().all()

    reported_total = db.scalar(
        select(func.count(FraudAlert.id)).where(FraudAlert.status == AlertStatus.REPORTED)
    ) or 0
    confirmed_total = db.scalar(
        select(func.count(FraudAlert.id)).where(FraudAlert.status == AlertStatus.CONFIRMED)
    ) or 0

    email_map = _email_map(db, list(reported_rows) + list(confirmed_rows))

    return FeedbackCasesResponse(
        reported=[_serialize(a, email_map) for a in reported_rows],
        confirmed=[_serialize(a, email_map) for a in confirmed_rows],
        reported_total=reported_total,
        confirmed_total=confirmed_total,
    )


@router.post(
    "/feedback/mark-fraud",
    response_model=FeedbackAlertDTO,
    summary="Manually flag an alert as confirmed fraud (status=reported)",
)
def mark_alert_as_fraud(
    payload: MarkFraudRequest,
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
) -> FeedbackAlertDTO:
    alert = db.get(FraudAlert, payload.alert_id)
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found",
        )
    alert.status = AlertStatus.REPORTED
    alert.resolved_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(alert)
    email_map = _email_map(db, [alert])
    return _serialize(alert, email_map)


@router.get(
    "/feedback/progress",
    response_model=ProgressResponse,
    summary="14-day daily counts of reported vs confirmed alerts",
)
def feedback_progress(
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
) -> ProgressResponse:
    now = datetime.now(timezone.utc)
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    start = today_start - timedelta(days=13)

    series: list[ProgressPoint] = []
    total_reported = 0
    total_confirmed = 0

    for i in range(14):
        day = start + timedelta(days=i)
        next_day = day + timedelta(days=1)
        reported_n = db.scalar(
            select(func.count(FraudAlert.id))
            .where(FraudAlert.status == AlertStatus.REPORTED)
            .where(FraudAlert.created_at >= day)
            .where(FraudAlert.created_at < next_day)
        ) or 0
        confirmed_n = db.scalar(
            select(func.count(FraudAlert.id))
            .where(FraudAlert.status == AlertStatus.CONFIRMED)
            .where(FraudAlert.created_at >= day)
            .where(FraudAlert.created_at < next_day)
        ) or 0
        total_reported += reported_n
        total_confirmed += confirmed_n
        series.append(
            ProgressPoint(
                date=day.strftime("%Y-%m-%d"),
                reported_count=reported_n,
                confirmed_count=confirmed_n,
            )
        )

    return ProgressResponse(
        series=series,
        reported_total=total_reported,
        confirmed_total=total_confirmed,
    )


@router.get(
    "/feedback/versions",
    response_model=VersionsResponse,
    summary="Model version metadata (read-only)",
)
def feedback_versions(
    _: User = Depends(AnalystOrAdmin),
) -> VersionsResponse:
    scorer = get_ml_scorer()
    loaded = scorer.is_available()
    current = str(_retrain_state.get("current_version") or "v1")
    counter = int(_retrain_state.get("version_counter") or 1)
    last_triggered = _retrain_state.get("last_triggered_at")

    versions: list[ModelVersion] = []
    # Always show the baseline v1 first
    versions.append(
        ModelVersion(
            version="v1",
            is_current=(current == "v1"),
            loaded=loaded,
            trained_at=None,
            note="Baseline rule-engine + initial ML scorer",
        )
    )

    # Add any subsequent retrained versions in chronological order
    last_note = str(_retrain_state.get("last_note") or "Retrained model artifact")
    for n in range(2, counter + 1):
        version = f"v{n}"
        is_cur = current == version
        versions.append(
            ModelVersion(
                version=version,
                is_current=is_cur,
                loaded=is_cur and loaded,
                trained_at=last_triggered if is_cur else None,
                note=last_note if is_cur else "Retrained model artifact",
            )
        )

    return VersionsResponse(
        current_version=current,
        ml_loaded=loaded,
        versions=versions,
        trigger_count=int(_retrain_state.get("trigger_count") or 0),
        last_triggered_at=last_triggered,
    )


@router.post(
    "/feedback/retrain",
    response_model=RetrainResponse,
    summary="Trigger a real retraining run (admin only)",
)
def feedback_retrain(
    db: Session = Depends(get_db),
    user: User = Depends(AdminOnly),
) -> RetrainResponse:
    next_counter = int(_retrain_state.get("version_counter") or 1) + 1
    try:
        from app.services.training import retrain as run_retrain

        result = run_retrain(db, triggered_by=user.email, version_counter=next_counter)
    except ImportError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Training dependencies unavailable: {exc}. "
            "Install scikit-learn + joblib in the backend venv.",
        )

    _retrain_state["version_counter"] = next_counter
    _retrain_state["current_version"] = result.version
    _retrain_state["last_triggered_at"] = result.trained_at
    _retrain_state["last_triggered_by"] = user.email
    _retrain_state["trigger_count"] = int(_retrain_state.get("trigger_count") or 0) + 1
    _retrain_state["last_note"] = result.note
    _retrain_state["last_metrics"] = result.metrics

    return RetrainResponse(
        triggered=True,
        version=result.version,
        triggered_at=result.trained_at,
        trigger_count=int(_retrain_state["trigger_count"]),
        note=result.note,
    )
