"""User-facing fraud / risk alerts."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user
from app.database import get_db
from app.models.fraud_alert import AlertStatus, FraudAlert
from app.models.user import User
from app.schemas.risk import (
    AlertRespondRequest,
    AlertRespondResponse,
    FraudAlertListResponse,
    FraudAlertResponse,
)

router = APIRouter()


@router.get(
    "/alerts",
    response_model=FraudAlertListResponse,
    summary="List the current user's fraud alerts",
)
def list_alerts(
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    status_: str | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> FraudAlertListResponse:
    base = select(FraudAlert).where(FraudAlert.user_id == user.id)
    if status_:
        base = base.where(FraudAlert.status == status_)

    items = (
        db.execute(base.order_by(FraudAlert.created_at.desc()).limit(limit).offset(offset))
        .scalars()
        .all()
    )

    total = db.execute(
        select(func.count(FraudAlert.id)).where(FraudAlert.user_id == user.id)
    ).scalar_one()
    pending = db.execute(
        select(func.count(FraudAlert.id))
        .where(FraudAlert.user_id == user.id)
        .where(FraudAlert.status == AlertStatus.PENDING)
    ).scalar_one()

    return FraudAlertListResponse(
        items=[FraudAlertResponse.model_validate(i) for i in items],
        total=int(total or 0),
        pending_count=int(pending or 0),
    )


@router.post(
    "/alerts/{alert_id}/respond",
    response_model=AlertRespondResponse,
    summary='User responds to an alert ("yes_me" or "report_fraud")',
)
def respond_alert(
    alert_id: str,
    payload: AlertRespondRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> AlertRespondResponse:
    alert = db.get(FraudAlert, alert_id)
    if not alert or alert.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    if alert.status != AlertStatus.PENDING:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Alert already resolved"
        )

    now = datetime.now(timezone.utc)
    if payload.response == "yes_me":
        alert.status = AlertStatus.CONFIRMED
    else:  # report_fraud
        alert.status = AlertStatus.REPORTED
        # TODO: when account-freeze is wired server-side, honour payload.freeze_account

    alert.resolved_at = now
    db.commit()
    db.refresh(alert)

    return AlertRespondResponse(id=alert.id, status=alert.status, resolved_at=alert.resolved_at)
