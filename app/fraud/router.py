"""User-facing fraud / risk alerts."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user
from app.database import SessionLocal, get_db
from app.models.fraud_alert import AlertStatus, FraudAlert
from app.models.transaction import Transaction
from app.models.user import User
from app.schemas.risk import (
    AlertRespondRequest,
    AlertRespondResponse,
    FraudAlertListResponse,
    FraudAlertResponse,
)

router = APIRouter()


def _maybe_retrain_background(user_id: str) -> None:
    """Called in a background task after an alert response is recorded.

    Opens its own DB session so it doesn't race with the already-closed request
    session. If retraining fires, it saves a new model and hot-reloads it.
    """
    from app.services.adaptive_trainer import maybe_retrain

    with SessionLocal() as db:
        maybe_retrain(db, triggered_by=f"user-feedback/{user_id}")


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

    # Attach the flagged transaction's details so each alert shows what it is
    # about (amount + recipient), fetched in one batched query.
    txn_ids = [i.transaction_id for i in items if i.transaction_id]
    txn_map: dict[str, Transaction] = {}
    if txn_ids:
        txn_map = {
            t.id: t
            for t in db.execute(
                select(Transaction).where(Transaction.id.in_(txn_ids))
            ).scalars().all()
        }

    payload = []
    for i in items:
        dto = FraudAlertResponse.model_validate(i)
        t = txn_map.get(i.transaction_id) if i.transaction_id else None
        if t is not None:
            dto.amount = t.amount
            dto.recipient_name = t.recipient_name
            dto.recipient_phone = t.recipient_phone
        payload.append(dto)

    return FraudAlertListResponse(
        items=payload,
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
    background_tasks: BackgroundTasks,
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

    # Each resolved alert adds a labeled sample to the training pool.
    # Check threshold in the background so the user response is not delayed.
    background_tasks.add_task(_maybe_retrain_background, user.id)

    return AlertRespondResponse(id=alert.id, status=alert.status, resolved_at=alert.resolved_at)
