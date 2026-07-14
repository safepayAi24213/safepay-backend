"""System info admin endpoint — populates the System Settings page."""

from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.dependencies import require_role
from app.config import settings
from app.database import get_db
from app.models.biller import Biller
from app.models.detection_rule import DetectionRule
from app.models.fraud_alert import FraudAlert
from app.models.transaction import Transaction
from app.models.user import User, UserRole

router = APIRouter()


AdminOnly = require_role(UserRole.ADMIN)


class CountByRole(BaseModel):
    user: int
    analyst: int
    admin: int
    compliance: int


class CountByStatus(BaseModel):
    pending: int
    confirmed: int
    reported: int
    auto_blocked: int


class SystemInfoResponse(BaseModel):
    app_name: str
    environment: str
    api_version: str
    python_version: str
    server_started_at: Optional[datetime]  # informational; null if unknown
    db_url_kind: str  # 'postgres' | 'sqlite' | 'other' — never the full DSN
    debug: bool

    users_by_role: CountByRole
    transactions_total: int
    alerts_total: int
    alerts_by_status: CountByStatus
    billers_active: int
    rules_total: int
    rules_active: int

    bootstrap_admin_email: str  # only the email of the bootstrap account


@router.get(
    "/system/info",
    response_model=SystemInfoResponse,
    summary="System info (admin only) — version, counts, config",
)
def system_info(
    db: Session = Depends(get_db),
    _: User = Depends(AdminOnly),
) -> SystemInfoResponse:
    # ─── User counts per role ───
    role_rows = db.execute(
        select(User.role, func.count(User.id)).group_by(User.role)
    ).all()
    role_counts = {role.value if hasattr(role, "value") else str(role): count for role, count in role_rows}
    counts_role = CountByRole(
        user=role_counts.get("user", 0),
        analyst=role_counts.get("analyst", 0),
        admin=role_counts.get("admin", 0),
        compliance=role_counts.get("compliance", 0),
    )

    # ─── Alerts per status ───
    alert_rows = db.execute(
        select(FraudAlert.status, func.count(FraudAlert.id)).group_by(FraudAlert.status)
    ).all()
    alert_counts = {st.value: c for st, c in alert_rows}
    counts_status = CountByStatus(
        pending=alert_counts.get("pending", 0),
        confirmed=alert_counts.get("confirmed", 0),
        reported=alert_counts.get("reported", 0),
        auto_blocked=alert_counts.get("auto_blocked", 0),
    )

    transactions_total = db.scalar(select(func.count(Transaction.id))) or 0
    alerts_total = db.scalar(select(func.count(FraudAlert.id))) or 0
    billers_active = db.scalar(
        select(func.count(Biller.id)).where(Biller.is_active.is_(True))
    ) or 0
    rules_total = db.scalar(select(func.count(DetectionRule.id))) or 0
    rules_active = db.scalar(
        select(func.count(DetectionRule.id)).where(DetectionRule.is_active.is_(True))
    ) or 0

    db_kind = "other"
    if settings.database_url.startswith("postgres"):
        db_kind = "postgres"
    elif settings.database_url.startswith("sqlite"):
        db_kind = "sqlite"

    return SystemInfoResponse(
        app_name=settings.app_name,
        environment=os.getenv("ENVIRONMENT", "development"),
        api_version="1.0.0",
        python_version=f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        server_started_at=datetime.now(timezone.utc),
        db_url_kind=db_kind,
        debug=bool(settings.debug),
        users_by_role=counts_role,
        transactions_total=transactions_total,
        alerts_total=alerts_total,
        alerts_by_status=counts_status,
        billers_active=billers_active,
        rules_total=rules_total,
        rules_active=rules_active,
        bootstrap_admin_email=os.getenv("BOOTSTRAP_ADMIN_EMAIL", "admin@safepay.app"),
    )
