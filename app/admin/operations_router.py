"""Operations & Bandwidth admin endpoints.

Surfaces aggregate platform health: API liveness, ML model status, transaction
throughput in the last 60m / 24h, alert counts, and a per-minute time series
that the web dashboard uses as a low-bandwidth "edge throughput" proxy.

All routes are gated to analyst/admin via require_role.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.dependencies import require_role
from app.database import get_db
from app.models.fraud_alert import FraudAlert
from app.models.money_account import MoneyAccount
from app.models.transaction import Transaction, TransactionStatus
from app.models.user import User, UserRole
from app.services.ml_scorer import get_ml_scorer

router = APIRouter()

AnalystOrAdmin = require_role(UserRole.ANALYST, UserRole.ADMIN)

# Re-derive default path constants in a manner that does not couple us to
# private module attributes.
_MODEL_PATH_ENV = "SAFEPAY_RISK_MODEL_PATH"
_DEFAULT_MODEL_PATH = "app/risk_scoring/models/risk_v1.joblib"


# ─── Schemas ──────────────────────────────────────────────────────────────


class ThroughputPoint(BaseModel):
    minute: str  # ISO timestamp of the bucket start (UTC)
    transactions: int


class OperationsHealth(BaseModel):
    api_ok: bool
    ml_loaded: bool
    model_version: Optional[str]
    txn_count_60m: int
    txn_count_24h: int
    alerts_count_24h: int
    blocked_count_24h: int
    avg_txns_per_min_last_60m: float
    active_accounts: int
    server_time: str
    throughput_60m: list[ThroughputPoint]


# ─── Helpers ──────────────────────────────────────────────────────────────


def _resolve_model_version() -> Optional[str]:
    """Best-effort identifier for the loaded model file.

    Returns the basename without the .joblib extension if the file exists,
    otherwise None.
    """
    path = os.environ.get(_MODEL_PATH_ENV, _DEFAULT_MODEL_PATH)
    if not os.path.exists(path):
        return None
    base = os.path.basename(path)
    if base.endswith(".joblib"):
        base = base[: -len(".joblib")]
    return base or None


# ─── Routes ───────────────────────────────────────────────────────────────


@router.get(
    "/operations/health",
    response_model=OperationsHealth,
    summary="Aggregated platform health, throughput and ML status",
)
def operations_health(
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
) -> OperationsHealth:
    now = datetime.now(timezone.utc)
    sixty_min_ago = now - timedelta(minutes=60)
    twenty_four_h_ago = now - timedelta(hours=24)

    txn_count_60m = db.scalar(
        select(func.count(Transaction.id)).where(Transaction.created_at >= sixty_min_ago)
    ) or 0
    txn_count_24h = db.scalar(
        select(func.count(Transaction.id)).where(Transaction.created_at >= twenty_four_h_ago)
    ) or 0
    alerts_count_24h = db.scalar(
        select(func.count(FraudAlert.id)).where(FraudAlert.created_at >= twenty_four_h_ago)
    ) or 0
    blocked_count_24h = db.scalar(
        select(func.count(Transaction.id))
        .where(Transaction.created_at >= twenty_four_h_ago)
        .where(Transaction.status == TransactionStatus.BLOCKED)
    ) or 0
    active_accounts = db.scalar(select(func.count(MoneyAccount.id))) or 0

    # Per-minute throughput bucket for the last 60 minutes. Done in Python so
    # we don't need DB-specific date_trunc — this is at most a few thousand
    # rows on the demo dataset.
    rows = db.execute(
        select(Transaction.created_at).where(Transaction.created_at >= sixty_min_ago)
    ).all()
    buckets: dict[str, int] = {}
    for i in range(60):
        bucket_start = (sixty_min_ago + timedelta(minutes=i)).replace(
            second=0, microsecond=0
        )
        buckets[bucket_start.isoformat()] = 0
    for (ts,) in rows:
        if ts is None:
            continue
        # Normalize naive datetimes to UTC so we can bucket consistently.
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        key = ts.replace(second=0, microsecond=0).isoformat()
        if key in buckets:
            buckets[key] += 1

    throughput_60m = [
        ThroughputPoint(minute=k, transactions=v)
        for k, v in sorted(buckets.items())
    ]
    avg_txns_per_min = round(txn_count_60m / 60.0, 2) if txn_count_60m else 0.0

    scorer = get_ml_scorer()

    return OperationsHealth(
        api_ok=True,
        ml_loaded=scorer.is_available(),
        model_version=_resolve_model_version(),
        txn_count_60m=txn_count_60m,
        txn_count_24h=txn_count_24h,
        alerts_count_24h=alerts_count_24h,
        blocked_count_24h=blocked_count_24h,
        avg_txns_per_min_last_60m=avg_txns_per_min,
        active_accounts=active_accounts,
        server_time=now.isoformat(),
        throughput_60m=throughput_60m,
    )
