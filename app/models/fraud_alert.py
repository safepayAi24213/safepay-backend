"""Persisted fraud / risk alerts produced by the risk engine.

One Alert per transaction (medium+ score) or per anomaly event. Users see them
in the Alerts tab and respond with 'yes_me' or 'report_fraud', which feeds the
learning loop (Phase 4).
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any, Optional

from sqlalchemy import (
    DateTime,
    Enum,
    ForeignKey,
    JSON,
    Numeric,
    String,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.database.base import Base


class AlertStatus(str, enum.Enum):
    PENDING = "pending"
    CONFIRMED = "confirmed"   # user said "yes, it was me"
    REPORTED = "reported"     # user said "no, this is fraud"
    AUTO_BLOCKED = "auto_blocked"  # engine blocked before user saw it


class AlertLevel(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    BLOCKED = "blocked"


class FraudAlert(Base):
    __tablename__ = "fraud_alerts"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4()),
    )

    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False, index=True,
    )
    transaction_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("transactions.id"), nullable=True, index=True,
    )

    level: Mapped[AlertLevel] = mapped_column(
        Enum(AlertLevel, name="alert_level"), nullable=False, index=True,
    )
    score: Mapped[Decimal] = mapped_column(Numeric(5, 2), nullable=False)
    confidence: Mapped[Decimal] = mapped_column(Numeric(5, 2), nullable=False)

    # JSON list of {code, label, weight}
    signals: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)

    summary: Mapped[str] = mapped_column(String(255), nullable=False)

    status: Mapped[AlertStatus] = mapped_column(
        Enum(AlertStatus, name="alert_status"),
        nullable=False,
        default=AlertStatus.PENDING,
        index=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True,
    )
    resolved_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )

    def __repr__(self) -> str:
        return (
            f"<FraudAlert id={self.id} level={self.level.value} "
            f"score={self.score} status={self.status.value}>"
        )
