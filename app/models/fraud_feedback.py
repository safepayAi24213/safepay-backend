"""Analyst feedback on fraud alerts (false-positive / true-positive labels).

Lightweight audit row created when an analyst marks an alert from the anomaly
feed as a false positive (or, in future, another feedback kind). Feeds the
learning loop so the engine can re-weight signals over time.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.database.base import Base


class FraudFeedback(Base):
    __tablename__ = "fraud_feedback"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4()),
    )

    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("fraud_alerts.id"), nullable=False, index=True,
    )

    # "false_positive" today; extensible (e.g. "true_positive", "needs_review").
    kind: Mapped[str] = mapped_column(String(40), nullable=False, default="false_positive")

    recorded_by: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True, index=True,
    )

    note: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True,
    )

    def __repr__(self) -> str:
        return f"<FraudFeedback id={self.id} alert={self.alert_id} kind={self.kind}>"
