"""Per-user behavioural profile — rolling stats used by the risk engine."""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any, Optional

from sqlalchemy import DateTime, ForeignKey, Integer, JSON, Numeric, String
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.database.base import Base


class BehavioralProfile(Base):
    """One row per user. Updated incrementally as their transactions complete.

    `common_hours`, `common_recipients`, `frequent_billers` are JSON to keep the
    schema simple while we iterate; if these get big we'll move them to side
    tables.
    """

    __tablename__ = "behavioral_profiles"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4()),
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False, unique=True, index=True,
    )

    # Aggregates over completed sends
    num_transactions: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_amount: Mapped[Decimal] = mapped_column(
        Numeric(18, 2), nullable=False, default=Decimal("0"),
    )
    avg_amount: Mapped[Decimal] = mapped_column(
        Numeric(18, 2), nullable=False, default=Decimal("0"),
    )
    max_amount: Mapped[Decimal] = mapped_column(
        Numeric(18, 2), nullable=False, default=Decimal("0"),
    )

    # Behaviour fingerprints
    common_hours: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    common_recipients: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    frequent_billers: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    # Risk-relevant counters
    flagged_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    blocked_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    last_transaction_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )

    # Usual location — a running centroid of where the user transacts, used for
    # location-mismatch detection. Updated incrementally as locations arrive.
    home_latitude: Mapped[Optional[Decimal]] = mapped_column(Numeric(9, 6), nullable=True)
    home_longitude: Mapped[Optional[Decimal]] = mapped_column(Numeric(9, 6), nullable=True)
    location_samples: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    def __repr__(self) -> str:
        return (
            f"<BehavioralProfile user={self.user_id} "
            f"n={self.num_transactions} avg={self.avg_amount}>"
        )
