"""Singleton table holding the risk engine's runtime configuration.

There is only ever one row (id=1). It mirrors the defaults declared in
`app.services.anomaly_detectors` and `app.services.risk_engine` so the
analyst dashboard can tweak thresholds and signal weights without a
redeploy. When the row is missing, the GET endpoint synthesises a
response from the in-code defaults.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, Integer, JSON
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.database.base import Base


class RiskConfig(Base):
    __tablename__ = "risk_config"

    # We pin id=1 — only one row exists at any time.
    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)

    # { "low": 0, "medium": 30, "high": 60, "blocked": 90 }
    thresholds: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict,
    )

    # { "blocklist": 100, "very_large_amount": 45, ... }
    weights: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    def __repr__(self) -> str:
        return f"<RiskConfig id={self.id} updated_at={self.updated_at}>"
