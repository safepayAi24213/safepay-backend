"""Detection rule ORM model — analyst-managed rule-based fraud detection.

A DetectionRule is a simple boolean expression evaluated against a transaction
context. Expressions are stored as plain text and evaluated by the rule engine
(or in the admin UI sandbox for "test rule").
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.database.base import Base


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4()),
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    # category: amount | velocity | location | time | other
    category: Mapped[str] = mapped_column(String(40), nullable=False, default="other")
    # Python-ish boolean expression, e.g.:
    #   amount > 100000
    #   kind == 'send' and amount >= 50000
    #   recipient_phone.startswith('250700')
    expression: Mapped[str] = mapped_column(Text, nullable=False)
    # action: allow | flag | block
    action: Mapped[str] = mapped_column(String(20), nullable=False, default="flag")
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    created_by: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )
