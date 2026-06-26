"""Billers catalog — utility/telecom merchants that accept payments."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Enum, Integer, String
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.database.base import Base


class BillerCategory(str, enum.Enum):
    UTILITIES = "utilities"
    TELECOM = "telecom"
    TV = "tv"
    INTERNET = "internet"
    INSURANCE = "insurance"
    OTHER = "other"


class Biller(Base):
    __tablename__ = "billers"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4()),
    )
    code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    category: Mapped[BillerCategory] = mapped_column(
        Enum(BillerCategory, name="biller_category"), nullable=False,
    )
    account_label: Mapped[str] = mapped_column(String(80), nullable=False, default="Account number")
    account_hint: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    logo_url: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    sort_order: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
