"""Linked mobile-money account (MTN MoMo / Airtel Money).

A user can link one or more accounts. This is the record of the link itself;
the actual balance lives on the `wallets` table (mirroring the provider).
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    DateTime,
    Enum,
    ForeignKey,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.database.base import Base
from app.models.transaction import MoneySource


class MoneyAccount(Base):
    __tablename__ = "money_accounts"
    __table_args__ = (
        UniqueConstraint(
            "user_id", "source", "account_number",
            name="uq_money_accounts_user_source_account",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4()),
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False, index=True,
    )
    source: Mapped[MoneySource] = mapped_column(
        Enum(MoneySource, name="money_source"), nullable=False,
    )
    account_number: Mapped[str] = mapped_column(String(40), nullable=False)
    label: Mapped[str] = mapped_column(String(80), nullable=False)

    linked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
