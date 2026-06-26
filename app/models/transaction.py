"""Transaction ORM model.

A Transaction is a single outgoing payment from a SafePay user — either a
peer-to-peer send or a bill payment. Recipients may or may not be SafePay
users themselves (so we store free-form name + phone in addition to a nullable
recipient_user_id FK for cases where they are).

Money is stored as Numeric(18, 2) regardless of currency. RWF amounts will
have .00 decimals in practice.
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from decimal import Decimal
from typing import Optional

from sqlalchemy import (
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Numeric,
    String,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.database.base import Base


class TransactionKind(str, enum.Enum):
    SEND = "send"
    BILL = "bill"


class MoneySource(str, enum.Enum):
    MTN_MOMO = "MTN MoMo"
    AIRTEL_MONEY = "Airtel Money"


class TransactionStatus(str, enum.Enum):
    PENDING = "pending"
    COMPLETED = "completed"
    FAILED = "failed"
    BLOCKED = "blocked"
    QUEUED = "queued"


class Transaction(Base):
    __tablename__ = "transactions"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    reference: Mapped[str] = mapped_column(
        String(32), unique=True, index=True, nullable=False,
        default=lambda: f"SP-{uuid.uuid4().hex[:8].upper()}",
    )

    sender_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False, index=True,
    )

    kind: Mapped[TransactionKind] = mapped_column(
        Enum(TransactionKind, name="transaction_kind"),
        nullable=False,
        default=TransactionKind.SEND,
        index=True,
    )

    # Destination: free-form to support non-SafePay recipients + bill billers.
    recipient_name: Mapped[str] = mapped_column(String(120), nullable=False)
    recipient_phone: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    destination_label: Mapped[Optional[str]] = mapped_column(
        String(40), nullable=True,
        # "Phone" for sends, "Meter number" / "Decoder number" etc. for bills
    )

    # If the recipient is a registered SafePay user, link them for future
    # behavioural-graph analytics. Nullable since most recipients won't be.
    recipient_user_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True, index=True,
    )

    source: Mapped[MoneySource] = mapped_column(
        Enum(MoneySource, name="money_source"),
        nullable=False,
    )

    amount: Mapped[Decimal] = mapped_column(Numeric(18, 2), nullable=False)
    fee: Mapped[Decimal] = mapped_column(Numeric(18, 2), nullable=False, default=Decimal("0"))
    total: Mapped[Decimal] = mapped_column(Numeric(18, 2), nullable=False)

    note: Mapped[Optional[str]] = mapped_column(String(160), nullable=True)

    status: Mapped[TransactionStatus] = mapped_column(
        Enum(TransactionStatus, name="transaction_status"),
        nullable=False,
        default=TransactionStatus.PENDING,
        index=True,
    )

    # Populated by the risk-scoring engine in Phase 3 (nullable for now).
    risk_score: Mapped[Optional[Decimal]] = mapped_column(Numeric(5, 2), nullable=True)
    risk_level: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)

    # Contextual location at the time of the transaction (sent by the mobile
    # app with consent). Used for location-mismatch fraud detection + geo views.
    latitude: Mapped[Optional[Decimal]] = mapped_column(Numeric(9, 6), nullable=True)
    longitude: Mapped[Optional[Decimal]] = mapped_column(Numeric(9, 6), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(),
        onupdate=func.now(), nullable=False,
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )

    # Relationships
    sender = relationship("User", foreign_keys=[sender_id], backref="sent_transactions")
    recipient_user = relationship("User", foreign_keys=[recipient_user_id])

    __table_args__ = (
        Index("ix_transactions_sender_created", "sender_id", "created_at"),
    )

    def __repr__(self) -> str:
        return (
            f"<Transaction id={self.id} ref={self.reference} "
            f"amount={self.amount} {self.kind.value} {self.status.value}>"
        )
