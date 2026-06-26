"""Pydantic schemas for the transactions module."""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.transaction import (
    MoneySource,
    TransactionKind,
    TransactionStatus,
)

# Min / max single transaction amount (RWF)
MIN_AMOUNT = Decimal("1")
MAX_AMOUNT = Decimal("5000000")


class TransactionCreate(BaseModel):
    """Request body for POST /transactions.

    Server derives: sender (from JWT), fee, total, reference, status, timestamps.
    """

    kind: TransactionKind = TransactionKind.SEND
    recipient_name: str = Field(min_length=1, max_length=120)
    recipient_phone: str = Field(min_length=4, max_length=40)
    destination_label: Optional[str] = Field(default=None, max_length=40)
    source: MoneySource
    amount: Decimal = Field(gt=0)
    note: Optional[str] = Field(default=None, max_length=160)

    # Optional device location (sent with consent) for context-aware scoring.
    latitude: Optional[Decimal] = Field(default=None, ge=-90, le=90)
    longitude: Optional[Decimal] = Field(default=None, ge=-180, le=180)

    @field_validator("amount")
    @classmethod
    def _check_bounds(cls, v: Decimal) -> Decimal:
        if v < MIN_AMOUNT:
            raise ValueError(f"Minimum transaction amount is RWF {MIN_AMOUNT}")
        if v > MAX_AMOUNT:
            raise ValueError(f"Maximum transaction amount is RWF {MAX_AMOUNT}")
        return v

    @field_validator("recipient_phone")
    @classmethod
    def _clean_phone(cls, v: str) -> str:
        # Strip whitespace; phone format is checked by the service so we can
        # accept '+250 ...' or '0788...' shapes.
        return v.strip()


class TransactionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    reference: str
    sender_id: str

    kind: TransactionKind
    recipient_name: str
    recipient_phone: str
    destination_label: Optional[str]

    source: MoneySource
    amount: Decimal
    fee: Decimal
    total: Decimal
    note: Optional[str]

    status: TransactionStatus
    risk_score: Optional[Decimal]
    risk_level: Optional[str]

    created_at: datetime
    updated_at: datetime
    completed_at: Optional[datetime]


class TransactionListResponse(BaseModel):
    items: list[TransactionResponse]
    total: int
    limit: int
    offset: int


class ReceivedTransactionResponse(BaseModel):
    """A transfer the current user received — shows the *sender's* details."""

    id: str
    sender_name: str
    sender_phone: Optional[str]
    sender_avatar_url: Optional[str] = None
    source: MoneySource
    amount: Decimal
    note: Optional[str]
    status: TransactionStatus
    created_at: datetime


class ReceivedListResponse(BaseModel):
    items: list[ReceivedTransactionResponse]
    total: int


class TransactionCreateResponse(BaseModel):
    """POST /transactions response — txn + risk decision in one payload."""

    transaction: TransactionResponse
    risk: "RiskScoreDTO"


# Forward import to avoid circular at module load
from app.schemas.risk import RiskScoreDTO  # noqa: E402

TransactionCreateResponse.model_rebuild()
