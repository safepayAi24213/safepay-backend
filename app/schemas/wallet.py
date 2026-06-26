from __future__ import annotations

from datetime import datetime
from decimal import Decimal

from pydantic import BaseModel, ConfigDict

from app.models.transaction import MoneySource


class WalletDTO(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    source: MoneySource
    balance: Decimal
    currency: str
    updated_at: datetime


class WalletListResponse(BaseModel):
    items: list[WalletDTO]
    total_balance: Decimal
