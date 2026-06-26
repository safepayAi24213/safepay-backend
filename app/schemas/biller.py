"""Biller schemas."""

from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, ConfigDict

from app.models.biller import BillerCategory


class BillerDTO(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    code: str
    name: str
    category: BillerCategory
    account_label: str
    account_hint: Optional[str]
    logo_url: Optional[str]


class BillerListResponse(BaseModel):
    items: list[BillerDTO]
