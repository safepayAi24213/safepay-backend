"""Analytics aggregates returned to the mobile Analytics tab."""

from __future__ import annotations

from decimal import Decimal

from pydantic import BaseModel


class CategoryBreakdown(BaseModel):
    label: str
    amount: Decimal
    share: float  # 0..1


class MonthlyPoint(BaseModel):
    label: str  # e.g. "Jan", "Feb"
    spent: Decimal
    received: Decimal


class AnalyticsResponse(BaseModel):
    month_label: str
    spent_this_month: Decimal
    received_this_month: Decimal
    transactions_this_month: int
    avg_transaction: Decimal
    top_recipient: str | None
    risk_alerts_this_month: int
    spend_by_category: list[CategoryBreakdown]
    last_6_months: list[MonthlyPoint]
