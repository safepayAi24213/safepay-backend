"""Pydantic schemas for the risk + alerts modules."""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field

from app.models.fraud_alert import AlertLevel, AlertStatus


class SignalDTO(BaseModel):
    code: str
    label: str
    weight: int


class RiskScoreDTO(BaseModel):
    level: AlertLevel
    score: Decimal
    confidence: Decimal
    signals: list[SignalDTO]
    summary: str
    ml_probability: Optional[Decimal] = None
    rule_score: Optional[Decimal] = None


class FraudAlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    user_id: str
    transaction_id: Optional[str]
    level: AlertLevel
    score: Decimal
    confidence: Decimal
    signals: list[dict]
    summary: str
    status: AlertStatus
    created_at: datetime
    resolved_at: Optional[datetime]
    # Details of the flagged transaction, so the alert can show what it is about
    # (populated by the router; null for anomaly alerts with no transaction).
    amount: Optional[Decimal] = None
    recipient_name: Optional[str] = None
    recipient_phone: Optional[str] = None


class FraudAlertListResponse(BaseModel):
    items: list[FraudAlertResponse]
    total: int
    pending_count: int


class AlertRespondRequest(BaseModel):
    """User responds 'yes_me' (confirm) or 'report_fraud'."""

    response: str = Field(pattern="^(yes_me|report_fraud)$")
    freeze_account: bool = False  # if reporting, also freeze the account


class AlertRespondResponse(BaseModel):
    id: str
    status: AlertStatus
    resolved_at: datetime


class BehavioralProfileDTO(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    user_id: str
    num_transactions: int
    total_amount: Decimal
    avg_amount: Decimal
    max_amount: Decimal
    common_hours: dict
    common_recipients: dict
    frequent_billers: dict
    flagged_count: int
    blocked_count: int
    last_transaction_at: Optional[datetime]
    updated_at: datetime
