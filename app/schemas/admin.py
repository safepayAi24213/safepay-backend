"""Schemas for the admin (web) endpoints."""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict

from app.models.fraud_alert import AlertLevel
from app.models.login_event import LoginStatus
from app.models.user import UserRole


class OverviewKPIs(BaseModel):
    users_total: int
    users_new_24h: int
    transactions_today: int
    transactions_total: int
    volume_today: Decimal
    alerts_pending: int
    alerts_total: int
    blocked_today: int


class TrendPoint(BaseModel):
    date: str  # YYYY-MM-DD
    transactions: int
    alerts: int
    volume: Decimal


class OverviewResponse(BaseModel):
    kpis: OverviewKPIs
    trend_14d: list[TrendPoint]


class AdminUserDTO(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: Optional[str] = None
    full_name: str
    phone: Optional[str]
    role: str
    avatar_url: Optional[str] = None
    registration_status: str
    rejection_reason: Optional[str] = None
    id_document_url: Optional[str] = None
    id_document_back_url: Optional[str] = None
    id_type: Optional[str] = None
    national_id: Optional[str] = None
    id_verified_at: Optional[datetime] = None
    is_active: bool
    is_verified: bool
    is_super_admin: bool = False
    mfa_enrolled: bool = False
    created_at: datetime


class AdminUserListResponse(BaseModel):
    items: list[AdminUserDTO]
    total: int


class AdminTransactionDTO(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    reference: str
    sender_id: str
    sender_name: Optional[str] = None
    kind: str
    recipient_name: str
    recipient_phone: str
    source: str
    amount: Decimal
    fee: Decimal
    total: Decimal
    status: str
    risk_score: Optional[Decimal]
    risk_level: Optional[str]
    created_at: datetime


class AdminTransactionListResponse(BaseModel):
    items: list[AdminTransactionDTO]
    total: int


class AdminAlertDTO(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    user_id: str
    user_email: Optional[str] = None
    user_name: Optional[str] = None
    user_phone: Optional[str] = None
    transaction_id: Optional[str]
    level: AlertLevel
    score: Decimal
    confidence: Decimal
    summary: str
    status: str
    created_at: datetime
    resolved_at: Optional[datetime]


class AdminAlertListResponse(BaseModel):
    items: list[AdminAlertDTO]
    total: int


# ─── Alert detail / case file ─────────────────────────────────────────────


class AlertSignalDTO(BaseModel):
    """One feature attribution that contributed to the risk score."""

    code: str
    label: str
    weight: float = 0.0


class AdminAlertDetailDTO(AdminAlertDTO):
    """Alert with the full feature attributions (signals)."""

    signals: list[AlertSignalDTO] = []


class CaseSubscriberDTO(BaseModel):
    """The subscriber the alert is about, with at-a-glance risk context."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    full_name: str
    email: Optional[str] = None
    phone: Optional[str]
    is_active: bool
    is_verified: bool
    created_at: datetime
    total_transactions: int = 0
    total_alerts: int = 0
    prior_fraud_reports: int = 0


class AlertCaseFileResponse(BaseModel):
    """Everything an analyst needs to decide on one alert, in one payload."""

    alert: AdminAlertDetailDTO
    subscriber: CaseSubscriberDTO
    transaction: Optional[AdminTransactionDTO] = None
    recent_transactions: list[AdminTransactionDTO] = []
    prior_alerts: list[AdminAlertDTO] = []


class AlertDecisionRequest(BaseModel):
    action: Literal["confirm_fraud", "release", "escalate"]
    note: Optional[str] = None


class AlertDecisionResponse(BaseModel):
    alert: AdminAlertDetailDTO
    case_id: Optional[str] = None
    message: str


# ─── Risk score explanation ───────────────────────────────────────────────


class RiskAttributionDTO(BaseModel):
    """One feature's contribution to the score."""

    code: str
    label: str
    weight: float


class RiskExplanationResponse(BaseModel):
    """Transparent breakdown of how a transaction was scored."""

    transaction: AdminTransactionDTO
    level: str
    score: float
    confidence: float
    summary: str
    rule_score: Optional[float] = None
    ml_probability: Optional[float] = None
    signals: list[RiskAttributionDTO] = []


class AdminLoginEventDTO(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    user_id: Optional[str]
    user_email: Optional[str] = None
    email_attempted: Optional[str]
    status: LoginStatus
    device_name: Optional[str]
    platform: Optional[str]
    ip_address: Optional[str]
    location: Optional[str]
    reason: Optional[str]
    created_at: datetime


class AdminLoginEventListResponse(BaseModel):
    items: list[AdminLoginEventDTO]
    total: int


# ─── Global search ───────────────────────────────────────────────────────


class SearchResultItem(BaseModel):
    kind: str  # "user" | "transaction" | "alert"
    id: str
    label: str
    detail: Optional[str] = None
    href: str


class SearchResponse(BaseModel):
    query: str
    results: list[SearchResultItem]
    counts: dict[str, int]  # per-kind tallies (e.g. {"user": 3, "transaction": 5})
