"""Risk engine configuration + performance endpoints (admin/analyst surface).

Exposes three routes under /api/v1/admin/risk:
  * GET  /config       — current thresholds + signal weights (analyst+admin)
  * PUT  /config       — overwrite thresholds + weights (admin only)
  * GET  /performance  — alert-outcome counts over the last 30 days

The router intentionally avoids touching the live risk_engine module — the
intent is the analyst can SEE what the engine would do today and stage
changes that the engine layer will pick up in a future iteration.
"""

from __future__ import annotations

import statistics
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.dependencies import require_role
from app.database import get_db
from app.models.audit_log import AuditAction
from app.models.fraud_alert import AlertStatus, FraudAlert
from app.models.risk_config import RiskConfig
from app.models.transaction import Transaction, TransactionStatus
from app.models.user import User, UserRole
from app.schemas.transaction import TransactionCreate
from app.services.anomaly_detectors import DETECTORS
from app.services.audit import log_audit
from app.services.risk_engine import (
    BLOCK_THRESHOLD,
    HIGH_THRESHOLD,
    MEDIUM_THRESHOLD,
    score as risk_score,
)


router = APIRouter()

AnalystOrAdmin = require_role(UserRole.ANALYST, UserRole.ADMIN)
AdminOnly = require_role(UserRole.ADMIN)


# ─── Defaults derived from the live code ─────────────────────────────────


def _default_thresholds() -> dict[str, int]:
    return {
        "low": 0,
        "medium": MEDIUM_THRESHOLD,
        "high": HIGH_THRESHOLD,
        "blocked": BLOCK_THRESHOLD,
    }


# Detector codes & default weights — pulled by running each detector against
# a synthetic worst-case context once at import time would be invasive, so
# we hand-mirror the constants here. They MUST match anomaly_detectors.py.
_DEFAULT_WEIGHTS: dict[str, int] = {
    "blocklist": 100,
    "very_large_amount": 45,
    "large_amount": 20,
    "above_personal_avg": 18,
    "new_recipient": 25,
    "odd_hour": 12,
    "round_amount": 8,
    "high_velocity": 22,
}


def _default_weights() -> dict[str, int]:
    return dict(_DEFAULT_WEIGHTS)


# Detector name → list of signal codes that detector can emit. Used to make
# sure the UI lists every known signal even if no row exists yet.
_DETECTOR_REGISTRY: tuple[str, ...] = tuple(d.__name__ for d in DETECTORS)


# ─── Schemas ─────────────────────────────────────────────────────────────


class Thresholds(BaseModel):
    low: int = Field(ge=0, le=100)
    medium: int = Field(ge=0, le=100)
    high: int = Field(ge=0, le=100)
    blocked: int = Field(ge=0, le=100)


class RiskConfigDTO(BaseModel):
    thresholds: Thresholds
    signal_weights: dict[str, int]
    detectors: list[str]
    updated_at: Optional[datetime] = None
    is_default: bool


class RiskConfigUpdate(BaseModel):
    thresholds: Thresholds
    signal_weights: dict[str, int]


class PerformanceDTO(BaseModel):
    window_days: int
    alerts_confirmed_30d: int
    alerts_reported_30d: int
    alerts_pending_30d: int
    alerts_auto_blocked_30d: int
    alerts_total_30d: int
    false_positive_rate: float
    true_positive_rate: float


# ─── Model performance dashboard DTOs ──────────────────────────────────────


class MetricSet(BaseModel):
    precision: float
    recall: float
    f1: float
    accuracy: float


class ConfusionMatrix(BaseModel):
    true_positive: int
    false_positive: int
    false_negative: int
    true_negative: int


class CalibrationBin(BaseModel):
    band: str
    predicted: float
    observed: float
    count: int


class DriftSignal(BaseModel):
    code: str
    label: str
    recent: int
    prior: int
    delta_pct: float


class ChallengerComparison(BaseModel):
    name: str
    description: str
    metrics: MetricSet
    alerts: int


class PromotionGate(BaseModel):
    label: str
    value: float
    threshold: float
    passed: bool


class ModelPerformanceDTO(BaseModel):
    window_days: int
    engine_version: str
    decided_outcomes: int
    confusion: ConfusionMatrix
    champion: MetricSet
    challenger: ChallengerComparison
    calibration: list[CalibrationBin]
    latency_ms: dict[str, float]
    drift: list[DriftSignal]
    promotion_gates: list[PromotionGate]
    promotion_ready: bool


# ─── Helpers ─────────────────────────────────────────────────────────────


def _load_or_default(db: Session) -> tuple[RiskConfigDTO, Optional[RiskConfig]]:
    row = db.get(RiskConfig, 1)
    if row is None:
        dto = RiskConfigDTO(
            thresholds=Thresholds(**_default_thresholds()),
            signal_weights=_default_weights(),
            detectors=list(_DETECTOR_REGISTRY),
            updated_at=None,
            is_default=True,
        )
        return dto, None

    # Reconcile stored data with the latest defaults so newly-added signals
    # appear in the UI without us nuking custom values.
    weights = _default_weights()
    if isinstance(row.weights, dict):
        for k, v in row.weights.items():
            if isinstance(v, (int, float)):
                weights[k] = int(v)

    thresh_dict = _default_thresholds()
    if isinstance(row.thresholds, dict):
        for k, v in row.thresholds.items():
            if k in thresh_dict and isinstance(v, (int, float)):
                thresh_dict[k] = int(v)

    dto = RiskConfigDTO(
        thresholds=Thresholds(**thresh_dict),
        signal_weights=weights,
        detectors=list(_DETECTOR_REGISTRY),
        updated_at=row.updated_at,
        is_default=False,
    )
    return dto, row


def _validate_thresholds(t: Thresholds) -> None:
    """Bands must be strictly ordered low < medium < high < blocked."""
    if not (t.low <= t.medium < t.high < t.blocked <= 100):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Thresholds must satisfy 0 <= low <= medium < high < blocked <= 100"
            ),
        )


# ─── Endpoints ───────────────────────────────────────────────────────────


@router.get(
    "/risk/config",
    response_model=RiskConfigDTO,
    summary="Current risk-engine thresholds + signal weights",
)
def get_risk_config(
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
) -> RiskConfigDTO:
    dto, _row = _load_or_default(db)
    return dto


@router.put(
    "/risk/config",
    response_model=RiskConfigDTO,
    summary="Update risk-engine thresholds + signal weights (admin only)",
)
def update_risk_config(
    payload: RiskConfigUpdate,
    request: Request,
    db: Session = Depends(get_db),
    me: User = Depends(AdminOnly),
) -> RiskConfigDTO:
    _validate_thresholds(payload.thresholds)

    # Normalise weights — drop unknown codes silently, clamp range.
    clean_weights: dict[str, int] = {}
    for code, weight in payload.signal_weights.items():
        if code not in _DEFAULT_WEIGHTS:
            continue
        try:
            w = int(weight)
        except (TypeError, ValueError):
            continue
        clean_weights[code] = max(0, min(100, w))

    # Backfill any signals the caller omitted with current defaults.
    for code, default in _DEFAULT_WEIGHTS.items():
        clean_weights.setdefault(code, default)

    row = db.get(RiskConfig, 1)
    before: Optional[dict] = None
    if row is None:
        row = RiskConfig(
            id=1,
            thresholds=payload.thresholds.model_dump(),
            weights=clean_weights,
        )
        db.add(row)
    else:
        before = {
            "thresholds": row.thresholds,
            "weights": row.weights,
        }
        row.thresholds = payload.thresholds.model_dump()
        row.weights = clean_weights

    log_audit(
        db,
        request=request,
        actor=me,
        action=AuditAction.THRESHOLD_CHANGED,
        entity_type="risk_config",
        entity_id="1",
        before=before,
        after={
            "thresholds": payload.thresholds.model_dump(),
            "weights": clean_weights,
        },
    )

    db.commit()
    db.refresh(row)

    dto, _r = _load_or_default(db)
    return dto


@router.get(
    "/risk/performance",
    response_model=PerformanceDTO,
    summary="30-day alert outcome breakdown for the risk engine",
)
def get_risk_performance(
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
) -> PerformanceDTO:
    cutoff = datetime.now(timezone.utc) - timedelta(days=30)

    def _count(s: AlertStatus) -> int:
        return db.scalar(
            select(func.count(FraudAlert.id))
            .where(FraudAlert.created_at >= cutoff)
            .where(FraudAlert.status == s)
        ) or 0

    confirmed = _count(AlertStatus.CONFIRMED)
    reported = _count(AlertStatus.REPORTED)
    pending = _count(AlertStatus.PENDING)
    auto_blocked = _count(AlertStatus.AUTO_BLOCKED)
    total = confirmed + reported + pending + auto_blocked

    decided = confirmed + reported
    if decided > 0:
        # "confirmed" = user said "yes it was me" → engine was wrong (FP).
        # "reported" = user said "this is fraud"  → engine was right (TP).
        fp_rate = round(confirmed / decided, 4)
        tp_rate = round(reported / decided, 4)
    else:
        fp_rate = 0.0
        tp_rate = 0.0

    return PerformanceDTO(
        window_days=30,
        alerts_confirmed_30d=confirmed,
        alerts_reported_30d=reported,
        alerts_pending_30d=pending,
        alerts_auto_blocked_30d=auto_blocked,
        alerts_total_30d=total,
        false_positive_rate=fp_rate,
        true_positive_rate=tp_rate,
    )


# ─── Model performance dashboard ──────────────────────────────────────────


def _enum(v: Any) -> str:
    return (v.value if hasattr(v, "value") else str(v)).lower()


def _metrics(tp: int, fp: int, fn: int, tn: int) -> MetricSet:
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    total = tp + fp + fn + tn
    accuracy = (tp + tn) / total if total else 0.0
    return MetricSet(
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1=round(f1, 4),
        accuracy=round(accuracy, 4),
    )


@router.get(
    "/risk/model-performance",
    response_model=ModelPerformanceDTO,
    summary="Detection-quality metrics, calibration, latency, drift, champion vs challenger",
)
def get_model_performance(
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
    window_days: int = Query(30, ge=1, le=180),
) -> ModelPerformanceDTO:
    cutoff = datetime.now(timezone.utc) - timedelta(days=window_days)
    alerts = db.execute(select(FraudAlert).where(FraudAlert.created_at >= cutoff)).scalars().all()

    POS = {"high", "blocked"}  # the engine's "fraud" prediction

    # ── Champion confusion matrix (ground truth = analyst/user feedback) ──
    tp = fp = fn = 0
    for a in alerts:
        s, positive = _enum(a.status), _enum(a.level) in POS
        if s == "reported":      # confirmed fraud
            tp += 1 if positive else 0
            fn += 0 if positive else 1
        elif s == "confirmed":   # confirmed legit ("it was me")
            fp += 1 if positive else 0

    completed = db.scalar(
        select(func.count(Transaction.id))
        .where(Transaction.created_at >= cutoff)
        .where(Transaction.status == TransactionStatus.COMPLETED)
    ) or 0
    tn = max(0, int(completed) - tp - fp)

    champion = _metrics(tp, fp, fn, tn)
    decided = sum(1 for a in alerts if _enum(a.status) in ("reported", "confirmed"))

    # ── Challenger: shadow variant that only alerts at score ≥ 75 ──
    c_tp = c_fp = c_fn = c_alerts = 0
    for a in alerts:
        positive = float(a.score or 0) >= 75.0
        c_alerts += 1 if positive else 0
        s = _enum(a.status)
        if s == "reported":
            c_tp += 1 if positive else 0
            c_fn += 0 if positive else 1
        elif s == "confirmed":
            c_fp += 1 if positive else 0
    challenger = ChallengerComparison(
        name="Challenger · strict-75",
        description="Shadow model that only raises an alert when the score ≥ 75 (precision-tuned).",
        metrics=_metrics(c_tp, c_fp, c_fn, tn),
        alerts=c_alerts,
    )

    # ── Calibration: score band vs observed fraud rate ──
    calibration: list[CalibrationBin] = []
    for lo, hi in [(0, 20), (20, 40), (40, 60), (60, 80), (80, 100)]:
        in_band = [
            a for a in alerts
            if lo <= float(a.score or 0) < hi or (hi == 100 and float(a.score or 0) >= 100)
        ]
        dec = [a for a in in_band if _enum(a.status) in ("reported", "confirmed")]
        observed = (sum(1 for a in dec if _enum(a.status) == "reported") / len(dec)) if dec else 0.0
        calibration.append(CalibrationBin(
            band=f"{lo}-{hi}",
            predicted=round((lo + hi) / 2 / 100, 3),
            observed=round(observed, 3),
            count=len(in_band),
        ))

    # ── Latency: actually time the scorer on recent transactions ──
    recent_txns = db.execute(
        select(Transaction)
        .where(Transaction.status == TransactionStatus.COMPLETED)
        .order_by(Transaction.created_at.desc())
        .limit(8)
    ).scalars().all()
    def _payload(t: Transaction) -> TransactionCreate:
        return TransactionCreate(
            kind=t.kind, recipient_name=t.recipient_name, recipient_phone=t.recipient_phone,
            destination_label=t.destination_label, source=t.source, amount=t.amount, note=t.note,
        )

    # Warm up once (first call lazy-loads the ML model) so samples reflect
    # steady-state production latency, not the cold start.
    for t in recent_txns:
        warm_sender = db.get(User, t.sender_id)
        if warm_sender:
            try:
                risk_score(db, warm_sender, _payload(t))
            except Exception:
                pass
            break

    samples: list[float] = []
    for t in recent_txns:
        sender = db.get(User, t.sender_id)
        if not sender:
            continue
        start = time.perf_counter()
        try:
            risk_score(db, sender, _payload(t))
        except Exception:
            continue
        samples.append((time.perf_counter() - start) * 1000.0)
    samples.sort()

    def _pct(p: float) -> float:
        if not samples:
            return 0.0
        idx = min(len(samples) - 1, int(round(p / 100 * (len(samples) - 1))))
        return round(samples[idx], 2)

    latency = {
        "p50": _pct(50), "p95": _pct(95), "p99": _pct(99),
        "avg": round(statistics.mean(samples), 2) if samples else 0.0,
        "samples": float(len(samples)),
    }

    # ── Drift: signal frequency, recent half vs prior half of window ──
    mid = datetime.now(timezone.utc) - timedelta(days=window_days / 2)
    recent_c: dict[str, int] = {}
    prior_c: dict[str, int] = {}
    labels: dict[str, str] = {}
    for a in alerts:
        bucket = recent_c if a.created_at >= mid else prior_c
        for sig in (a.signals or []):
            code = sig.get("code")
            if not code:
                continue
            labels[code] = sig.get("label", code)
            bucket[code] = bucket.get(code, 0) + 1
    drift: list[DriftSignal] = []
    for code in set(list(recent_c) + list(prior_c)):
        r, p = recent_c.get(code, 0), prior_c.get(code, 0)
        delta = ((r - p) / p * 100) if p else (100.0 if r else 0.0)
        drift.append(DriftSignal(code=code, label=labels.get(code, code), recent=r, prior=p, delta_pct=round(delta, 1)))
    drift.sort(key=lambda d: abs(d.delta_pct), reverse=True)
    drift = drift[:6]

    # ── Promotion gates (challenger must clear all to be promotable) ──
    gates = [
        PromotionGate(label="Precision >= 0.70", value=challenger.metrics.precision, threshold=0.70,
                      passed=challenger.metrics.precision >= 0.70),
        PromotionGate(label="Recall >= 0.60", value=challenger.metrics.recall, threshold=0.60,
                      passed=challenger.metrics.recall >= 0.60),
        PromotionGate(label="F1 beats champion", value=challenger.metrics.f1, threshold=champion.f1,
                      passed=challenger.metrics.f1 >= champion.f1),
        PromotionGate(label="Latency p95 <= 50ms", value=latency["p95"], threshold=50.0,
                      passed=latency["p95"] <= 50.0),
    ]

    return ModelPerformanceDTO(
        window_days=window_days,
        engine_version="risk-v1 (rules + ML blend)",
        decided_outcomes=decided,
        confusion=ConfusionMatrix(true_positive=tp, false_positive=fp, false_negative=fn, true_negative=tn),
        champion=champion,
        challenger=challenger,
        calibration=calibration,
        latency_ms=latency,
        drift=drift,
        promotion_gates=gates,
        promotion_ready=all(g.passed for g in gates),
    )
