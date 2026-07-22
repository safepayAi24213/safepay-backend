"""SafePay risk engine — the heart of the thesis.

Architecture:
  - Phase 3: rule-based scoring via `anomaly_detectors`. Deterministic and
    explainable.
  - Phase 4: optional `MLScorer` blended in. When a trained model is loaded
    its probability is mixed with the rule score using `BLEND_RULE_WEIGHT`.

Both layers go through the same `score()` entry point, so callers don't
care which one fired.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from typing import Optional

from sqlalchemy.orm import Session

from app.models.behavioral_profile import BehavioralProfile
from app.models.fraud_alert import AlertLevel
from app.models.user import User
from app.schemas.transaction import TransactionCreate
from app.services.anomaly_detectors import RiskContext, Signal, run_all
from app.services.behavioral import get_or_create_profile
from app.services.ml_scorer import MLScorer, get_ml_scorer
from app.services.scoring_config import (
    evaluate_rules,
    level_for,
    load_scoring_config,
)

_LEVEL_BY_NAME = {
    "low": AlertLevel.LOW,
    "medium": AlertLevel.MEDIUM,
    "high": AlertLevel.HIGH,
    "blocked": AlertLevel.BLOCKED,
}

logger = logging.getLogger("safepay.risk")


# Score → level thresholds (0–100)
MEDIUM_THRESHOLD = 30
HIGH_THRESHOLD = 60
BLOCK_THRESHOLD = 90

# When ML model loaded, this is the weight of the rule-based score in the blend.
BLEND_RULE_WEIGHT = Decimal("0.6")


@dataclass
class RiskDecision:
    level: AlertLevel
    score: Decimal           # 0–100
    confidence: Decimal      # 0–100
    signals: list[Signal]
    summary: str
    ml_probability: Optional[Decimal] = None
    rule_score: Optional[Decimal] = None

    def to_dict_signals(self) -> list[dict[str, object]]:
        return [{"code": s.code, "label": s.label, "weight": s.weight} for s in self.signals]


def _summary_for(level: AlertLevel) -> str:
    return {
        AlertLevel.LOW: "Looks safe",
        AlertLevel.MEDIUM: "Looks unusual",
        AlertLevel.HIGH: "High risk — please confirm",
        AlertLevel.BLOCKED: "Blocked by SafePay AI",
    }[level]


def _level_for(score: Decimal) -> AlertLevel:
    if score >= BLOCK_THRESHOLD:
        return AlertLevel.BLOCKED
    if score >= HIGH_THRESHOLD:
        return AlertLevel.HIGH
    if score >= MEDIUM_THRESHOLD:
        return AlertLevel.MEDIUM
    return AlertLevel.LOW


def _attach_recipient_verification(db: Session, txn: TransactionCreate, ctx: RiskContext) -> None:
    """Populate ctx.recipient_is_user / recipient_name_matches from the internal
    registry. Read-only and best-effort — only relevant for SEND."""
    from app.models.transaction import TransactionKind

    if txn.kind == TransactionKind.BILL:
        return
    try:
        from app.models.recipient_verification import VerificationStatus
        from app.schemas.recipient import RecipientVerificationRequest
        from app.services.recipient_verification import get_verification_service

        # The send flow has no name field; when paying a non-contact the app
        # fills recipient_name with the phone number itself. That is NOT a name
        # the sender typed — comparing a phone number to a registered name
        # always "mismatches" and would flag every first-time send. Only pass a
        # genuine, different name so the name-match check is meaningful.
        def _canon(s: str) -> str:
            d = re.sub(r"\D", "", s or "")
            if d.startswith("250"):
                d = d[3:]
            if len(d) == 10 and d.startswith("0"):
                d = d[1:]
            return d

        entered = (txn.recipient_name or "").strip()
        entered_canon = _canon(entered)
        looks_like_phone = bool(entered_canon) and entered_canon == _canon(txn.recipient_phone or "")
        name_entered = None if (not entered or looks_like_phone) else entered

        req = RecipientVerificationRequest(
            recipient_phone=txn.recipient_phone,
            source=txn.source,
            name_entered=name_entered,
        )
        result = get_verification_service().check(db, req)
        if result.status == VerificationStatus.UNREGISTERED:
            ctx.recipient_is_user = False
        elif result.status in (VerificationStatus.VERIFIED, VerificationStatus.MISMATCH):
            ctx.recipient_is_user = True
            ctx.recipient_name_matches = result.name_matches
    except Exception as exc:  # noqa: BLE001 — verification must never block scoring
        logger.warning("risk.verify failed: %s", exc)


def score(
    db: Session,
    user: User,
    txn: TransactionCreate,
    *,
    now: Optional[datetime] = None,
) -> RiskDecision:
    """Score a candidate transaction. Pure read — does NOT persist anything."""
    now = now or datetime.now(timezone.utc)
    profile = get_or_create_profile(db, user)

    ctx = RiskContext(user=user, profile=profile, db=db, now=now)

    # ── Internal recipient verification (SafePay registry only, read-only).
    #    Populates ctx so detect_unknown_recipient / detect_name_mismatch fire.
    #    Never lets a verification failure break scoring.
    _attach_recipient_verification(db, txn, ctx)

    # ── Admin-configurable scoring: thresholds, weights, detection rules ──
    thresholds, weights = load_scoring_config(db)

    # ── Phase 3: rule-based detectors, with admin-configured weights ─────
    raw_signals = run_all(txn, ctx)
    signals = [
        Signal(s.code, s.label, int(weights.get(s.code, s.weight))) for s in raw_signals
    ]

    # ── Admin detection rules (block / flag / allow) ─────────────────────
    rule_outcome = evaluate_rules(db, txn, user, now)
    signals.extend(rule_outcome.signals)

    rule_score = Decimal(min(100, sum(s.weight for s in signals)))

    # ── Phase 4: ML blend (no-op until a model is trained)
    ml: MLScorer = get_ml_scorer()
    ml_prob: Optional[Decimal] = None
    final_score = rule_score
    confidence = Decimal("75")  # rule-only confidence

    if ml.is_available():
        ml_prob = ml.predict_probability(user=user, profile=profile, txn=txn)
        if ml_prob is not None:
            ml_score = (ml_prob * Decimal("100")).quantize(Decimal("1.00"))
            final_score = (
                rule_score * BLEND_RULE_WEIGHT
                + ml_score * (Decimal("1") - BLEND_RULE_WEIGHT)
            ).quantize(Decimal("1.00"))
            confidence = Decimal("88")  # higher when ML agrees

    # A matched allow-rule (with no block-rule) whitelists the transaction.
    if rule_outcome.allow and not rule_outcome.block:
        final_score = Decimal("0")

    level = _LEVEL_BY_NAME[level_for(final_score, thresholds)]
    summary = _summary_for(level)

    decision = RiskDecision(
        level=level,
        score=final_score.quantize(Decimal("1.00")),
        confidence=confidence,
        signals=signals or [Signal("routine", "Routine transaction", 0)],
        summary=summary,
        ml_probability=ml_prob,
        rule_score=rule_score.quantize(Decimal("1.00")),
    )

    logger.info(
        "risk.score user=%s amount=%s recipient=%s level=%s score=%s signals=%s",
        user.id, txn.amount, txn.recipient_phone, level.value,
        decision.score, [s.code for s in signals],
    )
    return decision
