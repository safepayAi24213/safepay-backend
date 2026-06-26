"""ML scoring scaffolding.

This is intentionally minimal right now: the engine asks if a trained model
is available; if not, it returns None and the rule-based score stands.

To enable Phase 4 properly:
  1. Collect labelled samples (user_response on FraudAlert → 'reported' = fraud=1,
     'confirmed' = fraud=0).
  2. Train a sklearn IsolationForest / LogisticRegression on the feature
     vectors produced by `_features()` below.
  3. Save with `joblib.dump(model, settings.risk_model_path)`.
  4. Restart — `MLScorer.load()` will pick it up automatically.
"""

from __future__ import annotations

import logging
import os
from decimal import Decimal
from typing import Optional

from app.models.behavioral_profile import BehavioralProfile
from app.models.user import User
from app.schemas.transaction import TransactionCreate

logger = logging.getLogger("safepay.ml")

MODEL_PATH_ENV = "SAFEPAY_RISK_MODEL_PATH"
DEFAULT_MODEL_PATH = "app/risk_scoring/models/risk_v1.joblib"


def _features(
    txn: TransactionCreate,
    user: User,
    profile: BehavioralProfile,
) -> list[float]:
    """Single-row feature vector. Keep in sync with the training script."""
    digits = "".join(c for c in (txn.recipient_phone or "") if c.isdigit())
    recipients = profile.common_recipients or {}
    is_new_recipient = float(digits not in recipients)

    avg = float(profile.avg_amount or 0)
    amount = float(txn.amount)
    amount_ratio = amount / avg if avg > 0 else 0.0

    return [
        amount,
        amount_ratio,
        float(profile.num_transactions or 0),
        is_new_recipient,
        float(profile.flagged_count or 0),
        float(profile.blocked_count or 0),
    ]


class MLScorer:
    """Thin wrapper around an optional sklearn-like model."""

    def __init__(self) -> None:
        self._model = None
        self.load()

    def load(self) -> None:
        path = os.environ.get(MODEL_PATH_ENV, DEFAULT_MODEL_PATH)
        if not os.path.exists(path):
            return
        try:
            import joblib  # local import — only needed when a model exists
            self._model = joblib.load(path)
            logger.info("ml.load loaded %s", path)
        except Exception as exc:
            logger.warning("ml.load failed: %s", exc)
            self._model = None

    def is_available(self) -> bool:
        return self._model is not None

    def predict_probability(
        self,
        *,
        user: User,
        profile: BehavioralProfile,
        txn: TransactionCreate,
    ) -> Optional[Decimal]:
        if self._model is None:
            return None
        try:
            x = [_features(txn, user, profile)]
            # sklearn classifier: predict_proba; isolation forest: decision_function
            if hasattr(self._model, "predict_proba"):
                proba = float(self._model.predict_proba(x)[0][1])  # class 1 = fraud
            else:
                # Map isolation forest score (higher = more normal) to 1-proba
                raw = float(self._model.decision_function(x)[0])
                proba = max(0.0, min(1.0, (0.5 - raw)))
            return Decimal(str(round(proba, 4)))
        except Exception as exc:
            logger.warning("ml.predict failed: %s", exc)
            return None


_scorer: Optional[MLScorer] = None


def get_ml_scorer() -> MLScorer:
    global _scorer
    if _scorer is None:
        _scorer = MLScorer()
    return _scorer


def reload_ml_scorer() -> bool:
    """Force-reload from disk — call after retraining."""
    global _scorer
    _scorer = MLScorer()
    return _scorer.is_available()
