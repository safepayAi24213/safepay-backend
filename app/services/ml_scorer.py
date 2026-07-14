"""ML scoring — feature extraction + sklearn model wrapper.

Feature vector (8 features, kept in sync with training.py:build_real_rows):
  [amount, amount_ratio, num_transactions, is_new_recipient,
   flagged_count, blocked_count, is_night, max_amount_ratio]

The adaptive retraining pipeline (services/adaptive_trainer.py) retrains and
hot-reloads this model automatically as user feedback accumulates.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from decimal import Decimal
from typing import Optional

from app.models.behavioral_profile import BehavioralProfile
from app.models.user import User
from app.schemas.transaction import TransactionCreate

logger = logging.getLogger("safepay.ml")

MODEL_PATH_ENV = "SAFEPAY_RISK_MODEL_PATH"
DEFAULT_MODEL_PATH = "app/risk_scoring/models/risk_v1.joblib"

# Number of features — must match training.py:build_real_rows and
# scripts/seed_and_train.py:features_from_state.
N_FEATURES = 8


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

    # Time-of-day signal: scoring happens at transaction time, so now() is correct.
    hour = datetime.now(timezone.utc).hour
    is_night = 1.0 if 0 <= hour <= 5 else 0.0

    # How large is this transaction relative to the user's personal historical max?
    max_amt = float(profile.max_amount or 0)
    max_amount_ratio = amount / max_amt if max_amt > 0 else 1.0

    return [
        amount,
        amount_ratio,
        float(profile.num_transactions or 0),
        is_new_recipient,
        float(profile.flagged_count or 0),
        float(profile.blocked_count or 0),
        is_night,
        max_amount_ratio,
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

# Human-readable labels for each feature position (must match _features order).
FEATURE_META: list[tuple[str, str, str]] = [
    ("amount",           "Transaction Amount",       "The value of the transaction in Rwandan Francs (RWF)."),
    ("amount_ratio",     "Amount vs User Average",   "How large this transaction is compared to what the user normally sends."),
    ("num_transactions", "Transaction History",      "Total number of past transactions the user has completed."),
    ("is_new_recipient", "First-Time Recipient",     "1 if this is the first time the user has sent to this phone number, else 0."),
    ("flagged_count",    "Prior Fraud Flags",        "Number of times this account has previously been flagged as suspicious."),
    ("blocked_count",    "Prior Blocked Txns",       "Number of transactions that have previously been blocked on this account."),
    ("is_night",         "Night-Time Transaction",   "1 if the transaction occurs between midnight and 06:00, else 0."),
    ("max_amount_ratio", "vs Personal Maximum",      "How this amount compares to the largest transaction the user has ever made."),
]


def get_feature_importances() -> list[dict]:
    """Return feature names + importance scores from the trained model.

    Returns an empty list if no model is loaded or the model type does not
    expose feature_importances_ (e.g. IsolationForest).
    """
    scorer = get_ml_scorer()
    if not scorer.is_available() or scorer._model is None:
        return []
    try:
        # sklearn Pipeline — the last step is the classifier.
        clf = scorer._model[-1]
        importances = getattr(clf, "feature_importances_", None)
        if importances is None:
            return []
        total = sum(importances) or 1.0
        result = []
        for i, (name, label, description) in enumerate(FEATURE_META):
            imp = float(importances[i]) if i < len(importances) else 0.0
            result.append({
                "name": name,
                "label": label,
                "description": description,
                "importance": round(imp, 4),
                "importance_pct": round(imp / total * 100, 1),
            })
        # Sort highest importance first for readability.
        result.sort(key=lambda x: x["importance"], reverse=True)
        return result
    except Exception:
        return []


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
