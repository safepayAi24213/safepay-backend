"""Real model retraining for the SafePay risk engine.

Replaces the old stub. It:
  1. Builds labelled feature rows from REAL data — completed transactions joined
     to analyst feedback (FraudAlert.status REPORTED / AUTO_BLOCKED = fraud,
     CONFIRMED = legit, everything else = assumed legit).
  2. If the real labelled set is too thin / single-class (the common case early
     on), augments it with synthetic rows so a classifier can actually fit.
  3. Trains a StandardScaler + LogisticRegression pipeline whose 6-feature input
     matches app/services/ml_scorer.py:_features() exactly.
  4. Saves a versioned artifact (risk_v{N}.joblib), promotes it to the active
     model path, and hot-reloads the scorer.

Feature vector (kept in sync with ml_scorer._features()):
  [amount, amount_ratio, num_transactions, is_new_recipient,
   flagged_count, blocked_count]
"""

from __future__ import annotations

import logging
import os
import random
import re
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.behavioral_profile import BehavioralProfile
from app.models.fraud_alert import AlertStatus, FraudAlert
from app.models.transaction import Transaction, TransactionKind, TransactionStatus
from app.services.ml_scorer import DEFAULT_MODEL_PATH, reload_ml_scorer

logger = logging.getLogger("safepay.training")

# Minimum real samples per class before we trust real data alone.
MIN_PER_CLASS = 25
TARGET_AUGMENT_ROWS = 2000


@dataclass
class RetrainResult:
    version: str
    artifact_path: str
    trained_at: str
    real_rows: int
    real_fraud: int
    synthetic_rows: int
    augmented: bool
    total_rows: int
    metrics: dict = field(default_factory=dict)
    note: str = ""


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s or "")


# ── 1. Real labelled rows from the DB ──────────────────────────────────────
def _label_map(db: Session) -> dict[str, int]:
    """transaction_id -> label, from analyst feedback on alerts."""
    rows = db.execute(
        select(FraudAlert.transaction_id, FraudAlert.status).where(
            FraudAlert.transaction_id.isnot(None)
        )
    ).all()
    labels: dict[str, int] = {}
    for txn_id, status in rows:
        if status in (AlertStatus.REPORTED, AlertStatus.AUTO_BLOCKED):
            labels[txn_id] = 1
        elif status == AlertStatus.CONFIRMED:
            labels[txn_id] = 0
    return labels


def build_real_rows(db: Session) -> tuple[list[list[float]], list[int]]:
    """Feature rows for completed transactions, using each sender's current
    behavioural profile as the (approximate) pre-transaction state."""
    label_map = _label_map(db)
    profiles = {
        p.user_id: p
        for p in db.execute(select(BehavioralProfile)).scalars().all()
    }
    txns = db.execute(
        select(Transaction).where(
            Transaction.status.in_(
                [TransactionStatus.COMPLETED, TransactionStatus.BLOCKED]
            )
        )
    ).scalars().all()

    X: list[list[float]] = []
    y: list[int] = []
    for t in txns:
        p = profiles.get(t.sender_id)
        avg = float(p.avg_amount) if (p and p.avg_amount) else 0.0
        num = float(p.num_transactions) if p else 0.0
        flagged = float(p.flagged_count) if p else 0.0
        blocked = float(p.blocked_count) if p else 0.0
        recips = (p.common_recipients if p else {}) or {}
        amount = float(t.amount)
        ratio = amount / avg if avg > 0 else 0.0
        is_new = 1.0 if (t.kind == TransactionKind.SEND and _digits(t.recipient_phone) not in recips) else 0.0
        # Label: explicit feedback wins; blocked txns are fraud; else legit.
        if t.id in label_map:
            label = label_map[t.id]
        elif t.status == TransactionStatus.BLOCKED:
            label = 1
        else:
            label = 0
        X.append([amount, ratio, num, is_new, flagged, blocked])
        y.append(label)
    return X, y


# ── 2. Synthetic augmentation (when real data is thin / single-class) ───────
def synthesize_rows(n: int, *, seed: int = 42, fraud_rate: float = 0.4) -> tuple[list[list[float]], list[int]]:
    import math

    rng = random.Random(seed)
    X: list[list[float]] = []
    y: list[int] = []
    for _ in range(n):
        if rng.random() < fraud_rate:
            # Fraud: large amount vs history, new recipient, sometimes prior flags.
            mean = rng.choice([3000, 8000, 15000, 30000])
            amount = round(mean * rng.uniform(4, 12), -2)
            ratio = rng.uniform(4, 14)
            num = float(rng.randint(0, 60))
            is_new = 1.0 if rng.random() < 0.85 else 0.0
            flagged = float(rng.randint(0, 3))
            blocked = float(rng.randint(0, 2))
            label = 1
        else:
            mean = rng.choice([3000, 8000, 15000, 30000])
            amount = round(max(100, math.exp(rng.normalvariate(math.log(mean), 0.5))), -2)
            ratio = rng.uniform(0.2, 2.0)
            num = float(rng.randint(3, 80))
            is_new = 1.0 if rng.random() < 0.15 else 0.0
            flagged = 0.0
            blocked = 0.0
            label = 0
        X.append([float(amount), float(ratio), num, is_new, flagged, blocked])
        y.append(label)
    return X, y


# ── 3 + 4. Train, save, promote, reload ─────────────────────────────────────
def retrain(db: Session, *, triggered_by: str, version_counter: int) -> RetrainResult:
    import joblib
    import numpy as np
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import roc_auc_score
    from sklearn.model_selection import train_test_split
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    now = datetime.now(timezone.utc)
    X_real, y_real = build_real_rows(db)
    real_rows = len(X_real)
    real_fraud = sum(y_real)
    real_legit = real_rows - real_fraud

    # Decide whether to augment: need enough of BOTH classes.
    augmented = real_fraud < MIN_PER_CLASS or real_legit < MIN_PER_CLASS
    syn_rows = 0
    X = list(X_real)
    y = list(y_real)
    if augmented:
        Xs, ys = synthesize_rows(TARGET_AUGMENT_ROWS, seed=version_counter)
        X += Xs
        y += ys
        syn_rows = len(Xs)

    Xn = np.array(X, dtype=float)
    yn = np.array(y, dtype=int)

    model = make_pipeline(
        StandardScaler(),
        LogisticRegression(max_iter=1000, class_weight="balanced"),
    )

    metrics: dict = {}
    # Holdout metrics only when there's enough of both classes.
    if yn.sum() >= 10 and (len(yn) - yn.sum()) >= 10:
        X_tr, X_te, y_tr, y_te = train_test_split(
            Xn, yn, test_size=0.2, random_state=42, stratify=yn
        )
        model.fit(X_tr, y_tr)
        proba = model.predict_proba(X_te)[:, 1]
        try:
            metrics["roc_auc"] = round(float(roc_auc_score(y_te, proba)), 4)
        except ValueError:
            pass
        metrics["test_size"] = int(len(y_te))
    model.fit(Xn, yn)  # final fit on everything

    # Save versioned artifact + promote to the active path the scorer loads.
    active = Path(DEFAULT_MODEL_PATH)
    active.parent.mkdir(parents=True, exist_ok=True)
    version = f"v{version_counter}"
    versioned = active.parent / f"risk_{version}.joblib"
    joblib.dump(model, versioned)
    shutil.copyfile(versioned, active)

    reloaded = reload_ml_scorer()

    note = (
        f"Trained on {real_rows} real txns ({real_fraud} fraud)"
        + (f" + {syn_rows} synthetic rows (augmented — too few real labels)" if augmented else "")
        + (". Scorer reloaded." if reloaded else ". WARNING: scorer reload failed.")
    )
    logger.info(
        "training.retrain by=%s version=%s real=%s fraud=%s syn=%s metrics=%s",
        triggered_by, version, real_rows, real_fraud, syn_rows, metrics,
    )
    return RetrainResult(
        version=version,
        artifact_path=str(versioned),
        trained_at=now.isoformat(),
        real_rows=real_rows,
        real_fraud=real_fraud,
        synthetic_rows=syn_rows,
        augmented=augmented,
        total_rows=len(y),
        metrics=metrics,
        note=note,
    )
