"""Adaptive retraining for SafepayAI.

Watches how many labeled samples (user alert responses) have accumulated since
the last retrain. When the count crosses RETRAIN_THRESHOLD, it triggers a full
retrain + hot-reload of the ML scorer — no human intervention required.

State is persisted in a small JSON file so the threshold counter survives
process restarts.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.fraud_alert import AlertStatus, FraudAlert

logger = logging.getLogger("safepay.adaptive")

# Number of new labeled alerts that must accumulate before auto-retrain fires.
RETRAIN_THRESHOLD = int(os.environ.get("SAFEPAY_RETRAIN_THRESHOLD", "20"))

STATE_PATH = Path(
    os.environ.get("SAFEPAY_RETRAIN_STATE", "app/risk_scoring/retrain_state.json")
)

# Prevents two concurrent alert responses from triggering simultaneous retrains.
_retrain_lock = threading.Lock()


# ── State helpers ─────────────────────────────────────────────────────────────

def _load_state() -> dict:
    if STATE_PATH.exists():
        try:
            return json.loads(STATE_PATH.read_text())
        except Exception:
            pass
    return {"last_retrain_at": None, "labels_at_last_retrain": 0, "version_counter": 0}


def _save_state(state: dict) -> None:
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    STATE_PATH.write_text(json.dumps(state, indent=2))


# ── Public API ────────────────────────────────────────────────────────────────

def get_retrain_status(db: Session) -> dict:
    """Return current label counts, threshold, and whether a retrain is due."""
    state = _load_state()

    total_labels = db.scalar(
        select(func.count(FraudAlert.id)).where(
            FraudAlert.status.in_([AlertStatus.REPORTED, AlertStatus.CONFIRMED])
        )
    ) or 0

    labels_since = max(0, int(total_labels) - state.get("labels_at_last_retrain", 0))

    return {
        "total_labeled_alerts": int(total_labels),
        "labels_since_last_retrain": labels_since,
        "retrain_threshold": RETRAIN_THRESHOLD,
        "last_retrain_at": state.get("last_retrain_at"),
        "current_version": state.get("version_counter", 0),
        "ready_to_retrain": labels_since >= RETRAIN_THRESHOLD,
    }


def maybe_retrain(db: Session, *, triggered_by: str = "auto") -> Optional[dict]:
    """Retrain only if the label threshold has been crossed.

    Returns the retrain result dict if training fired, or None if skipped.
    Concurrent calls are serialised by a lock; if a retrain is already running
    the second call returns None immediately (does not queue).
    """
    status = get_retrain_status(db)
    if not status["ready_to_retrain"]:
        logger.debug(
            "adaptive.skip labels_since=%s threshold=%s",
            status["labels_since_last_retrain"],
            RETRAIN_THRESHOLD,
        )
        return None
    return _do_retrain(db, triggered_by=triggered_by, current_status=status)


def force_retrain(db: Session, *, triggered_by: str) -> dict:
    """Retrain unconditionally — intended for admin manual triggers."""
    status = get_retrain_status(db)
    return _do_retrain(db, triggered_by=triggered_by, current_status=status)


# ── Internal ──────────────────────────────────────────────────────────────────

def _do_retrain(db: Session, *, triggered_by: str, current_status: dict) -> dict:
    if not _retrain_lock.acquire(blocking=False):
        logger.info("adaptive.skip retrain already in progress")
        return {"skipped": True, "reason": "retrain already in progress"}

    try:
        from app.services.training import retrain

        state = _load_state()
        version_counter = state.get("version_counter", 0) + 1

        logger.info(
            "adaptive.retrain triggered_by=%s version=%s labels_since=%s",
            triggered_by,
            version_counter,
            current_status["labels_since_last_retrain"],
        )

        result = retrain(db, triggered_by=triggered_by, version_counter=version_counter)

        _save_state(
            {
                "last_retrain_at": datetime.now(timezone.utc).isoformat(),
                "labels_at_last_retrain": current_status["total_labeled_alerts"],
                "version_counter": version_counter,
            }
        )

        logger.info(
            "adaptive.complete version=%s metrics=%s note=%s",
            result.version,
            result.metrics,
            result.note,
        )
        return {
            "version": result.version,
            "trained_at": result.trained_at,
            "real_rows": result.real_rows,
            "real_fraud": result.real_fraud,
            "synthetic_rows": result.synthetic_rows,
            "augmented": result.augmented,
            "total_rows": result.total_rows,
            "metrics": result.metrics,
            "note": result.note,
        }

    except Exception as exc:
        logger.exception("adaptive.retrain_failed: %s", exc)
        return {"error": str(exc)}

    finally:
        _retrain_lock.release()
