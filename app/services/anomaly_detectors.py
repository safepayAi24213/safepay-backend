"""Pluggable anomaly detectors.

Each detector receives the candidate transaction + a `RiskContext`
(user + profile + helpers) and returns a list of `Signal`s. The risk engine
sums their weights and decides the level.

Adding a new detector = a function + a tuple in DETECTORS. The aim is each
detector is small, named, and independently testable.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Callable, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.behavioral_profile import BehavioralProfile
from app.models.transaction import Transaction, TransactionKind
from app.models.user import User
from app.schemas.transaction import TransactionCreate


# ── Demo blocklist — any phone whose digits start with one of these prefixes
#    is auto-blocked. In production this would live in a DB table updated by
#    the fraud analyst dashboard.
BLOCK_PREFIXES = ("250700", "250799999")

LARGE_AMOUNT = Decimal("50000")     # > 50k RWF: above-typical
HIGH_AMOUNT = Decimal("200000")     # > 200k RWF: large
VELOCITY_WINDOW_MIN = 60
VELOCITY_THRESHOLD = 4              # >=4 sends in the last hour

# Location-mismatch: payment far from the user's established area is a strong
# account-takeover / SIM-swap signal.
LOCATION_MISMATCH_KM = 150          # >150 km from usual area
LOCATION_MIN_SAMPLES = 3            # need some history before we trust "usual"


@dataclass
class Signal:
    code: str
    label: str
    weight: int               # contribution to the risk score (0–100 scale)


@dataclass
class RiskContext:
    user: User
    profile: BehavioralProfile | None
    db: Session
    now: datetime
    # Internal recipient verification (SafePay registry only). Populated by the
    # risk engine before detectors run. All optional so RiskContext can still be
    # built without verification (e.g. in unit tests).
    recipient_is_user: Optional[bool] = None    # True if recipient is a SafePay user
    recipient_name_matches: Optional[bool] = None  # True if typed name == registered name


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s or "")


# ─── Individual detectors ────────────────────────────────────────────────

def detect_blocklist(txn: TransactionCreate, ctx: RiskContext) -> list[Signal]:
    digits = _digits(txn.recipient_phone)
    if any(digits.startswith(p) for p in BLOCK_PREFIXES):
        # Single overriding signal — engine maps this to level=blocked.
        return [Signal("blocklist", "Recipient is on SafePay’s fraud blocklist", 100)]
    return []


def detect_amount(txn: TransactionCreate, ctx: RiskContext) -> list[Signal]:
    sig: list[Signal] = []
    if txn.amount >= HIGH_AMOUNT:
        sig.append(Signal(
            "very_large_amount",
            f"Very large amount (RWF {int(txn.amount):,})",
            45,
        ))
    elif txn.amount >= LARGE_AMOUNT:
        sig.append(Signal(
            "large_amount",
            "Amount above your usual",
            20,
        ))
    return sig


def detect_above_personal_average(
    txn: TransactionCreate, ctx: RiskContext
) -> list[Signal]:
    p = ctx.profile
    if not p or p.num_transactions < 3:
        return []  # need history before we can call something "unusual for you"
    if p.avg_amount and txn.amount >= p.avg_amount * Decimal("3"):
        return [Signal(
            "above_personal_avg",
            f"Much larger than your usual (~RWF {int(p.avg_amount):,})",
            18,
        )]
    return []


def detect_new_recipient(txn: TransactionCreate, ctx: RiskContext) -> list[Signal]:
    # Bills always go to known billers — skip the signal there.
    if txn.kind == TransactionKind.BILL:
        return []
    p = ctx.profile
    digits = _digits(txn.recipient_phone)
    common: dict[str, int] = (p.common_recipients if p else {}) or {}
    if digits and digits not in common:
        return [Signal("new_recipient", "First-time recipient", 25)]
    return []


def detect_odd_hour(txn: TransactionCreate, ctx: RiskContext) -> list[Signal]:
    hour = ctx.now.astimezone(timezone.utc).hour
    if hour < 6 or hour >= 23:
        return [Signal("odd_hour", f"Unusual hour (UTC {hour:02d}:00)", 12)]
    return []


def detect_round_amount(txn: TransactionCreate, ctx: RiskContext) -> list[Signal]:
    if txn.amount >= 10_000 and txn.amount % 10_000 == 0:
        return [Signal("round_amount", "Suspiciously round amount", 8)]
    return []


def detect_velocity(txn: TransactionCreate, ctx: RiskContext) -> list[Signal]:
    """Too many sends in the last hour → spike pattern, common in scam scripts."""
    cutoff = ctx.now - timedelta(minutes=VELOCITY_WINDOW_MIN)
    count = ctx.db.execute(
        select(func.count(Transaction.id))
        .where(Transaction.sender_id == ctx.user.id)
        .where(Transaction.created_at >= cutoff)
    ).scalar_one()
    if count is not None and count >= VELOCITY_THRESHOLD:
        return [Signal(
            "high_velocity",
            f"{count} payments in the last {VELOCITY_WINDOW_MIN} min",
            22,
        )]
    return []


def detect_unknown_recipient(txn: TransactionCreate, ctx: RiskContext) -> list[Signal]:
    """Recipient is not a SafePay user (internal verification only).

    Low weight: most legitimate sends go to people who aren't SafePay users,
    so this only nudges the score. It becomes meaningful when stacked with
    other signals (new recipient, odd hour, large amount).
    """
    if txn.kind == TransactionKind.BILL:
        return []
    if ctx.recipient_is_user is False:
        return [Signal("unknown_recipient", "Recipient is not a verified SafePay user", 10)]
    return []


def detect_name_mismatch(txn: TransactionCreate, ctx: RiskContext) -> list[Signal]:
    """Recipient IS a SafePay user but the typed name doesn't match the record.

    Strong signal: a legitimate sender usually knows who they're paying. A
    mismatch is a classic impersonation / wrong-number pattern.
    """
    if txn.kind == TransactionKind.BILL:
        return []
    if ctx.recipient_is_user and ctx.recipient_name_matches is False:
        return [Signal("name_mismatch", "Entered name doesn’t match SafePay records", 30)]
    return []


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance between two lat/lng points, in kilometres."""
    radius = 6371.0
    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)
    a = (
        math.sin(dlat / 2) ** 2
        + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlon / 2) ** 2
    )
    return 2 * radius * math.asin(math.sqrt(a))


def detect_location_mismatch(txn: TransactionCreate, ctx: RiskContext) -> list[Signal]:
    """Payment far from the user's usual area — classic takeover / SIM-swap sign."""
    if txn.latitude is None or txn.longitude is None:
        return []
    p = ctx.profile
    if not p or (p.location_samples or 0) < LOCATION_MIN_SAMPLES:
        return []
    if p.home_latitude is None or p.home_longitude is None:
        return []
    dist = _haversine_km(
        float(p.home_latitude), float(p.home_longitude),
        float(txn.latitude), float(txn.longitude),
    )
    if dist >= LOCATION_MISMATCH_KM:
        return [Signal(
            "location_mismatch",
            f"Far from your usual area (~{int(dist):,} km away)",
            30,
        )]
    return []


# ─── Registry ────────────────────────────────────────────────────────────

DETECTORS: tuple[Callable[[TransactionCreate, RiskContext], list[Signal]], ...] = (
    detect_blocklist,
    detect_amount,
    detect_above_personal_average,
    detect_new_recipient,
    detect_odd_hour,
    detect_round_amount,
    detect_velocity,
    detect_unknown_recipient,
    detect_name_mismatch,
    detect_location_mismatch,
)


def run_all(txn: TransactionCreate, ctx: RiskContext) -> list[Signal]:
    out: list[Signal] = []
    for d in DETECTORS:
        out.extend(d(txn, ctx))
    return out
