"""Behavioural profile updates — runs after each successful (or attempted) txn.

The profile is the lightweight feature-store our risk engine consumes.
Phase 4 ML training will pull from the same row.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from decimal import Decimal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.behavioral_profile import BehavioralProfile
from app.models.transaction import Transaction, TransactionKind
from app.models.user import User


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s or "")


def get_or_create_profile(db: Session, user: User) -> BehavioralProfile:
    profile = db.execute(
        select(BehavioralProfile).where(BehavioralProfile.user_id == user.id)
    ).scalars().first()
    if profile:
        return profile
    profile = BehavioralProfile(
        user_id=user.id,
        common_hours={},
        common_recipients={},
        frequent_billers={},
    )
    db.add(profile)
    db.commit()
    db.refresh(profile)
    return profile


def update_profile(db: Session, user: User, txn: Transaction) -> BehavioralProfile:
    """Incremental update — call this after the transaction is persisted."""
    profile = get_or_create_profile(db, user)

    # Aggregates
    profile.num_transactions = (profile.num_transactions or 0) + 1
    profile.total_amount = (profile.total_amount or Decimal("0")) + txn.amount
    profile.avg_amount = (profile.total_amount / Decimal(profile.num_transactions)).quantize(
        Decimal("1.00")
    )
    if txn.amount > (profile.max_amount or Decimal("0")):
        profile.max_amount = txn.amount

    # Hours histogram
    hours = dict(profile.common_hours or {})
    h_key = str(txn.created_at.astimezone(timezone.utc).hour)
    hours[h_key] = int(hours.get(h_key, 0)) + 1
    profile.common_hours = hours

    # Recipients / billers
    digits = _digits(txn.recipient_phone)
    if digits:
        if txn.kind == TransactionKind.SEND:
            recips = dict(profile.common_recipients or {})
            recips[digits] = int(recips.get(digits, 0)) + 1
            profile.common_recipients = recips
        else:
            billers = dict(profile.frequent_billers or {})
            key = txn.recipient_name
            billers[key] = int(billers.get(key, 0)) + 1
            profile.frequent_billers = billers

    # Usual-location centroid — running average of where the user transacts.
    if txn.latitude is not None and txn.longitude is not None:
        n = profile.location_samples or 0
        q = Decimal("0.000001")
        if n == 0 or profile.home_latitude is None or profile.home_longitude is None:
            profile.home_latitude = Decimal(txn.latitude).quantize(q)
            profile.home_longitude = Decimal(txn.longitude).quantize(q)
        else:
            nd = Decimal(n)
            profile.home_latitude = (
                (profile.home_latitude * nd + Decimal(txn.latitude)) / (nd + 1)
            ).quantize(q)
            profile.home_longitude = (
                (profile.home_longitude * nd + Decimal(txn.longitude)) / (nd + 1)
            ).quantize(q)
        profile.location_samples = n + 1

    profile.last_transaction_at = txn.created_at
    db.commit()
    db.refresh(profile)
    return profile


def mark_flagged(db: Session, user: User, *, blocked: bool = False) -> None:
    profile = get_or_create_profile(db, user)
    profile.flagged_count = (profile.flagged_count or 0) + 1
    if blocked:
        profile.blocked_count = (profile.blocked_count or 0) + 1
    db.commit()
