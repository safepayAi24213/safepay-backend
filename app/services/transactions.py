"""Transaction business logic — validation, scoring, persistence, queries.

Every send flows through the risk engine, but scoring never hard-stops a
payment (monitor-and-alert policy):
  - level=blocked  → completed + high-severity alert raised for review
  - level=high     → completed + alert raised
  - level=medium   → completed + alert raised
  - level=low      → completed silently
Only the structural checks (invalid recipient, self-send, insufficient balance)
reject a payment outright.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.fraud_alert import AlertLevel, AlertStatus, FraudAlert
from app.models.transaction import MoneySource, Transaction, TransactionStatus
from app.models.user import User
from app.schemas.transaction import TransactionCreate
from app.services.behavioral import mark_flagged, update_profile
from app.services.risk_engine import RiskDecision, score as risk_score
from app.services.realtime import manager as realtime_manager
from app.services.wallets import credit_wallet, debit_wallet, get_wallet

# Rwandan mobile money charges a FIXED fee per amount band (not a percentage),
# and MTN MoMo and Airtel Money use slightly different tariffs. Each tuple is
# (inclusive upper bound, fee); amounts above the last band use the table's
# `above` fee. Figures are representative — set them to each provider's official
# tariff sheet for production. Keep in sync with the mobile app's calculateFee()
# in lib/send-store.ts.
_MTN_BANDS: list[tuple[Decimal, Decimal]] = [
    (Decimal("1000"), Decimal("20")),
    (Decimal("10000"), Decimal("100")),
    (Decimal("50000"), Decimal("250")),
    (Decimal("150000"), Decimal("500")),
    (Decimal("500000"), Decimal("1000")),
    (Decimal("1000000"), Decimal("1500")),
    (Decimal("2000000"), Decimal("2500")),
]
_AIRTEL_BANDS: list[tuple[Decimal, Decimal]] = [
    (Decimal("1000"), Decimal("15")),
    (Decimal("10000"), Decimal("90")),
    (Decimal("50000"), Decimal("220")),
    (Decimal("150000"), Decimal("450")),
    (Decimal("500000"), Decimal("900")),
    (Decimal("1000000"), Decimal("1400")),
    (Decimal("2000000"), Decimal("2300")),
]
# (bands, fee-above-top-band) per provider.
FEE_TABLES: dict[MoneySource, tuple[list[tuple[Decimal, Decimal]], Decimal]] = {
    MoneySource.MTN_MOMO: (_MTN_BANDS, Decimal("3000")),
    MoneySource.AIRTEL_MONEY: (_AIRTEL_BANDS, Decimal("2800")),
}

# Reject an identical send (same sender, recipient, kind, amount) within this
# window — guards against accidental double/triple submits.
DUPLICATE_WINDOW_SECONDS = 12


def calculate_fee(amount: Decimal, source: MoneySource | None = None) -> Decimal:
    """Fixed banded fee for the given provider (defaults to MTN's table)."""
    if amount <= 0:
        return Decimal("0")
    bands, above = FEE_TABLES.get(source or MoneySource.MTN_MOMO, FEE_TABLES[MoneySource.MTN_MOMO])
    for upper, fee in bands:
        if amount <= upper:
            return fee
    return above


def normalize_phone(phone: str) -> str:
    return re.sub(r"\D", "", phone)


def _msisdn_key(phone: str | None) -> str:
    """Canonical subscriber key so the same number matches across formats.

    Rwandan numbers are 9 subscriber digits; handles 07XX…, 2507XX…, +2507XX…
    and pretty-printed forms with spaces.
    """
    digits = normalize_phone(phone or "")
    return digits[-9:] if len(digits) >= 9 else digits


def _find_recipient_user(db: Session, sender: User, recipient_phone: str) -> User | None:
    key = _msisdn_key(recipient_phone)
    if not key:
        return None
    candidates = db.execute(select(User).where(User.phone.isnot(None))).scalars().all()
    for u in candidates:
        if u.id != sender.id and _msisdn_key(u.phone) == key:
            return u
    return None


class TransactionValidationError(ValueError):
    """Maps to HTTP 400."""


class TransactionBlockedError(ValueError):
    """Maps to HTTP 422 — engine refused the transaction.

    Carries the RiskDecision so the caller can return the signals.
    """

    def __init__(self, message: str, decision: RiskDecision):
        super().__init__(message)
        self.decision = decision


def create_transaction(
    db: Session,
    sender: User,
    payload: TransactionCreate,
) -> tuple[Transaction, RiskDecision]:
    # ── 1. Structural validation ─────────────────────────────────────────
    sender_phone_digits = normalize_phone(sender.phone or "")
    recipient_phone_digits = normalize_phone(payload.recipient_phone)

    if not recipient_phone_digits:
        raise TransactionValidationError("Recipient phone is invalid")

    if (
        payload.kind.value == "send"
        and sender_phone_digits
        and sender_phone_digits == recipient_phone_digits
    ):
        raise TransactionValidationError("You can't send money to yourself")

    fee = calculate_fee(payload.amount, payload.source)
    total = payload.amount + fee

    # ── 1a. Duplicate guard — reject an identical send fired seconds apart ──
    # Protects against accidental double/triple submits from the client.
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=DUPLICATE_WINDOW_SECONDS)
    recent_dupe = db.execute(
        select(Transaction.id)
        .where(Transaction.sender_id == sender.id)
        .where(Transaction.recipient_phone == payload.recipient_phone.strip())
        .where(Transaction.kind == payload.kind)
        .where(Transaction.amount == payload.amount)
        .where(Transaction.created_at >= cutoff)
    ).first()
    if recent_dupe:
        raise TransactionValidationError(
            "This looks like a duplicate — the same amount was just sent to this "
            "recipient. Please wait a moment before trying again."
        )

    # ── 1b. Funds check — can't spend more than the source wallet holds ──
    wallet = get_wallet(db, sender, payload.source)
    if wallet is None:
        raise TransactionValidationError(
            f"No {payload.source.value} account is linked to your profile"
        )
    if wallet.balance < total:
        raise TransactionValidationError(
            f"Insufficient {payload.source.value} balance. "
            f"You have RWF {wallet.balance:,.0f} but this payment needs "
            f"RWF {total:,.0f} (incl. RWF {fee:,.0f} fee)."
        )

    # ── 2. Risk scoring ──────────────────────────────────────────────────
    decision = risk_score(db, sender, payload)

    # ── 2b. Blocklist carve-out — the one hard stop ──────────────────────
    # Policy is monitor-and-alert (below), with a single exception: a recipient
    # on the fraud blocklist is a *known* bad actor, not a soft signal, so we
    # refuse outright. We gate on the signal itself, not the numeric score,
    # because the ML blend can dilute even a blocklist hit below the block
    # threshold — the intent to pay a flagged number must still be stopped.
    if any(getattr(s, "code", None) == "blocklist" for s in decision.signals):
        mark_flagged(db, sender, blocked=True)
        db.add(
            FraudAlert(
                user_id=sender.id,
                transaction_id=None,
                level=decision.level,
                score=decision.score,
                confidence=decision.confidence,
                signals=decision.to_dict_signals(),
                summary=decision.summary,
                status=AlertStatus.AUTO_BLOCKED,
            )
        )
        db.commit()
        raise TransactionBlockedError(decision.summary, decision)

    # ── 3. Persist transaction ───────────────────────────────────────────
    # Policy (monitor, don't block): the risk engine never hard-stops a payment.
    # Any transaction that clears the structural checks above (valid recipient,
    # sufficient balance, not self-send) completes and moves the money;
    # medium/high/blocked instead raise an alert for the fraud team to review
    # and for the customer to confirm. This favours customer experience over
    # pre-emptive blocking — the tradeoff is that a flagged payment has already
    # settled by the time it is reviewed.
    recipient_user = _find_recipient_user(db, sender, payload.recipient_phone)

    now = datetime.now(timezone.utc)
    status = TransactionStatus.COMPLETED
    txn = Transaction(
        sender_id=sender.id,
        kind=payload.kind,
        recipient_name=payload.recipient_name,
        recipient_phone=payload.recipient_phone.strip(),
        destination_label=payload.destination_label,
        recipient_user_id=recipient_user.id if recipient_user else None,
        source=payload.source,
        amount=payload.amount,
        fee=fee,
        total=total,
        note=payload.note,
        status=status,
        completed_at=now,
        risk_score=decision.score,
        risk_level=decision.level.value,
        latitude=payload.latitude,
        longitude=payload.longitude,
    )
    db.add(txn)
    db.commit()
    db.refresh(txn)

    # ── 4. Raise an alert for medium / high / blocked ────────────────────
    if decision.level in (AlertLevel.MEDIUM, AlertLevel.HIGH, AlertLevel.BLOCKED):
        alert = FraudAlert(
            user_id=sender.id,
            transaction_id=txn.id,
            level=decision.level,
            score=decision.score,
            confidence=decision.confidence,
            signals=decision.to_dict_signals(),
            summary=decision.summary,
            status=AlertStatus.PENDING,
        )
        db.add(alert)
        mark_flagged(db, sender, blocked=(decision.level == AlertLevel.BLOCKED))
        db.commit()

    # ── 5. Update behavioural profile + move the money ───────────────────
    if status == TransactionStatus.COMPLETED:
        update_profile(db, sender, txn)
        debit_wallet(db, sender, payload.source, total)
        # Land the recipient's side when they're a SafePay user. They receive
        # the amount sent (the fee is the platform's, not deducted from them).
        if recipient_user is not None:
            credit_wallet(db, recipient_user, payload.source, payload.amount)
            # Realtime push so the recipient's app reacts instantly.
            realtime_manager.notify(
                recipient_user.id,
                {
                    "type": "transaction_received",
                    "id": txn.id,
                    "amount": str(payload.amount),
                    "sender_name": sender.full_name,
                    "source": payload.source.value,
                    "created_at": txn.created_at.isoformat(),
                },
            )

    return txn, decision


def list_user_transactions(
    db: Session,
    sender: User,
    *,
    limit: int = 25,
    offset: int = 0,
    kind: str | None = None,
    status: str | None = None,
) -> tuple[list[Transaction], int]:
    base = select(Transaction).where(Transaction.sender_id == sender.id)
    if kind:
        base = base.where(Transaction.kind == kind)
    if status:
        base = base.where(Transaction.status == status)

    total = db.execute(
        select(Transaction.id).where(Transaction.sender_id == sender.id)
    ).scalars().all()
    total_count = len(total)

    rows = (
        db.execute(
            base.order_by(Transaction.created_at.desc()).limit(limit).offset(offset)
        ).scalars().all()
    )
    return list(rows), total_count


def list_received_transactions(
    db: Session,
    user: User,
    *,
    limit: int = 25,
    offset: int = 0,
) -> tuple[list[tuple[Transaction, str, str | None, str | None]], int]:
    """Transfers where this user is the recipient — newest first.

    Returns (transaction, sender_name, sender_phone, sender_avatar_url) tuples so
    the caller can surface who the money came from.
    """
    where = (
        (Transaction.recipient_user_id == user.id)
        & (Transaction.status == TransactionStatus.COMPLETED)
    )
    total = db.execute(select(Transaction.id).where(where)).scalars().all()

    rows = db.execute(
        select(Transaction, User.full_name, User.phone, User.avatar_url)
        .join(User, User.id == Transaction.sender_id)
        .where(where)
        .order_by(Transaction.created_at.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return [(r[0], r[1], r[2], r[3]) for r in rows], len(total)


def get_transaction(db: Session, sender: User, txn_id: str) -> Transaction | None:
    txn = db.get(Transaction, txn_id)
    if not txn or txn.sender_id != sender.id:
        return None
    return txn
