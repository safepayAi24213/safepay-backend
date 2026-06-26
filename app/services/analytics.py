"""Per-user analytics aggregations derived from real transactions + alerts."""

from __future__ import annotations

import calendar
from collections import Counter, defaultdict
from datetime import datetime, timezone
from decimal import Decimal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.fraud_alert import FraudAlert
from app.models.transaction import Transaction, TransactionStatus
from app.models.user import User
from app.schemas.analytics import (
    AnalyticsResponse,
    CategoryBreakdown,
    MonthlyPoint,
)

# Map MoneySource onto a coarse spend "category" for the donut.
SOURCE_TO_CATEGORY = {
    "MTN MoMo": "Mobile Money",
    "Airtel Money": "Mobile Money",
}


def _start_of_month(d: datetime) -> datetime:
    return d.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def compute_user_analytics(db: Session, user: User) -> AnalyticsResponse:
    now = datetime.now(timezone.utc)
    month_start = _start_of_month(now)
    six_months_ago = _start_of_month(
        datetime(now.year - (1 if now.month <= 5 else 0),
                 ((now.month - 5 - 1) % 12) + 1, 1,
                 tzinfo=timezone.utc)
    )

    txns = db.execute(
        select(Transaction)
        .where(Transaction.sender_id == user.id)
        .where(Transaction.created_at >= six_months_ago)
        .order_by(Transaction.created_at)
    ).scalars().all()

    spent_month = Decimal("0")
    received_month = Decimal("0")  # mobile is sender-only today; received stays 0
    tx_count_month = 0
    recipient_counter: Counter[str] = Counter()
    category_totals: dict[str, Decimal] = defaultdict(lambda: Decimal("0"))
    monthly_buckets: dict[str, dict[str, Decimal]] = {}

    # Pre-create the last 6 month buckets in order so empty months still show.
    cursor = _start_of_month(now)
    months_ordered: list[datetime] = []
    for _ in range(6):
        months_ordered.append(cursor)
        # step back one month
        prev_year = cursor.year - (1 if cursor.month == 1 else 0)
        prev_month = 12 if cursor.month == 1 else cursor.month - 1
        cursor = datetime(prev_year, prev_month, 1, tzinfo=timezone.utc)
    months_ordered.reverse()
    for m in months_ordered:
        monthly_buckets[m.strftime("%Y-%m")] = {
            "spent": Decimal("0"), "received": Decimal("0"),
        }

    for t in txns:
        bucket_key = t.created_at.strftime("%Y-%m")
        bucket = monthly_buckets.get(bucket_key)
        is_outflow = t.status in (TransactionStatus.COMPLETED, TransactionStatus.PENDING)
        if is_outflow and bucket is not None:
            bucket["spent"] += t.total or Decimal("0")
        if t.created_at >= month_start and is_outflow:
            spent_month += t.total or Decimal("0")
            tx_count_month += 1
            if t.recipient_name:
                recipient_counter[t.recipient_name] += 1
            cat = SOURCE_TO_CATEGORY.get(
                t.source.value if hasattr(t.source, "value") else str(t.source),
                "Other",
            )
            category_totals[cat] += t.total or Decimal("0")

    avg = (spent_month / tx_count_month) if tx_count_month else Decimal("0")
    top_recipient = recipient_counter.most_common(1)[0][0] if recipient_counter else None

    total_cat = sum(category_totals.values(), Decimal("0")) or Decimal("1")
    spend_by_category = [
        CategoryBreakdown(
            label=label,
            amount=amount,
            share=float(amount / total_cat),
        )
        for label, amount in sorted(category_totals.items(), key=lambda kv: -kv[1])
    ]

    last_6_months = [
        MonthlyPoint(
            label=calendar.month_abbr[int(key.split("-")[1])],
            spent=buckets["spent"],
            received=buckets["received"],
        )
        for key, buckets in monthly_buckets.items()
    ]

    alerts_this_month = db.execute(
        select(FraudAlert)
        .where(FraudAlert.user_id == user.id)
        .where(FraudAlert.created_at >= month_start)
    ).scalars().all()

    month_label = now.strftime("%B %Y")

    return AnalyticsResponse(
        month_label=month_label,
        spent_this_month=spent_month,
        received_this_month=received_month,
        transactions_this_month=tx_count_month,
        avg_transaction=avg.quantize(Decimal("0.01")),
        top_recipient=top_recipient,
        risk_alerts_this_month=len(alerts_this_month),
        spend_by_category=spend_by_category,
        last_6_months=last_6_months,
    )
