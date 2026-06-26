"""Biller helpers + initial catalog ensure (Rwanda utilities/telecoms).

This is the *catalog* — it is not user-specific data. Without at least one
biller row, the mobile Pay Bills screen would be unusable, so we ensure the
canonical list exists on first boot (idempotent upsert by code).
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.biller import Biller, BillerCategory

CANONICAL_BILLERS: list[dict] = [
    {
        "code": "reg_eucl",
        "name": "REG (Electricity)",
        "category": BillerCategory.UTILITIES,
        "account_label": "Meter number",
        "account_hint": "Cash Power meter number",
        "sort_order": 10,
    },
    {
        "code": "wasac",
        "name": "WASAC (Water)",
        "category": BillerCategory.UTILITIES,
        "account_label": "Customer number",
        "account_hint": "Found on your WASAC bill",
        "sort_order": 20,
    },
    {
        "code": "canal_plus",
        "name": "Canal+",
        "category": BillerCategory.TV,
        "account_label": "Smartcard number",
        "account_hint": "12 digits on your decoder",
        "sort_order": 30,
    },
    {
        "code": "startimes",
        "name": "StarTimes",
        "category": BillerCategory.TV,
        "account_label": "Smartcard number",
        "account_hint": "On the back of your decoder",
        "sort_order": 40,
    },
    {
        "code": "mtn_airtime",
        "name": "MTN Airtime",
        "category": BillerCategory.TELECOM,
        "account_label": "Phone number",
        "account_hint": "MTN Rwanda number",
        "sort_order": 50,
    },
    {
        "code": "airtel_airtime",
        "name": "Airtel Airtime",
        "category": BillerCategory.TELECOM,
        "account_label": "Phone number",
        "account_hint": "Airtel Rwanda number",
        "sort_order": 60,
    },
    {
        "code": "liquid_home",
        "name": "Liquid Home (Internet)",
        "category": BillerCategory.INTERNET,
        "account_label": "Account number",
        "account_hint": "Found on your invoice",
        "sort_order": 70,
    },
    {
        "code": "rssb",
        "name": "RSSB Contributions",
        "category": BillerCategory.INSURANCE,
        "account_label": "Member ID",
        "account_hint": "Your RSSB member ID",
        "sort_order": 80,
    },
]


def ensure_catalog(db: Session) -> None:
    """Insert any canonical billers that don't already exist. Safe to re-run."""
    existing_codes = set(
        db.execute(select(Biller.code)).scalars().all()
    )
    missing = [b for b in CANONICAL_BILLERS if b["code"] not in existing_codes]
    if not missing:
        return
    db.add_all([Biller(**b) for b in missing])
    db.commit()


def list_active(db: Session) -> list[Biller]:
    rows = db.execute(
        select(Biller).where(Biller.is_active.is_(True)).order_by(Biller.sort_order)
    ).scalars().all()
    return list(rows)
