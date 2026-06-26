"""Dev helper: fund a test user's mobile-money wallet.

Wallets are created at balance 0 (real top-ups happen via the MFS provider),
so for local testing you need a way to put money in. This sets a wallet's
balance to an absolute amount, creating the wallet if it doesn't exist yet.

Usage:
    python scripts/topup.py <identifier> <amount> [source]

  identifier : email, phone, or part of the user's full name
  amount     : new balance in RWF (absolute, e.g. 50000)
  source     : "MTN MoMo" (default) or "Airtel Money"

Examples:
    python scripts/topup.py Uwitonze 50000
    python scripts/topup.py +250788377404 100000 "Airtel Money"
"""

from __future__ import annotations

import os
import sys
from decimal import Decimal

# Allow running as `python scripts/topup.py` from the backend dir.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import or_

from app.database import SessionLocal
from app.models.transaction import MoneySource
from app.models.user import User
from app.models.wallet import Wallet


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 1

    identifier = sys.argv[1]
    try:
        amount = Decimal(sys.argv[2])
    except Exception:
        print(f"Invalid amount: {sys.argv[2]!r}")
        return 1
    source_raw = sys.argv[3] if len(sys.argv) > 3 else "MTN MoMo"

    try:
        source = MoneySource(source_raw)
    except ValueError:
        valid = ", ".join(s.value for s in MoneySource)
        print(f"Invalid source {source_raw!r}. Valid: {valid}")
        return 1

    db = SessionLocal()
    try:
        like = f"%{identifier}%"
        users = (
            db.query(User)
            .filter(
                or_(
                    User.email == identifier,
                    User.phone == identifier,
                    User.full_name.ilike(like),
                )
            )
            .all()
        )
        if not users:
            print(f"No user matched {identifier!r}.")
            return 1
        if len(users) > 1:
            print(f"{len(users)} users matched {identifier!r} — be more specific:")
            for u in users:
                print(f"  - {u.full_name} | {u.email} | {u.phone}")
            return 1

        user = users[0]
        wallet = (
            db.query(Wallet)
            .filter(Wallet.user_id == user.id, Wallet.source == source)
            .first()
        )
        if wallet is None:
            wallet = Wallet(user_id=user.id, source=source, currency="RWF")
            db.add(wallet)
            created = True
        else:
            created = False

        old = wallet.balance if wallet.balance is not None else Decimal("0")
        wallet.balance = amount
        db.commit()
        db.refresh(wallet)

        verb = "created + set" if created else "updated"
        print(
            f"✓ {verb} {source.value} wallet for {user.full_name} "
            f"({user.phone or user.email}): RWF {float(old):,.0f} → RWF {float(wallet.balance):,.0f}"
        )
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
