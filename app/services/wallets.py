"""Wallet helpers — list + debit on send."""

from __future__ import annotations

from decimal import Decimal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.transaction import MoneySource
from app.models.user import User
from app.models.wallet import Wallet


def list_wallets(db: Session, user: User) -> list[Wallet]:
    rows = db.execute(
        select(Wallet).where(Wallet.user_id == user.id)
    ).scalars().all()
    return list(rows)


def get_wallet(db: Session, user: User, source: MoneySource) -> Wallet | None:
    return db.execute(
        select(Wallet)
        .where(Wallet.user_id == user.id)
        .where(Wallet.source == source)
    ).scalars().first()


def debit_wallet(
    db: Session, user: User, source: MoneySource, amount: Decimal
) -> Wallet | None:
    wallet = db.execute(
        select(Wallet)
        .where(Wallet.user_id == user.id)
        .where(Wallet.source == source)
    ).scalars().first()
    if not wallet:
        return None
    wallet.balance = wallet.balance - amount
    db.commit()
    db.refresh(wallet)
    return wallet


def credit_wallet(
    db: Session, user: User, source: MoneySource, amount: Decimal
) -> Wallet:
    """Add funds to a user's wallet for the given source, creating it if needed.

    Used to land the recipient's side of a peer-to-peer transfer.
    """
    wallet = get_wallet(db, user, source)
    if wallet is None:
        wallet = Wallet(user_id=user.id, source=source, currency="RWF", balance=Decimal("0"))
        db.add(wallet)
        db.flush()
    wallet.balance = (wallet.balance or Decimal("0")) + amount
    db.commit()
    db.refresh(wallet)
    return wallet
