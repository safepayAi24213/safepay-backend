"""Forgot-password code issue + verify."""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.password_reset import PasswordReset, ResetStatus
from app.models.user import User
from app.services.security import hash_password, verify_password

RESET_TTL_SECONDS = 600  # 10 minutes


class ResetError(Exception):
    pass


def issue_reset_code(db: Session, user: User) -> tuple[PasswordReset, str]:
    raw_code = f"{secrets.randbelow(10**6):06d}"
    record = PasswordReset(
        user_id=user.id,
        code_hash=hash_password(raw_code),
        status=ResetStatus.PENDING,
        expires_at=datetime.now(timezone.utc) + timedelta(seconds=RESET_TTL_SECONDS),
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record, raw_code


def verify_and_consume(
    db: Session, *, user: User, code: str, new_password: str,
) -> None:
    pending = db.execute(
        select(PasswordReset)
        .where(PasswordReset.user_id == user.id)
        .where(PasswordReset.status == ResetStatus.PENDING)
        .order_by(PasswordReset.created_at.desc())
    ).scalars().all()
    if not pending:
        raise ResetError("No active reset code. Request a new one.")

    now = datetime.now(timezone.utc)
    match: PasswordReset | None = None
    for rec in pending:
        if rec.expires_at < now:
            rec.status = ResetStatus.EXPIRED
            continue
        if verify_password(code, rec.code_hash):
            match = rec
            break
    db.commit()

    if not match:
        raise ResetError("Code is incorrect or expired.")

    user.hashed_password = hash_password(new_password)
    match.status = ResetStatus.USED
    match.used_at = now
    db.commit()
