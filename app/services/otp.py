"""OTP issue + verify business logic.

Delivery is pluggable. For dev we print to console; in production swap
`deliver_code` for a Twilio / Africa's Talking / Vonage client call.
"""

from __future__ import annotations

import logging
import re
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models.otp import OtpCode, OtpPurpose
from app.models.user import User
from app.services.security import pwd_context

logger = logging.getLogger("safepay.otp")

OTP_LENGTH = 6
OTP_TTL_SECONDS = 300         # 5 minutes
MAX_VERIFY_ATTEMPTS = 5


def _normalize_phone(phone: str) -> str:
    """Strip whitespace + non-digits-or-plus so '+250 788 ...' matches '+250788...'."""
    s = re.sub(r"[^\d+]", "", phone or "")
    return s


def _generate_code() -> str:
    """Cryptographically secure 6-digit code, leading zeros preserved."""
    n = secrets.randbelow(10 ** OTP_LENGTH)
    return str(n).zfill(OTP_LENGTH)


def deliver_code(phone: str, code: str, purpose: OtpPurpose) -> None:
    """Send the OTP via SMS. Dev impl: just log it.

    Swap this for a real SMS provider when ready. The contract is:
      - Must not raise unless delivery genuinely failed.
      - Should not log raw codes in production (this dev version intentionally does).
    """
    logger.warning(
        "\n==================== SafePay OTP (dev console delivery) ====================\n"
        "  purpose : %s\n"
        "  phone   : %s\n"
        "  code    : %s        ← user types this on the mobile OTP screen\n"
        "  expires : in %d seconds\n"
        "============================================================================\n",
        purpose.value,
        phone,
        code,
        OTP_TTL_SECONDS,
    )


class OtpError(Exception):
    """Raised when OTP issue / verify fails. Caller maps to 4xx."""


def issue_otp(
    db: Session,
    *,
    phone: str,
    purpose: OtpPurpose,
    user_id: str | None = None,
) -> tuple[OtpCode, str]:
    """Generate a fresh OTP, store its hash, and 'deliver' it.

    Any unconsumed OTPs for the same (phone, purpose) are pre-emptively
    consumed so only the latest code works.

    Returns (OtpCode row, raw_code). The raw code is only used in dev where
    the API echoes it back so the mobile app can self-fill — never log it
    in production.
    """
    phone_n = _normalize_phone(phone)
    if not phone_n:
        raise OtpError("Phone number is invalid")

    # Invalidate any prior live codes for this (phone, purpose).
    now = datetime.now(timezone.utc)
    prior = db.execute(
        select(OtpCode).where(
            OtpCode.phone == phone_n,
            OtpCode.purpose == purpose,
            OtpCode.consumed_at.is_(None),
            OtpCode.expires_at > now,
        )
    ).scalars().all()
    for p in prior:
        p.consumed_at = now

    code = _generate_code()
    record = OtpCode(
        phone=phone_n,
        user_id=user_id,
        purpose=purpose,
        hashed_code=pwd_context.hash(code),
        expires_at=now + timedelta(seconds=OTP_TTL_SECONDS),
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    deliver_code(phone_n, code, purpose)
    return record, code


def verify_otp(
    db: Session,
    *,
    phone: str,
    code: str,
    purpose: OtpPurpose,
) -> OtpCode:
    """Verify the most recent live OTP for this (phone, purpose).

    On success: marks the record consumed + returns it.
    On failure: increments attempts; raises OtpError with a user-safe message.
    """
    phone_n = _normalize_phone(phone)
    now = datetime.now(timezone.utc)

    record = db.execute(
        select(OtpCode)
        .where(
            OtpCode.phone == phone_n,
            OtpCode.purpose == purpose,
            OtpCode.consumed_at.is_(None),
        )
        .order_by(OtpCode.created_at.desc())
    ).scalars().first()

    if record is None:
        raise OtpError("No active OTP for this number. Request a new code.")
    if record.expires_at <= now:
        raise OtpError("This OTP has expired. Request a new code.")
    if record.attempts >= MAX_VERIFY_ATTEMPTS:
        record.consumed_at = now
        db.commit()
        raise OtpError("Too many attempts. Request a new code.")

    if not pwd_context.verify(code, record.hashed_code):
        record.attempts += 1
        db.commit()
        raise OtpError("Incorrect code. Try again.")

    record.consumed_at = now

    # Side effect for register: mark the user as verified.
    if purpose == OtpPurpose.REGISTER and record.user_id:
        user = db.get(User, record.user_id)
        if user and not user.is_verified:
            user.is_verified = True

    db.commit()
    db.refresh(record)
    return record


def was_phone_verified(
    db: Session,
    *,
    phone: str,
    purpose: OtpPurpose = OtpPurpose.REGISTER,
    within_seconds: int = 1800,
) -> bool:
    """True if a code for (phone, purpose) was successfully verified (consumed)
    in the recent past. Used by passwordless signup, where the OTP is verified
    before the account exists so the verify side-effect can't flag the user."""
    phone_n = _normalize_phone(phone)
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=within_seconds)
    rec = db.execute(
        select(OtpCode)
        .where(
            OtpCode.phone == phone_n,
            OtpCode.purpose == purpose,
            OtpCode.consumed_at.isnot(None),
            OtpCode.consumed_at >= cutoff,
        )
        .order_by(OtpCode.consumed_at.desc())
    ).scalars().first()
    return rec is not None


def is_dev_environment() -> bool:
    return settings.environment.lower() in {"development", "dev", "local"}
