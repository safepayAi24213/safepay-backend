"""LocalRegistryProvider — verification against SafePay's OWN users table.

This is the only enabled provider. It answers strictly from internal KYC
records:
  - Is this phone number a registered SafePay user?
  - If so, does the name the sender typed match the name on record?

It performs NO external lookup and NEVER guesses an identity for a number that
isn't in SafePay's database.
"""

from __future__ import annotations

import re
from typing import Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.recipient_verification import VerificationStatus
from app.models.user import User
from app.schemas.recipient import (
    RecipientVerificationRequest,
    RecipientVerificationResult,
)

# Self-contained normalisation so this module has no dependency on the
# transactions service (avoids an import cycle through the risk engine).
_NON_DIGITS = re.compile(r"\D")


def normalize_phone(phone: str | None) -> str:
    return _NON_DIGITS.sub("", phone or "")


def _significant(digits: str) -> str:
    """Last 9 digits — the Rwanda national significant number (e.g. 78XXXXXXX),
    so '+250788...', '0788...' and '250788...' all compare equal."""
    return digits[-9:] if len(digits) >= 9 else digits


def _norm_name(name: str | None) -> str:
    return re.sub(r"\s+", " ", (name or "").strip().lower())


def _kyc_status(user: User) -> str:
    if user.id_verified_at is not None:
        return "verified"
    if user.national_id:
        return "pending"
    return "unverified"


class LocalRegistryProvider:
    """Source of truth = SafePay registered users."""

    name = "local"

    def _find_user(self, db: Session, phone: str) -> Optional[User]:
        digits = normalize_phone(phone)
        if not digits:
            return None
        sig = _significant(digits)
        # Narrow with an indexed-ish suffix match, then confirm in Python so
        # differing stored formats (+250.. / 0.. / 250..) all resolve.
        candidates = db.execute(
            select(User).where(User.phone.isnot(None)).where(User.phone.ilike(f"%{sig}"))
        ).scalars().all()
        for u in candidates:
            if _significant(normalize_phone(u.phone)) == sig:
                return u
        return None

    def verify(
        self, db: Session, req: RecipientVerificationRequest
    ) -> RecipientVerificationResult:
        user = self._find_user(db, req.recipient_phone)

        if user is None:
            # Not a SafePay user. Do NOT infer or guess — just say so.
            return RecipientVerificationResult(
                status=VerificationStatus.UNREGISTERED,
                display_name=None,
                name_matches=None,
                kyc_status=None,
                provider=self.name,
                confidence=100,  # we are certain they are not in our registry
            )

        name_matches: Optional[bool] = None
        status = VerificationStatus.VERIFIED
        if req.name_entered:
            name_matches = _norm_name(req.name_entered) == _norm_name(user.full_name)
            status = (
                VerificationStatus.VERIFIED if name_matches else VerificationStatus.MISMATCH
            )

        return RecipientVerificationResult(
            status=status,
            display_name=user.full_name,   # raw here; the SERVICE masks before returning
            name_matches=name_matches,
            kyc_status=_kyc_status(user),
            provider=self.name,
            confidence=100,
        )
