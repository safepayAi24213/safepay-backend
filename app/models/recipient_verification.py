"""Recipient verification — cache + audit table.

Every recipient verification answered by SafePay is recorded here. Two jobs:

  1. Cache: avoid recomputing a result for the same (phone, source) within a
     short TTL.
  2. Audit: a recipient being looked up has a privacy interest (Rwanda Law
     N° 058/2021), so we log WHO asked, WHEN, and WHAT was disclosed.

This is internal-only data. The single source of truth is SafePay's own
`users` table — there is NO telecom / external lookup. See
app/services/verification_providers/.
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, Enum, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.database.base import Base
from app.models.transaction import MoneySource


class VerificationStatus(str, enum.Enum):
    """Outcome of a verification against SafePay's internal records."""

    VERIFIED = "verified"          # recipient is a SafePay user; name matched (or no name given)
    MISMATCH = "mismatch"          # recipient is a SafePay user; typed name disagrees
    UNREGISTERED = "unregistered"  # number is not a SafePay user (honest, internal-only answer)
    UNVERIFIED = "unverified"      # not applicable / not checked (e.g. bill payment)
    ERROR = "error"                # internal failure


class RecipientVerification(Base):
    __tablename__ = "recipient_verifications"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4()),
    )

    # Normalised digits-only key used for lookup + caching.
    phone_digits: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    source: Mapped[MoneySource] = mapped_column(
        Enum(MoneySource, name="money_source"), nullable=False,
    )

    status: Mapped[VerificationStatus] = mapped_column(
        Enum(VerificationStatus, name="verification_status"), nullable=False,
    )
    # Masked display name (never the full raw legal name). Null when unregistered.
    display_name: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    provider: Mapped[str] = mapped_column(String(20), nullable=False, default="local")

    # Audit: who triggered the lookup (the sender).
    requested_by: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True, index=True,
    )

    verified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
    # Cache TTL — re-verify once this passes.
    expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True,
    )

    def __repr__(self) -> str:
        return (
            f"<RecipientVerification phone={self.phone_digits} "
            f"status={self.status.value} provider={self.provider}>"
        )
