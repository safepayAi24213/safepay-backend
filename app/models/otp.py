"""One-Time Password records.

We store the *hash* of the code, never the raw digits, in case the DB leaks.
The plain code is shown only:
  - to the SMS provider at send-time (or printed to console in dev), and
  - to the user via SMS.
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, Enum, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.database.base import Base


class OtpPurpose(str, enum.Enum):
    REGISTER = "register"
    LOGIN = "login"
    FORGOT_PASSWORD = "forgot_password"
    DEVICE_VERIFY = "device_verify"
    SENSITIVE_ACTION = "sensitive_action"


class OtpCode(Base):
    __tablename__ = "otp_codes"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )

    phone: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    user_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True, index=True,
    )

    purpose: Mapped[OtpPurpose] = mapped_column(
        Enum(OtpPurpose, name="otp_purpose"),
        nullable=False,
        index=True,
    )

    hashed_code: Mapped[str] = mapped_column(String(255), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    consumed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    def __repr__(self) -> str:
        return f"<OtpCode phone={self.phone} purpose={self.purpose.value} consumed={self.consumed_at is not None}>"
