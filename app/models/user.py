"""User ORM model + role enum.

Roles:
  - user      → mobile app consumer (the only role created via mobile registration)
  - analyst   → web app, read-only on fraud cases + system data
  - admin     → web app, full access (RBAC + system config)
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Enum, String
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.database.base import Base


class UserRole(str, enum.Enum):
    USER = "user"
    ANALYST = "analyst"
    ADMIN = "admin"
    COMPLIANCE = "compliance"


def role_value(role: object) -> str:
    """Canonical lowercase role string, whether given a UserRole or a raw string.

    `users.role` is stored as a plain string, so comparisons must normalise both
    sides (handles legacy mixed-case like 'ADMIN' vs 'admin').
    """
    if isinstance(role, UserRole):
        return role.value
    return str(role or "").strip().lower()


class RegistrationStatus(str, enum.Enum):
    pending_review = "pending_review"
    approved = "approved"
    rejected = "rejected"


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    # Email is optional now — mobile customers register with phone only.
    # Web admin/analyst accounts still use email to sign in.
    email: Mapped[Optional[str]] = mapped_column(String(255), unique=True, index=True, nullable=True)
    phone: Mapped[Optional[str]] = mapped_column(String(20), unique=True, index=True, nullable=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)

    role: Mapped[str] = mapped_column(
        String(50),
        default=UserRole.USER.value,
        nullable=False,
        index=True,
    )

    registration_status: Mapped[RegistrationStatus] = mapped_column(
        Enum(RegistrationStatus, name="registration_status"),
        default=RegistrationStatus.approved,
        nullable=False,
        index=True,
    )
    rejection_reason: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    id_document_url: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    id_document_back_url: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # KYC — populated by POST /auth/verify-id
    national_id: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    id_type: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    id_verified_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )

    # Transaction PIN — populated by POST /auth/pin (separate from password)
    hashed_pin: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    # Profile picture — relative path served from /uploads (e.g. /uploads/avatars/<id>.jpg).
    avatar_url: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    # Web TOTP (Google Authenticator) — only used by admin/analyst on the web.
    # Mobile users (role=user) leave these null.
    totp_secret: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    totp_enrolled_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )
    def __repr__(self) -> str:
        return f"<User id={self.id} email={self.email} role={self.role.value if hasattr(self.role, 'value') else str(self.role)}>"
