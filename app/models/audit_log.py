"""Audit log — provenance record for every privileged web action.

Non-negotiable for compliance: every web action that touches mobile state
(block/unblock, rule edit, model promote, template edit, threshold change,
case verdict, role change, password change, TOTP reset) writes one row here.

This table is APPEND-ONLY. No row should ever be mutated or deleted by the
application — only by a DBA following the data-retention policy.
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, Enum, ForeignKey, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.database.base import Base


class AuditAction(str, enum.Enum):
    """Coarse-grained verbs. Add as new privileged actions are introduced.

    Keep the string values stable — they're written to the database and
    read back into compliance reports."""

    # User / role
    USER_ROLE_CHANGED = "user.role_changed"
    USER_ACTIVATED = "user.activated"
    USER_DEACTIVATED = "user.deactivated"

    # Auth / security
    PASSWORD_CHANGED = "auth.password_changed"
    TOTP_RESET = "auth.totp_reset"
    SESSION_REVOKED = "auth.session_revoked"

    # Alerts
    ALERT_STATUS_CHANGED = "alert.status_changed"
    ALERT_ASSIGNED = "alert.assigned"

    # Cases
    CASE_OPENED = "case.opened"
    CASE_UPDATED = "case.updated"
    CASE_CLOSED = "case.closed"

    # Rules
    RULE_CREATED = "rule.created"
    RULE_UPDATED = "rule.updated"
    RULE_DELETED = "rule.deleted"
    RULE_ACTIVATED = "rule.activated"
    RULE_DEACTIVATED = "rule.deactivated"

    # Risk / scoring
    THRESHOLD_CHANGED = "scoring.threshold_changed"
    MODEL_PROMOTED = "scoring.model_promoted"

    # Subscriber data access (read-only, but auditable for data-protection)
    SUBSCRIBER_VIEWED = "subscriber.viewed"

    # Compliance / governance
    DATA_EXPORTED = "compliance.data_exported"
    REPORT_GENERATED = "compliance.report_generated"


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4()),
    )

    # Who — denormalize email so reports survive user renames/deletions.
    actor_user_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True, index=True,
    )
    actor_email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    actor_role: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)

    # What
    action: Mapped[AuditAction] = mapped_column(
        Enum(AuditAction, name="audit_action"), nullable=False, index=True,
    )

    # Which entity (free-text type for forward-compat; row id can be any UUID)
    entity_type: Mapped[Optional[str]] = mapped_column(
        String(48), nullable=True, index=True,
    )
    entity_id: Mapped[Optional[str]] = mapped_column(
        String(64), nullable=True, index=True,
    )

    # Before / after snapshots — JSON so we can diff in the UI
    before: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    after: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)

    # Free-form context: e.g. {"reason": "Confirmed fraud", "case_id": "..."}
    extra: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)

    # Request provenance
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        index=True,
    )
